// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Persistent configuration and MCP connection store with legacy mcps.json migration.

import { AsyncLocalStorage } from 'node:async_hooks';
import { workspaceRevocations, finishWorkspaceRevocation } from './mcp-oauth.mjs';
import { existsSync } from 'node:fs';
import { CLI_TOOL_COMMAND, UNSAFE_SHARE_TEXT } from './cli-tool.mjs';
import { deepFreeze } from './frozen.mjs';
import { MEMORY_ACCESS, normalizeMemoryAccess } from './memory.mjs';
import { AGENT_MODULE_KEYS, LEGACY_AGENT_MODULE_KEYS, MAX_AGENT_MOUNTS } from './access-fields.mjs';
import { readFile, stat, unlink } from 'node:fs/promises';
import path from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import {
  atomicWriteFile,
  backupPathFor,
  createWriteQueue,
  readJsonWithBackup,
} from './json-file-store.mjs';
import {
  MAX_PROFILES,
  PROFILE_ID_MAX,
  PROFILE_NAME_MAX,
  PROFILE_DESC_MAX,
  PROFILE_REPO_URL_MAX,
  MAX_PROFILE_REPOS,
  FORBIDDEN_PROFILE_KEYS,
  PROFILE_CONTROL_RE,
  SCP_GIT_URL_RE,
  canonicalRepoKey,
  normalizeProfileTag,
  normalizeConnectionProfiles,
  normalizeProjectToolGrants,
  projectToolConnection,
} from './profiles.mjs';
import { createHash, randomBytes } from 'node:crypto';
import { agentTokenVaultKey, hashAgentToken, resolveOAuthAccessTtlSeconds } from './agents.mjs';
import { validateRevision } from './sync-revisions.mjs';
import { defaultDataDir, Vault } from './vault.mjs';
import { normalizePicture } from './agent-pictures.mjs';
import { normalizeAddedBy } from './context-names.mjs';
import { ProfileHistory } from './profile-history.mjs';
import {
  deleteCatalogFromLedger,
  findAgentByTokenHashInLedger,
  readAllCatalogsFromLedger,
  readCatalogFromLedger,
  syncWorkspaceLedger,
  upsertCatalogInLedger,
} from './storage/workspace-ledger.mjs';
import { normalizeUpstreamSkills } from './mcp-skills.mjs';
import {
  AGENT_APPROVAL_MODES, accountsOfService, defaultAccountChoice, normalizeAccessSets,
  pinAgentsToDefaultAccount, rechooseAccountsAfterKeyChange, repinAgentsAfterRemove, serviceKeyOf,
  MAX_SAVED_SERVICES, cleanSavedServiceCategory, cleanSavedServiceName, derivedServiceKeyOf,
  normalizeSavedServices, normalizeServiceKeyValue, savedServiceKey,
} from './services.mjs';
import { isNamedActionId, listNamedActionsForConnection } from './named-actions.mjs';
import { LIMITS, limitOf } from './limits.mjs';
import { credentialAgentId, normalizeCredential } from './credential-modes.mjs';

// The mode of the sign-in of a Connection as stored. A mode that this Loop cannot read stays a mode that nobody
// can use (lib/credential-modes.mjs), never a Workspace credential.
// An Agent credential names an Agent of this Workspace.
function assertCredentialHolder(credential, agents) {
  const agentId = credentialAgentId(credential);
  if (agentId && !(Array.isArray(agents) ? agents : []).some((a) => a?.id === agentId)) {
    throw httpError(`There is no agent "${agentId}" in this Loop to hold the credential.`, 400);
  }
}

function storedConnectionCredential(raw) {
  try {
    return normalizeCredential(raw) || undefined;
  } catch {
    return { mode: 'unknown', holder: '' };
  }
}

import {
  normalizeHubApp,
  normalizeHubMaxCostUsd,
  normalizeHubProvider,
  normalizeHubToolMap,
} from './hubs/index.mjs';

import { TRANSPORT_NAMES, normalizeTransport } from './transports.mjs';
import { compileRestTools } from './api-import.mjs';
import { isToolEnabled } from './tool-enabled.mjs';
import { normalizeScopeChallenge, normalizeScopeList } from './mcp/tool-scopes.mjs';
import { isReservedNamespace, reservedNameMessage } from './reserved-names.mjs';
import { cleanUpstreamSchema, cleanUpstreamText, hasHiddenCharacters } from './upstream-text.mjs';

export { defaultDataDir, MAX_PROFILES };
export { isToolEnabled };

const VALID_TRANSPORTS = new Set(TRANSPORT_NAMES);

export const DEFAULT_SETTINGS = Object.freeze({
  defaultProfile: 'all',
  requireAgentToken: true,
  paused: false,
  activityFacts: false,
  oauthRefreshTtlDays: null,
});

export const AGENT_KINDS = Object.freeze([
  'claude-code',
  'claude-desktop',
  'codex',
  'kimi-code',
  'cursor',
  'antigravity',
  'gemini',
  'vscode',
  'opencode',
  'windsurf',
  'zed',
  'openbot',
  'muse',
  'prime-agent',
  'pi',
  'grok-bot',
  'meta-muse',
  'claude-duet',
  'openmausbot',
  'imessage',
  'hermes',
  'orca',
  'openclaw',
  'other',
]);
const AGENT_KIND_SET = new Set(AGENT_KINDS);
export const AGENT_MODES = new Set(['default', 'auto', 'progressive', 'direct']);
export const AGENT_TOOL_MODES = Object.freeze(['gateway', 'direct', 'hybrid']);
const AGENT_TOOL_MODE_SET = new Set(AGENT_TOOL_MODES);
// The parts of Loop that an Agent gets, and the limit of its mounts: lib/access-fields.mjs.
export { AGENT_MODULE_KEYS, MAX_AGENT_MOUNTS };
const AGENT_MODULE_KEY_SET = new Set(AGENT_MODULE_KEYS);
export const AGENT_HOST_APPROVAL_DELEGATIONS = Object.freeze(['none', 'low_risk_ask']);
const AGENT_HOST_APPROVAL_DELEGATION_SET = new Set(AGENT_HOST_APPROVAL_DELEGATIONS);
const MIN_APPROVAL_TTL_SECONDS = 60;
const MAX_APPROVAL_TTL_SECONDS = 86_400;
// 'read_offer' is the old name of an access that reads only (lib/memory.mjs: normalizeMemoryAccess).
const AGENT_MEMORY_ACCESS = new Set([...MEMORY_ACCESS, 'read_offer']);

export const RESERVED_CONNECTION_IDS = new Set(['loop', 'loop_host']);
// The default; the limit in force comes from limitOf('agentsPerWorkspace') (lib/limits.mjs).
export const MAX_AGENTS = LIMITS.agentsPerWorkspace.def;

// An agent that the Owner may pick on the OAuth consent page to take a new sign-in of the same app (a new client_id
// after a cleared cache or a second Dynamic Client Registration). Only enabled, lasting agents qualify, and never one
// whose client id binds it to a paired computer or a device sign-in: moving that binding would drop the bound place.
export function isOAuthReconnectable(agent) {
  if (!agent || typeof agent !== 'object' || typeof agent.id !== 'string' || !agent.id) return false;
  if (agent.enabled === false || agent.ephemeral === true) return false;
  const bound = typeof agent.oauthClientId === 'string' ? agent.oauthClientId : '';
  return !bound.startsWith('paired:') && !bound.startsWith('device:');
}
export const MAX_CONNECTIONS = 500;
export const MAX_SECRETS_PER_AGENT = 500;
export const MAX_ALLOWLIST_ITEMS_PER_AGENT = 1000;
export const MAX_CONFIG_BYTES = 4 * 1024 * 1024;
export const CATALOG_FIELDS = Object.freeze([
  'tools',
  'resources',
  'prompts',
  'skills',
  'serverInstructions',
  'syncWarnings',
  'syncVersion',
]);

const SAFE_CATALOG_ID_RE = /^[a-z0-9][a-z0-9_-]*$/i;

const AGENT_SECRET_KEY_PATTERN = /^[A-Za-z0-9_.-]{1,100}$/;
const VAULT_REF_PATTERN = /\{\{vault:[^{}]*\}\}/;
const TOOL_ANNOTATION_BOOLEAN_KEYS = Object.freeze([
  'readOnlyHint',
  'destructiveHint',
  'idempotentHint',
  'openWorldHint',
]);

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const HEADER_CONTROL_RE = /[\r\n\0]/;

function httpError(message, status = 400) {
  return Object.assign(new Error(message), { status });
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function validateBooleanField(value, fieldName) {
  if (typeof value !== 'boolean') {
    throw httpError(`${fieldName} must be a boolean.`, 400);
  }
  return value;
}

function isValidConfigObject(data) {
  if (!isPlainObject(data)) return false;
  if (data.settings !== undefined && !isPlainObject(data.settings)) return false;
  if (data.mcps !== undefined && !Array.isArray(data.mcps)) return false;
  if (data.agents !== undefined && !Array.isArray(data.agents)) return false;
  if (data.profiles !== undefined && !Array.isArray(data.profiles)) return false;
  return true;
}

function slugify(name) {
  const collapsed = String(name || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^_+|_+$/g, '');
  const sliced = collapsed.slice(0, 40).replace(/^_+|_+$/g, '');
  const base = sliced || 'mcp';
  return RESERVED_CONNECTION_IDS.has(base) ? `${base}_conn` : base;
}

function isValidConnectionId(id) {
  return (
    typeof id === 'string' &&
    /^[a-z0-9](?:[a-z0-9_]*[a-z0-9])?$/.test(id) &&
    !id.includes('__') &&
    !RESERVED_CONNECTION_IDS.has(id)
  );
}

function uniqueId(name, existing) {
  const base = slugify(name);
  let id = base;
  let n = 2;
  while (existing.some((m) => m.id === id)) {
    id = `${base}_${n++}`;
  }
  return id;
}

function validateAgentSecrets(secrets) {
  if (secrets === undefined) return;
  if (!Array.isArray(secrets)) {
    throw httpError('Agent secrets must be an array.', 400);
  }
  if (secrets.length > MAX_SECRETS_PER_AGENT) {
    throw httpError(`An agent can be granted at most ${MAX_SECRETS_PER_AGENT} secrets.`, 400);
  }
  for (const entry of secrets) {
    if (
      typeof entry !== 'string' ||
      !AGENT_SECRET_KEY_PATTERN.test(entry) ||
      entry.startsWith('__')
    ) {
      throw httpError('Invalid Vault secret name in agent grant.', 400);
    }
  }
}

// The single tools that an agent may use, by connection. null takes the limit off.
function validateToolGrants(grants) {
  if (grants === undefined || grants === null) return;
  if (!isPlainObject(grants)) throw httpError('toolGrants must be an object or null.', 400);
  for (const list of [Object.keys(grants), ...Object.values(grants)]) validateAgentAllowlist(list, 'toolGrants');
}

function validateAgentAllowlist(list, fieldName) {
  if (list === undefined || list === null) return;
  if (!Array.isArray(list)) {
    throw httpError(`${fieldName} must be an array or null.`, 400);
  }
  if (list.length > MAX_ALLOWLIST_ITEMS_PER_AGENT) {
    throw httpError(`${fieldName} can contain at most ${MAX_ALLOWLIST_ITEMS_PER_AGENT} items.`, 400);
  }
  for (const entry of list) {
    if (
      typeof entry !== 'string' ||
      !entry.trim() ||
      entry.length > 120 ||
      /[\x00-\x1f\x7f]/.test(entry)
    ) {
      throw httpError(`Invalid id in ${fieldName}.`, 400);
    }
  }
}

function normalizeOptionalAllowlist(raw) {
  if (raw === undefined || raw === null) return null;
  if (!Array.isArray(raw)) return null;
  const seen = new Set();
  const out = [];
  for (const entry of raw) {
    if (typeof entry !== 'string') continue;
    const clean = entry.trim();
    if (!clean || clean.length > 120 || /[\x00-\x1f\x7f]/.test(clean) || seen.has(clean)) continue;
    seen.add(clean);
    out.push(clean);
    if (out.length >= MAX_ALLOWLIST_ITEMS_PER_AGENT) break;
  }
  return out;
}

function containsVaultRef(value) {
  if (typeof value === 'string') return VAULT_REF_PATTERN.test(value);
  if (Array.isArray(value)) return value.some((item) => containsVaultRef(item));
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      if (VAULT_REF_PATTERN.test(k) || containsVaultRef(v)) return true;
    }
  }
  return false;
}

function validateProfileName(raw) {
  if (typeof raw !== 'string') {
    throw httpError('Profile name must be a non-empty string.', 400);
  }
  if (PROFILE_CONTROL_RE.test(raw)) {
    throw httpError('Profile name contains invalid characters.', 400);
  }
  const clean = raw.trim();
  if (!clean) {
    throw httpError('Profile name is required.', 400);
  }
  if (clean.length > PROFILE_NAME_MAX) {
    throw httpError(`Profile name must be at most ${PROFILE_NAME_MAX} characters.`, 400);
  }
  return clean;
}

function validateProfileDescription(raw) {
  if (raw === undefined) return '';
  if (typeof raw !== 'string') {
    throw httpError('Profile description must be a string.', 400);
  }
  if (PROFILE_CONTROL_RE.test(raw)) {
    throw httpError('Profile description contains invalid characters.', 400);
  }
  const clean = raw.trim();
  if (clean.length > PROFILE_DESC_MAX) {
    throw httpError(`Profile description must be at most ${PROFILE_DESC_MAX} characters.`, 400);
  }
  return clean;
}

// The setup of a Project that only the Owner writes (lib/routes/memory-and-profiles.mjs; no tool of an Agent
// changes it): `instructions`, the text that each Agent of the Owner gets when it works in the Project
// (lib/mcp/handlers/jsonrpc.mjs), and `lead`, the Agent that leads the other Agents of the Project.
export const PROFILE_INSTRUCTIONS_MAX = 4000;
const PROFILE_LEAD_RE = /^[a-z0-9_]{1,64}$/;

function normalizeProfileInstructions(raw) {
  return typeof raw === 'string' ? raw.replace(/\0/g, '').trim().slice(0, PROFILE_INSTRUCTIONS_MAX) : '';
}

// '' removes the instructions.
function validateProfileInstructions(raw) {
  if (raw === null) return '';
  if (typeof raw !== 'string' || raw.includes('\0')) {
    throw httpError('Profile instructions must be text.', 400);
  }
  const clean = raw.trim();
  if (clean.length > PROFILE_INSTRUCTIONS_MAX) {
    throw httpError(`Profile instructions must be at most ${PROFILE_INSTRUCTIONS_MAX} characters.`, 400);
  }
  return clean;
}

// '' removes the lead.
function validateProfileLead(raw) {
  if (raw === null || raw === '') return '';
  if (typeof raw !== 'string' || !PROFILE_LEAD_RE.test(raw)) {
    throw httpError('The lead of a profile must be the id of an agent.', 400);
  }
  return raw;
}

function normalizeProfileRepositoryUrl(raw, { strict = false } = {}) {
  if (raw === undefined) return undefined;
  if (raw === null) return '';
  if (typeof raw !== 'string') {
    if (strict) throw httpError('Project repositoryUrl must be a string.', 400);
    return '';
  }
  if (PROFILE_CONTROL_RE.test(raw)) {
    if (strict) throw httpError('Project repositoryUrl contains invalid characters.', 400);
    return '';
  }
  const clean = raw.trim();
  if (!clean) return '';
  if (clean.length > PROFILE_REPO_URL_MAX) {
    if (strict) throw httpError(`Project repositoryUrl must be at most ${PROFILE_REPO_URL_MAX} characters.`, 400);
    return '';
  }
  if (VAULT_REF_PATTERN.test(clean)) {
    if (strict) throw httpError('Project repositoryUrl cannot contain Vault placeholders.', 400);
    return '';
  }
  if (SCP_GIT_URL_RE.test(clean)) {
    const host = clean.slice(clean.indexOf('@') + 1, clean.indexOf(':'));
    if (host && host.includes('.') && !host.startsWith('.') && !host.endsWith('.') && canonicalRepoKey(clean)) return clean;
    if (strict) throw httpError('Project repositoryUrl must use a valid hostname and repository path.', 400);
    return '';
  }
  let parsed;
  try {
    parsed = new URL(clean);
  } catch {
    if (strict) throw httpError('Project repositoryUrl must be a valid Git repository URL (https://, ssh://, or git@host:owner/repo).', 400);
    return '';
  }
  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'https:' && proto !== 'ssh:') {
    if (strict) throw httpError('Project repositoryUrl must use https://, ssh://, or git@host:owner/repo.', 400);
    return '';
  }
  if (proto === 'https:' && (parsed.username || parsed.password)) {
    if (strict) throw httpError('Project repositoryUrl cannot include embedded credentials.', 400);
    return '';
  }
  if (proto === 'ssh:' && parsed.password) {
    if (strict) throw httpError('Project repositoryUrl cannot include a password.', 400);
    return '';
  }
  if (!parsed.hostname || !parsed.pathname || parsed.pathname === '/' || !canonicalRepoKey(clean)) {
    if (strict) throw httpError('Project repositoryUrl must include a valid hostname and repository path.', 400);
    return '';
  }
  return clean;
}

function resolveProfileRepositoryUrls(rawList, rawSingle, { strict = false } = {}) {
  const candidates = [];
  if (rawList !== undefined) {
    if (rawList !== null) {
      if (!Array.isArray(rawList)) {
        if (strict) throw httpError('Project repositoryUrls must be an array of Git repository URLs.', 400);
      } else {
        if (strict && rawList.length > MAX_PROFILE_REPOS) {
          throw httpError(`Project repositoryUrls can have at most ${MAX_PROFILE_REPOS} repositories.`, 400);
        }
        if (rawSingle !== undefined && rawSingle !== null && rawSingle !== '') candidates.push(rawSingle);
        for (const item of rawList) candidates.push(item);
      }
    }
  } else if (rawSingle !== undefined) {
    if (rawSingle !== null && rawSingle !== '') candidates.push(rawSingle);
  }

  const seen = new Set();
  const out = [];
  for (const raw of candidates) {
    const clean = normalizeProfileRepositoryUrl(raw, { strict });
    if (!clean) continue;
    const key = canonicalRepoKey(clean);
    if (!key || seen.has(key)) continue;
    if (out.length >= MAX_PROFILE_REPOS) {
      if (strict) throw httpError(`Project repositoryUrls can have at most ${MAX_PROFILE_REPOS} repositories.`, 400);
      break;
    }
    seen.add(key);
    out.push(clean);
  }
  return out;
}

// Legacy projects may exist only as membership tags, including tool-only grants.
function connectionProjectIds(conn) {
  return [...(conn.profiles || []), ...Object.keys(conn.projectToolGrants || {})];
}

function validateProfileId(raw, { fallbackName = null } = {}) {
  let candidate;
  if (raw !== undefined && raw !== null && raw !== '') {
    if (typeof raw !== 'string') {
      throw httpError('Profile ID must be a string.', 400);
    }
    if (PROFILE_CONTROL_RE.test(raw)) {
      throw httpError('Profile ID contains invalid characters.', 400);
    }
    if (raw.trim().length > PROFILE_ID_MAX) {
      throw httpError(`Profile ID must be at most ${PROFILE_ID_MAX} characters.`, 400);
    }
    candidate = raw;
  } else if (fallbackName !== null) {
    candidate = fallbackName;
  } else {
    throw httpError('Profile ID is required.', 400);
  }
  const id = normalizeProfileTag(candidate);
  if (!id || FORBIDDEN_PROFILE_KEYS.has(id)) {
    throw httpError('Profile ID must contain letters or numbers.', 400);
  }
  if (id === 'all') {
    throw httpError('Profile ID "all" is reserved.', 400);
  }
  if (id.length > PROFILE_ID_MAX) {
    throw httpError(`Profile ID must be at most ${PROFILE_ID_MAX} characters.`, 400);
  }
  return id;
}

const PROFILE_APPEARANCE = {
  icon: ['smile', 'star', 'diamond', 'sun', 'leaf', 'briefcase'],
  color: ['slate', 'blue', 'green', 'purple', 'rose', 'amber'],
};
function profileAppearance(raw, strict = false) {
  const out = {};
  for (const [key, allowed] of Object.entries(PROFILE_APPEARANCE)) {
    if (allowed.includes(raw[key])) out[key] = raw[key];
    else if (strict && raw[key] !== undefined) throw httpError('Invalid profile ' + key + '.', 400);
  }
  return out;
}

// What Loop remembers of a Profile that it installed from a bundle (lib/profile-import.mjs): the hash of the bundle,
// the link that it came with, which local Connection and Skill answers each reference of the bundle, a short hash of
// each text, and a short line for each Connection item, so that the checklist still works when the bundle is gone.
// Only the owner writes it (updateProfile takes it from code, never from a request body). Names and ids only: no
// address with a secret, no value.
const INSTALL_REF_RE = /^[ck]\d{1,2}$/;
const INSTALL_TEXT_CTRL_RE = /[\0-\x1f\x7f]+/g;
const installText = (v, max) => (typeof v === 'string' ? v.replace(INSTALL_TEXT_CTRL_RE, ' ').trim().slice(0, max) : '');

export function normalizeProfileInstall(raw) {
  if (!isPlainObject(raw)) return null;
  const bundleHash = typeof raw.bundleHash === 'string' && /^sha256:[0-9a-f]{64}$/.test(raw.bundleHash) ? raw.bundleHash : '';
  if (!bundleHash) return null;
  const idMap = (value, keyRe, max) => {
    const out = {};
    if (!isPlainObject(value)) return out;
    for (const [k, v] of Object.entries(value).slice(0, max)) {
      const val = installText(v, 64);
      if (keyRe.test(k) && val && !FORBIDDEN_PROFILE_KEYS.has(k)) out[k] = val;
    }
    return out;
  };
  const items = (Array.isArray(raw.items) ? raw.items : []).slice(0, 15).flatMap((it) => {
    if (!isPlainObject(it) || !INSTALL_REF_RE.test(it.ref)) return [];
    const out = { ref: it.ref, kind: installText(it.kind, 12), name: installText(it.name, 80) };
    for (const field of ['catalogId', 'provider', 'app', 'host', 'transport', 'keyRef', 'keyName', 'header', 'authType', 'program', 'hint']) {
      const v = installText(it[field], 160);
      if (v) out[field] = v;
    }
    return out.kind ? [out] : [];
  });
  const keys = (Array.isArray(raw.keys) ? raw.keys : []).slice(0, 15).flatMap((k) => {
    if (!isPlainObject(k) || !INSTALL_REF_RE.test(k.ref)) return [];
    const finalName = installText(k.finalName, 80);
    return finalName ? [{ ref: k.ref, finalName, ...(INSTALL_REF_RE.test(k.for) ? { for: k.for } : {}) }] : [];
  });
  return {
    bundleHash,
    ...(/^[0-9a-f]{32}$/.test(raw.share) ? { share: raw.share } : {}),
    importedAt: typeof raw.importedAt === 'string' && raw.importedAt ? raw.importedAt.slice(0, 40) : new Date().toISOString(),
    complete: raw.complete === true,
    refs: idMap(raw.refs, INSTALL_REF_RE, 15),
    skills: idMap(raw.skills, /^[a-z0-9][a-z0-9-]{0,63}$/, 20),
    ...(isPlainObject(raw.texts) ? { texts: idMap(raw.texts, /^(instructions|skill [a-z0-9][a-z0-9-]{0,63})$/, 21) } : {}),
    items,
    keys,
  };
}

function normalizeProfileRecord(raw) {
  if (!isPlainObject(raw)) return null;
  const rawId = typeof raw.id === 'string' && !PROFILE_CONTROL_RE.test(raw.id) ? raw.id : '';
  const id = normalizeProfileTag(rawId);
  if (!id || id === 'all' || FORBIDDEN_PROFILE_KEYS.has(id)) return null;
  const rawName =
    typeof raw.name === 'string'
      ? raw.name.replace(/[\r\n\0]+/g, ' ').trim().slice(0, PROFILE_NAME_MAX)
      : '';
  const name = rawName || id;
  const description =
    typeof raw.description === 'string'
      ? raw.description.replace(/[\r\n\0]+/g, ' ').trim().slice(0, PROFILE_DESC_MAX)
      : '';
  const now = new Date().toISOString();
  const createdAt = typeof raw.createdAt === 'string' && raw.createdAt ? raw.createdAt : now;
  const updatedAt = typeof raw.updatedAt === 'string' && raw.updatedAt ? raw.updatedAt : createdAt;
  const repositoryUrls = resolveProfileRepositoryUrls(raw.repositoryUrls, raw.repositoryUrl, { strict: false });
  const instructions = normalizeProfileInstructions(raw.instructions);
  const lead = typeof raw.lead === 'string' && PROFILE_LEAD_RE.test(raw.lead) ? raw.lead : '';
  const sharePreferences = raw.sharePreferences === true;
  const install = normalizeProfileInstall(raw.install);
  return {
    id,
    name,
    description,
    ...(repositoryUrls.length ? { repositoryUrl: repositoryUrls[0], repositoryUrls } : {}),
    ...(instructions ? { instructions } : {}),
    ...(lead ? { lead } : {}),
    ...(sharePreferences ? { sharePreferences: true } : {}),
    ...(install ? { install } : {}),
    ...profileAppearance(raw),
    createdAt,
    updatedAt,
  };
}

function normalizeProfileRecords(rawList) {
  if (!Array.isArray(rawList)) return [];
  const seen = new Set();
  const out = [];
  for (const item of rawList) {
    if (out.length >= MAX_PROFILES) break;
    const record = normalizeProfileRecord(item);
    if (!record || seen.has(record.id)) continue;
    seen.add(record.id);
    out.push(record);
  }
  return out;
}

// Job Defaults: the service or tool that the owner wants for a kind of job, for example "Browser (signed-in)" →
// "Aside" or "SaaS apps" → "Composio". The owner writes them (GET/PUT/POST/DELETE /api/defaults), and an agent does when
// the user asks, with more limits (lib/mcp/handlers/job-defaults.mjs). An entry with `profile` holds in that Profile
// only and wins over the workspace entry for the same job. They head the Capability Map that agents read at startup
// (lib/mcp/capability-digest.mjs: buildCapabilityMap).
export const MAX_JOB_DEFAULTS = 40;
const JOB_DEFAULT_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;

function jobDefaultText(value, max) {
  return typeof value === 'string' ? value.replace(/[\0-\x1f\x7f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max) : '';
}

const jobDefaultSlot = (d) => `${d.profile || 'all'}\u0000${d.job.toLowerCase()}`;

function normalizeJobDefault(raw, { strict = false } = {}) {
  const fail = (message) => {
    if (strict) throw httpError(message, 400);
    return null;
  };
  if (!isPlainObject(raw)) return fail('Each job default must be an object with a job and a target.');
  const job = jobDefaultText(raw.job, 80);
  const target = jobDefaultText(raw.target, 80);
  if (!job) return fail('A job default needs a job, for example "Browser (signed-in)".');
  if (!target) return fail(`The job default "${job}" needs a target, for example the name of a connection.`);
  const note = jobDefaultText(raw.note, 200);
  const targetId = jobDefaultText(raw.targetId, 120);
  const targetType = raw.targetType === 'connection' || raw.targetType === 'skill' ? raw.targetType : '';
  let profile = '';
  if (raw.profile !== undefined && raw.profile !== null && raw.profile !== '' && raw.profile !== 'all') {
    profile = typeof raw.profile === 'string' && !PROFILE_CONTROL_RE.test(raw.profile) ? normalizeProfileTag(raw.profile) : '';
    if (!profile || profile === 'all') return fail(`The job default "${job}" names a profile that is not valid.`);
  }
  const given = typeof raw.id === 'string' ? raw.id.trim().toLowerCase() : '';
  const derived = `${profile ? `${profile}-` : ''}${job}`.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64);
  const id = JOB_DEFAULT_ID_RE.test(given) ? given : derived || 'job';
  return {
    id,
    job,
    target,
    ...(targetId ? { targetId } : {}),
    ...(targetType ? { targetType } : {}),
    ...(note ? { note } : {}),
    ...(profile ? { profile } : {}),
  };
}

function normalizeJobDefaults(rawList, { strict = false } = {}) {
  if (!Array.isArray(rawList)) return [];
  if (strict && rawList.length > MAX_JOB_DEFAULTS) {
    throw httpError(`A workspace keeps at most ${MAX_JOB_DEFAULTS} job defaults.`, 400);
  }
  const slots = new Set();
  const ids = new Set();
  const out = [];
  for (const item of rawList) {
    if (out.length >= MAX_JOB_DEFAULTS) break;
    const entry = normalizeJobDefault(item, { strict });
    if (!entry) continue;
    if (slots.has(jobDefaultSlot(entry))) {
      if (strict) throw httpError(`The job "${entry.job}" has two defaults${entry.profile ? ` in profile "${entry.profile}"` : ''}.`, 400);
      continue;
    }
    let id = entry.id;
    for (let n = 2; ids.has(id); n += 1) id = `${entry.id.slice(0, 60)}-${n}`;
    slots.add(jobDefaultSlot(entry));
    ids.add(id);
    out.push({ ...entry, id });
  }
  return out;
}

/** The Job Defaults that hold in `profile`: the workspace entries, each replaced by the Profile's entry for its job. */
export function effectiveJobDefaults(list, profile = 'all') {
  const target = normalizeProfileTag(profile) || 'all';
  const byJob = new Map();
  for (const d of Array.isArray(list) ? list : []) if (!d.profile) byJob.set(d.job.toLowerCase(), d);
  if (target !== 'all') {
    for (const d of Array.isArray(list) ? list : []) if (d.profile === target) byJob.set(d.job.toLowerCase(), d);
  }
  return [...byJob.values()];
}

function normalizeHeaders(headers) {
  const out = Object.create(null);
  if (!isPlainObject(headers)) return {};
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v !== 'string') continue;
    if (HEADER_CONTROL_RE.test(k) || HEADER_CONTROL_RE.test(v)) continue;
    const key = k.trim();
    const val = v.trim();
    if (!key || FORBIDDEN_KEYS.has(key.toLowerCase())) continue;
    if (val) out[key] = val;
  }
  return Object.fromEntries(Object.entries(out));
}

function validateHeadersStrict(headers) {
  if (!isPlainObject(headers)) {
    throw httpError('Headers must be a plain object.', 400);
  }
  const out = Object.create(null);
  for (const [k, v] of Object.entries(headers)) {
    if (typeof k !== 'string' || typeof v !== 'string') {
      throw httpError(`Header "${String(k)}" value must be a string.`, 400);
    }
    if (HEADER_CONTROL_RE.test(k) || HEADER_CONTROL_RE.test(v)) {
      throw httpError(`Header "${k.trim() || '(empty)'}" contains invalid CR/LF or NUL characters.`, 400);
    }
    const key = k.trim();
    const val = v.trim();
    if (FORBIDDEN_KEYS.has(key.toLowerCase())) {
      throw httpError(`Invalid header name "${key}".`, 400);
    }
    if (!key && val) {
      throw httpError('Header name must be a non-empty string.', 400);
    }
    if (key && val) out[key] = val;
  }
  return Object.fromEntries(Object.entries(out));
}

function normalizeEnv(env) {
  const out = Object.create(null);
  if (!isPlainObject(env)) return {};
  for (const [k, v] of Object.entries(env)) {
    const key = String(k).trim();
    if (!key || FORBIDDEN_KEYS.has(key.toLowerCase())) continue;
    if (typeof v !== 'string' || v.includes('\0') || key.includes('\0')) continue;
    out[key] = v;
  }
  return Object.fromEntries(Object.entries(out));
}

function validateEnvStrict(env) {
  if (!isPlainObject(env)) {
    throw httpError('Environment variables must be a plain object.', 400);
  }
  const out = Object.create(null);
  for (const [k, v] of Object.entries(env)) {
    if (typeof k !== 'string' || typeof v !== 'string') {
      throw httpError(`Environment variable "${String(k)}" value must be a string.`, 400);
    }
    const key = k.trim();
    if (!key || FORBIDDEN_KEYS.has(key.toLowerCase())) {
      throw httpError(`Invalid environment variable name "${k}".`, 400);
    }
    if (key.includes('\0') || v.includes('\0')) {
      throw httpError(`Environment variable "${key}" cannot contain NUL characters.`, 400);
    }
    out[key] = v;
  }
  return Object.fromEntries(Object.entries(out));
}

function normalizeArgs(args) {
  if (!Array.isArray(args)) return [];
  return args.filter((a) => typeof a === 'string' && !a.includes('\0'));
}

function validateArgsStrict(args) {
  if (!Array.isArray(args)) {
    throw httpError('Args must be an array of strings.', 400);
  }
  const out = [];
  for (const item of args) {
    if (typeof item !== 'string') {
      throw httpError('Every entry in args must be a string.', 400);
    }
    if (item.includes('\0')) {
      throw httpError('Args cannot contain NUL characters.', 400);
    }
    out.push(item);
  }
  return out;
}

function validateCwdStrict(cwd) {
  if (cwd === undefined || cwd === null) return null;
  if (typeof cwd !== 'string') {
    throw httpError('Working directory (cwd) must be a string.', 400);
  }
  if (cwd.includes('\0')) {
    throw httpError('Working directory (cwd) cannot contain NUL characters.', 400);
  }
  return cwd.trim() || null;
}

function validateAllowedToolsStrict(allowedTools) {
  if (allowedTools === undefined || allowedTools === null) return null;
  if (!Array.isArray(allowedTools)) {
    throw httpError('allowedTools must be an array of strings or null.', 400);
  }
  const seen = new Set();
  const out = [];
  for (const item of allowedTools) {
    if (typeof item !== 'string') {
      throw httpError('Every entry in allowedTools must be a string.', 400);
    }
    const val = item.trim();
    if (val && !seen.has(val)) {
      seen.add(val);
      out.push(val);
    }
  }
  return out;
}

function normalizeStringList(list) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const out = [];
  for (const item of list) {
    const val = String(item ?? '').trim();
    if (val && !seen.has(val)) {
      seen.add(val);
      out.push(val);
    }
  }
  return out;
}

export function normalizeToolAnnotations(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined;
  const out = {};
  if (typeof raw.title === 'string') {
    const title = raw.title.trim().slice(0, 120);
    if (title) out.title = title;
  }
  for (const key of TOOL_ANNOTATION_BOOLEAN_KEYS) {
    if (typeof raw[key] === 'boolean') {
      out[key] = raw[key];
    }
  }
  // The payment marks of a manifest (lib/policies.mjs, paymentToolSignal): they decide if Loop asks before the tool.
  if (typeof raw.paymentHint === 'boolean') out.paymentHint = raw.paymentHint;
  const loopKind = toolLoopKind(raw['x-loop-kind']);
  if (loopKind) out['x-loop-kind'] = loopKind;
  return Object.keys(out).length > 0 ? out : undefined;
}

/** A correct `x-loop-kind` value (a short lowercase word, such as "payment"), or ''. */
function toolLoopKind(raw) {
  const kind = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  return /^[a-z][a-z0-9_-]{0,31}$/.test(kind) ? kind : '';
}

/**
 * The annotations of a tool, with the payment marks that its manifest has in a different place (on the tool, or
 * in `_meta`) put into them. The annotations are the one part of a tool that Loop keeps as it is.
 */
function toolAnnotationsWithMarks(t) {
  const marks = {};
  for (const src of [t, t._meta, t.annotations]) {
    if (!src || typeof src !== 'object' || Array.isArray(src)) continue;
    if (typeof src.paymentHint === 'boolean') marks.paymentHint = src.paymentHint;
    if (toolLoopKind(src['x-loop-kind'])) marks['x-loop-kind'] = src['x-loop-kind'];
  }
  const base = t.annotations && typeof t.annotations === 'object' && !Array.isArray(t.annotations) ? t.annotations : {};
  return normalizeToolAnnotations({ ...base, ...marks });
}

const MAX_TOOL_NAME_CHARS = 256;
const MAX_TOOL_DESCRIPTION_CHARS = 4000;
const MAX_RESOURCE_URI_CHARS = 2048;
const MAX_RESOURCE_NAME_CHARS = 256;
const MAX_RESOURCE_MIME_TYPE_CHARS = 128;
const MAX_PROMPT_NAME_CHARS = 256;
const MAX_PROMPT_ARGS = 50;
const MAX_PROMPT_ARG_NAME_CHARS = 256;
const MAX_PROMPT_ARG_DESC_CHARS = 1000;
const MAX_PROMPT_ARGS_BYTES = 16 * 1024;

function normalizePromptArguments(rawArgs) {
  if (!Array.isArray(rawArgs)) return [];
  const out = [];
  let bytes = 2; // "[]"
  for (const raw of rawArgs) {
    if (out.length >= MAX_PROMPT_ARGS) break;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
    const name = typeof raw.name === 'string' ? raw.name.trim().slice(0, MAX_PROMPT_ARG_NAME_CHARS) : '';
    if (!name) continue;
    const entry = {
      name,
      ...(typeof raw.description === 'string' && raw.description
        ? { description: cleanUpstreamText(raw.description).slice(0, MAX_PROMPT_ARG_DESC_CHARS) }
        : {}),
      ...(typeof raw.required === 'boolean' ? { required: raw.required } : {}),
    };
    const size = Buffer.byteLength(JSON.stringify(entry), 'utf8') + (out.length > 0 ? 1 : 0);
    if (bytes + size > MAX_PROMPT_ARGS_BYTES) break;
    bytes += size;
    out.push(entry);
  }
  return out;
}

// Every catalog of upstream tools passes here on its way into the store and out of it (sync, API import, relay,
// hub, saved catalogs), so this is where upstream metadata loses its hidden characters (lib/upstream-text.mjs).
// A tool whose name has such characters is left out: the name is how Loop calls it upstream, so it cannot be
// changed, and a name that looks like another one is a way to spoof it.
function normalizeTools(tools) {
  if (!Array.isArray(tools)) return [];
  return tools
    .filter((t) => t && typeof t === 'object' && typeof t.name === 'string' && t.name.trim() && t.name.length <= MAX_TOOL_NAME_CHARS && !hasHiddenCharacters(t.name))
    .map((t) => {
      const annotations = cleanUpstreamSchema(toolAnnotationsWithMarks(t));
      const cleanTitle = cleanUpstreamText(t.title);
      const title = typeof cleanTitle === 'string' && cleanTitle.trim() ? cleanTitle.trim().slice(0, 200) : '';
      const cleanDesc = cleanUpstreamText(t.description);
      const rawDesc = typeof cleanDesc === 'string' && cleanDesc.trim() ? cleanDesc : title;
      const description = rawDesc.length > MAX_TOOL_DESCRIPTION_CHARS ? rawDesc.slice(0, MAX_TOOL_DESCRIPTION_CHARS) : rawDesc;
      const outputSchema =
        t.outputSchema && typeof t.outputSchema === 'object' && !Array.isArray(t.outputSchema)
          ? cleanUpstreamSchema(t.outputSchema)
          : undefined;
      // The OAuth scopes that the upstream says this tool needs (lib/mcp/tool-scopes.mjs).
      const requiredScopes = normalizeScopeList(t.requiredScopes);
      const acceptedScopes = requiredScopes.length > 0 ? normalizeScopeList(t.acceptedScopes) : [];
      return {
        name: t.name,
        ...(title ? { title } : {}),
        description,
        inputSchema:
          t.inputSchema && typeof t.inputSchema === 'object'
            ? cleanUpstreamSchema(t.inputSchema)
            : { type: 'object', properties: {} },
        ...(outputSchema ? { outputSchema } : {}),
        ...(annotations ? { annotations } : {}),
        ...(requiredScopes.length > 0 ? { requiredScopes } : {}),
        ...(acceptedScopes.length > 0 ? { acceptedScopes } : {}),
      };
    });
}

function normalizeResources(resources) {
  if (!Array.isArray(resources)) return [];
  return resources
    .filter((r) => r && typeof r === 'object' && typeof r.uri === 'string' && r.uri.trim() && r.uri.length <= MAX_RESOURCE_URI_CHARS)
    .map((r) => ({
      uri: r.uri,
      name: typeof r.name === 'string' ? cleanUpstreamText(r.name).slice(0, MAX_RESOURCE_NAME_CHARS) : '',
      description: typeof r.description === 'string' ? cleanUpstreamText(r.description).slice(0, MAX_TOOL_DESCRIPTION_CHARS) : '',
      mimeType: typeof r.mimeType === 'string' ? r.mimeType.slice(0, MAX_RESOURCE_MIME_TYPE_CHARS) : null,
    }));
}

function normalizePrompts(prompts) {
  if (!Array.isArray(prompts)) return [];
  return prompts
    .filter((p) => p && typeof p === 'object' && typeof p.name === 'string' && p.name.trim() && p.name.length <= MAX_PROMPT_NAME_CHARS)
    .map((p) => ({
      name: p.name,
      description: typeof p.description === 'string' ? cleanUpstreamText(p.description).slice(0, MAX_TOOL_DESCRIPTION_CHARS) : '',
      arguments: normalizePromptArguments(p.arguments),
    }));
}

function normalizeOAuth(oauth, { stripVaultBackedInline = false } = {}) {
  if (!oauth || typeof oauth !== 'object' || Array.isArray(oauth)) return null;
  const clientSecretVaultKey =
    typeof oauth.clientSecretVaultKey === 'string' && oauth.clientSecretVaultKey
      ? oauth.clientSecretVaultKey
      : null;
  const accessTokenVaultKey =
    typeof oauth.accessTokenVaultKey === 'string' && oauth.accessTokenVaultKey
      ? oauth.accessTokenVaultKey
      : null;
  const refreshTokenVaultKey =
    typeof oauth.refreshTokenVaultKey === 'string' && oauth.refreshTokenVaultKey
      ? oauth.refreshTokenVaultKey
      : null;
  const out = {
    clientId: oauth.clientId ?? null,
    clientSecret:
      stripVaultBackedInline && clientSecretVaultKey ? null : (oauth.clientSecret ?? null),
    clientSecretVaultKey,
    issuer: typeof oauth.issuer === 'string' && oauth.issuer ? oauth.issuer : null,
    tokenEndpoint: oauth.tokenEndpoint ?? null,
    callbackUrl: typeof oauth.callbackUrl === 'string' && oauth.callbackUrl ? oauth.callbackUrl : null,
    accessTokenVaultKey,
    refreshTokenVaultKey,
    expiresAt: oauth.expiresAt ?? null,
  };
  if (typeof oauth.grantId === 'string' && oauth.grantId) {
    out.grantId = oauth.grantId;
  }
  if (typeof oauth.boundOrigin === 'string' && oauth.boundOrigin) {
    out.boundOrigin = oauth.boundOrigin;
  }
  if (typeof oauth.boundSinkKey === 'string' && oauth.boundSinkKey) {
    out.boundSinkKey = oauth.boundSinkKey;
  }
  if (typeof oauth.issuedAt === 'number' && Number.isFinite(oauth.issuedAt) && oauth.issuedAt > 0) {
    out.issuedAt = oauth.issuedAt;
  }
  if (typeof oauth.ttlMs === 'number' && Number.isFinite(oauth.ttlMs) && oauth.ttlMs > 0) {
    out.ttlMs = oauth.ttlMs;
  }
  // The scopes that the upstream granted at sign-in (lib/mcp/tool-scopes.mjs). Absent: not known.
  if (Array.isArray(oauth.grantedScopes)) {
    out.grantedScopes = normalizeScopeList(oauth.grantedScopes);
    if (oauth.scopeSource === 'token' || oauth.scopeSource === 'requested') out.scopeSource = oauth.scopeSource;
  }
  if (typeof oauth.tokenEndpointAuthMethod === 'string' && oauth.tokenEndpointAuthMethod) {
    out.tokenEndpointAuthMethod = oauth.tokenEndpointAuthMethod;
  }
  // The provider of the registry (lib/oauth-providers.mjs) and a grant made with the OAuth app of this
  // deployment: the refresh and the disconnect read the client secret from the deployment, not from the Vault.
  if (typeof oauth.provider === 'string' && /^[a-z][a-z0-9-]{0,39}$/.test(oauth.provider)) {
    out.provider = oauth.provider;
  }
  if (oauth.clientOrigin === 'deployment') {
    out.clientOrigin = 'deployment';
  }
  // RFC 7009: where a disconnect tells the sign-in server to end the grant.
  if (typeof oauth.revocationEndpoint === 'string' && /^https?:\/\//i.test(oauth.revocationEndpoint) && oauth.revocationEndpoint.length <= 2048) {
    out.revocationEndpoint = oauth.revocationEndpoint;
  }
  // Preserve legacy inline tokens prior to vault migration (stripped on update once vault-backed).
  if (
    typeof oauth.accessToken === 'string' &&
    oauth.accessToken &&
    !(stripVaultBackedInline && accessTokenVaultKey)
  ) {
    out.accessToken = oauth.accessToken;
  }
  if (
    typeof oauth.refreshToken === 'string' &&
    oauth.refreshToken &&
    !(stripVaultBackedInline && refreshTokenVaultKey)
  ) {
    out.refreshToken = oauth.refreshToken;
  }
  return out;
}

const CREDENTIAL_HEALTH_STATUSES = new Set(['ok', 'failing', 'invalid', 'revoked', 'exhausted']);

// What the background credential sweep (lib/credential-refresh.mjs) last found for a connection. It holds
// no secret: states, times, counters and one short reason. Readiness reads it and calls no provider.
function normalizeCredentialHealth(raw) {
  if (!isPlainObject(raw) || !CREDENTIAL_HEALTH_STATUSES.has(raw.status)) return null;
  const time = (value) => (typeof value === 'string' && value.length <= 40 && Number.isFinite(Date.parse(value)) ? value : null);
  const out = { status: raw.status, checkedAt: time(raw.checkedAt) || new Date().toISOString() };
  for (const field of ['lastOkAt', 'firstFailureAt', 'lastFailureAt', 'nextAttemptAt', 'testedAt']) {
    const value = time(raw[field]);
    if (value) out[field] = value;
  }
  const failures = Number(raw.failures);
  out.failures = Number.isInteger(failures) && failures > 0 ? Math.min(failures, 100_000) : 0;
  for (const [field, max] of [['check', 24], ['reason', 40], ['grantId', 64]]) {
    if (typeof raw[field] === 'string' && raw[field]) out[field] = raw[field].replace(/[\x00-\x1f\x7f]+/g, ' ').slice(0, max);
  }
  if (typeof raw.detail === 'string' && raw.detail) out.detail = raw.detail.replace(/[\x00-\x1f\x7f]+/g, ' ').slice(0, 200);
  return out;
}

function normalizeDescription(raw) {
  if (typeof raw !== 'string') return '';
  return raw.replace(/\s+/g, ' ').trim().slice(0, 500);
}

function normalizeServerInstructions(raw) {
  if (typeof raw !== 'string') return '';
  return cleanUpstreamText(raw).trim().slice(0, 4000);
}

function validateHttpUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw httpError('Enter a valid http(s) URL.', 400);
  }
  const clean = rawUrl.trim();
  let parsed;
  try {
    parsed = new URL(clean);
  } catch {
    throw httpError('Enter a valid http(s) URL.', 400);
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw httpError('URL must use http or https.', 400);
  }
  return parsed.href.replace(
    /%7[Bb]%7[Bb]vault(?:%3[Aa]|:)([A-Za-z0-9_.-]{1,100})%7[Dd]%7[Dd]/g,
    '{{vault:$1}}',
  );
}

function resolveTransport(input) {
  const explicit = input.transport ?? input.type;
  if (explicit !== undefined && explicit !== null && String(explicit).trim() !== '') {
    const mapped = normalizeTransport(explicit);
    if (!mapped || !VALID_TRANSPORTS.has(mapped)) {
      throw httpError('Transport must be "http", "sse", or "stdio".', 400);
    }
    return mapped;
  }
  const hasCommand = typeof input.command === 'string' && input.command.trim().length > 0;
  const hasUrl = typeof input.url === 'string' && input.url.trim().length > 0;
  return hasCommand && !hasUrl ? 'stdio' : 'http';
}

function normalizeAccountLabel(raw) {
  if (typeof raw !== 'string') return '';
  return raw.replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 60);
}

function normalizeAgentNote(raw) {
  if (typeof raw !== 'string') return '';
  return raw.replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 280);
}

// The sign-in that Loop looked up, and the account name that it found (lib/connection-whose.mjs).
function normalizeWhose(raw) {
  if (!isPlainObject(raw) || typeof raw.signIn !== 'string' || !raw.signIn) return null;
  const label = normalizeAccountLabel(raw.label);
  return { signIn: raw.signIn.slice(0, 120), ...(label ? { label } : {}) };
}

// Where Loop found an account that it added from an agent's own settings: the agent, the settings file
// (home-relative, as the import showed it) and when. Null when the owner added the account another way.
function normalizeConnectionSource(raw, { stampNow = false } = {}) {
  if (!isPlainObject(raw)) return null;
  const agent = typeof raw.agent === 'string' ? raw.agent.replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 80) : '';
  if (!agent) return null;
  const filePath = typeof raw.path === 'string' ? raw.path.replace(/[\x00-\x1f\x7f]+/g, '').trim().slice(0, 512) : '';
  const parsed = typeof raw.addedAt === 'string' ? Date.parse(raw.addedAt) : NaN;
  const addedAt = Number.isFinite(parsed) ? new Date(parsed).toISOString() : stampNow ? new Date().toISOString() : null;
  return { agent, path: filePath || null, ...(addedAt ? { addedAt } : {}) };
}

// Every service key an account may be put in: the service of each account and each saved connection.
function knownServiceKeys(config) {
  const keys = new Set();
  for (const m of Array.isArray(config?.mcps) ? config.mcps : []) keys.add(serviceKeyOf(m));
  for (const s of Array.isArray(config?.savedServices) ? config.savedServices : []) keys.add(s.key);
  return keys;
}

// The owner put an account in a connection (`serviceKey`): it must name a connection of this workspace.
// The key that the address of the account gives is always allowed, and is then not stored.
function resolveRequestedServiceKey(config, entry, raw) {
  if (raw === undefined) return undefined;
  if (raw === null || raw === '') return '';
  if (typeof raw !== 'string') throw httpError('serviceKey must be a string or null.', 400);
  const key = normalizeServiceKeyValue(raw);
  if (!key) return '';
  if (key === derivedServiceKeyOf(entry)) return '';
  if (!knownServiceKeys(config).has(key)) {
    throw httpError(`Unknown connection "${key.slice(0, 80)}": choose a connection of this workspace.`, 400);
  }
  return key;
}

// An update that sets `serviceKey`: check it against the workspace, then keep it or drop it on `next`.
function checkServiceKeyPatch(config, next, patch) {
  if (patch?.serviceKey === undefined) return;
  const chosen = resolveRequestedServiceKey(config, next, patch.serviceKey);
  if (chosen) next.serviceKey = chosen;
  else delete next.serviceKey;
}

function normalizeAccountChoice(raw) {
  if (!isPlainObject(raw)) return {};
  const out = {};
  for (const [k, v] of Object.entries(raw)) {
    if (typeof k !== 'string' || typeof v !== 'string') continue;
    const key = k.trim().slice(0, 200);
    const val = v.trim().slice(0, 120);
    if (!key || !val || FORBIDDEN_KEYS.has(key.toLowerCase())) continue;
    out[key] = val;
  }
  return out;
}

// How Loop shows each Connection to an Agent (GLOSSARY.md: Mount; lib/mcp/surface-compiler.mjs), by Connection
// id: `yield` or `coexist`. `mount` is the default and is not stored. Only the Owner changes it.
export const AGENT_MOUNT_MODES = new Set(['yield', 'coexist']);

export function normalizeAgentMounts(raw) {
  if (!isPlainObject(raw)) return null;
  const out = {};
  let count = 0;
  for (const [k, v] of Object.entries(raw)) {
    if (count >= MAX_AGENT_MOUNTS) break;
    const key = typeof k === 'string' ? k.trim().slice(0, 120) : '';
    if (!key || FORBIDDEN_KEYS.has(key.toLowerCase()) || !AGENT_MOUNT_MODES.has(v)) continue;
    out[key] = v;
    count += 1;
  }
  return count ? out : null;
}

function normalizeOwnerName(raw) {
  if (typeof raw !== 'string') return '';
  return raw
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 80);
}

function normalizeSettings(raw) {
  const defaultProfile =
    raw && typeof raw.defaultProfile === 'string'
      ? normalizeProfileTag(raw.defaultProfile) || DEFAULT_SETTINGS.defaultProfile
      : DEFAULT_SETTINGS.defaultProfile;
  // Each /mcp caller needs an agent key or an OAuth sign-in. A stored `false` from an older Loop does not count.
  const requireAgentToken = true;
  const paused = raw && typeof raw.paused === 'boolean' ? raw.paused : DEFAULT_SETTINGS.paused;
  const accessSets = normalizeAccessSets(raw?.accessSets);
  const rawRefreshDays = raw?.oauthRefreshTtlDays;
  const oauthRefreshTtlDays =
    Number.isInteger(rawRefreshDays) && rawRefreshDays >= 1 && rawRefreshDays <= 3650
      ? rawRefreshDays
      : null;
  const ownerName = normalizeOwnerName(raw?.ownerName);
  return {
    defaultProfile,
    requireAgentToken,
    paused,
    ...(raw?.activityFacts === true ? { activityFacts: true } : {}),
    ...(Number.isFinite(Date.parse(raw?.notesSeenAt)) ? { notesSeenAt: raw.notesSeenAt } : {}),
    ...(oauthRefreshTtlDays !== null ? { oauthRefreshTtlDays } : {}),
    ...(accessSets.length > 0 ? { accessSets } : {}),
    ...(ownerName ? { ownerName } : {}),
  };
}

function publicSettings(settings) {
  const ownerName = normalizeOwnerName(settings?.ownerName);
  return {
    defaultProfile: settings.defaultProfile,
    requireAgentToken: settings.requireAgentToken,
    paused: Boolean(settings.paused),
    // Activity says who, what and how much (lib/activity-facts.mjs). Absent: off.
    ...(settings.activityFacts === true ? { activityFacts: true } : {}),
    // The time of the newest note that the owner looked at: the notes that agents wrote since then are new.
    ...(settings.notesSeenAt ? { notesSeenAt: settings.notesSeenAt } : {}),
    // Absent: permanent refresh tokens (default). Present: explicit TTL in days (1..3650).
    ...(Number.isInteger(settings.oauthRefreshTtlDays) && settings.oauthRefreshTtlDays >= 1
      ? { oauthRefreshTtlDays: settings.oauthRefreshTtlDays }
      : {}),
    ...(Array.isArray(settings.accessSets) ? { accessSets: settings.accessSets } : {}),
    ...(ownerName ? { ownerName } : {}),
  };
}

function filedProject(raw) {
  const id = typeof raw === 'string' && !PROFILE_CONTROL_RE.test(raw) ? normalizeProfileTag(raw) : '';
  return id && id !== 'all' ? id : null;
}

function canonicalValue(value) {
  if (Array.isArray(value)) return value.map(canonicalValue);
  if (isPlainObject(value)) {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) out[key] = canonicalValue(value[key]);
    }
    return out;
  }
  return value;
}

export function normalizeAgentModules(raw) {
  if (raw === undefined || raw === null) return null;
  if (!isPlainObject(raw)) return null;
  const out = {};
  let hasAny = false;
  for (const key of AGENT_MODULE_KEYS) {
    if (typeof raw[key] === 'boolean') {
      out[key] = raw[key];
      hasAny = true;
    }
  }
  return hasAny ? out : null;
}

function validateAgentModules(raw) {
  if (raw === undefined || raw === null) return;
  if (!isPlainObject(raw)) {
    throw httpError('modules must be an object or null.', 400);
  }
  for (const [key, val] of Object.entries(raw)) {
    if (!AGENT_MODULE_KEY_SET.has(key) && !LEGACY_AGENT_MODULE_KEYS.includes(key)) {
      throw httpError(`Unknown module "${key}". Allowed: ${AGENT_MODULE_KEYS.join(', ')}.`, 400);
    }
    if (typeof val !== 'boolean') {
      throw httpError(`Module "${key}" must be a boolean.`, 400);
    }
  }
}

function normalizeApprovalTtlSeconds(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < MIN_APPROVAL_TTL_SECONDS || n > MAX_APPROVAL_TTL_SECONDS) return null;
  return n;
}

function validateApprovalTtlSeconds(raw) {
  if (raw === undefined || raw === null) return;
  if (typeof raw !== 'number' || !Number.isInteger(raw) || raw < MIN_APPROVAL_TTL_SECONDS || raw > MAX_APPROVAL_TTL_SECONDS) {
    throw httpError(`approvalTtlSeconds must be an integer between ${MIN_APPROVAL_TTL_SECONDS} and ${MAX_APPROVAL_TTL_SECONDS}, or null.`, 400);
  }
}

function validateHostApprovalDelegation(raw) {
  if (raw === undefined || raw === null) return;
  if (typeof raw !== 'string' || !AGENT_HOST_APPROVAL_DELEGATION_SET.has(raw)) {
    throw httpError(`hostApprovalDelegation must be one of: ${AGENT_HOST_APPROVAL_DELEGATIONS.join(', ')}.`, 400);
  }
}

function normalizeAgent(raw, existing = []) {
  const name = String(raw?.name || '').trim().slice(0, 80) || 'Agent';
  const id =
    typeof raw?.id === 'string' && /^[a-z0-9_]+$/.test(raw.id) ? raw.id : uniqueId(name, existing);
  const kind = AGENT_KIND_SET.has(raw?.kind) ? raw.kind : 'other';
  const mode = AGENT_MODES.has(raw?.mode) ? raw.mode : 'default';
  const toolMode = AGENT_TOOL_MODE_SET.has(raw?.toolMode) ? raw.toolMode : 'gateway';
  const profile = normalizeProfileTag(raw?.profile) || 'all';
  // Old records keep their limits as plain fields: an Agent of a Fleet never managed Loop and stayed off while
  // frozen; an Agent with low trust did not manage Loop and only read Memory. The old fields go on the next write.
  const legacyFleet = typeof raw?.fleetId === 'string' && raw.fleetId.length > 0;
  const legacyLowTrust = raw?.trustLevel === 'low';
  const frozen = legacyFleet && Boolean(raw?.frozen);
  // An Agent with low trust (it reads input from outside) also could not use a Personal credential. That limit
  // has its own field now (lib/credential-modes.mjs), so that the next write does not remove it.
  const noPersonalCredentials = legacyLowTrust || raw?.noPersonalCredentials === true;
  // The old Loop froze an Agent of a Fleet when its key looked stolen, and only a new key started it again. The
  // record has no `frozen` after the upgrade, so the old keys go: "Turn on" must not make a stolen key work.
  const stolenKey = legacyFleet && raw?.frozen?.reason === 'compromise_suspected';
  const canManage = legacyFleet || legacyLowTrust ? false : Boolean(raw?.canManage);
  const chosenMemory = AGENT_MEMORY_ACCESS.has(raw?.memoryAccess)
    ? normalizeMemoryAccess(raw.memoryAccess)
    : canManage
      ? 'read_write'
      : 'read';
  const memoryAccess = legacyLowTrust && chosenMemory === 'read_write' ? 'read' : chosenMemory;
  return {
    id,
    name,
    kind,
    profile,
    // The drawer that Home shows this agent in. It never limits what the agent can reach; `profile` does.
    project: filedProject(raw?.project),
    picture: normalizePicture(raw?.picture),
    mode,
    toolMode,
    ...(normalizeAgentModules(raw?.modules) ? { modules: normalizeAgentModules(raw.modules) } : {}),
    canManage,
    memoryAccess,
    ...(noPersonalCredentials ? { noPersonalCredentials: true } : {}),
    // The Memory switch (lib/memory.mjs: memoryIsOff).
    ...(raw?.memoryOff === true ? { memoryOff: true } : {}),
    secrets: normalizeStringList(raw?.secrets)
      .filter((k) => AGENT_SECRET_KEY_PATTERN.test(k) && !k.startsWith('__'))
      .slice(0, MAX_SECRETS_PER_AGENT),
    allowedConnections: normalizeOptionalAllowlist(raw?.allowedConnections),
    ...(raw?.toolGrants != null ? { toolGrants: raw.toolGrants } : {}),
    allowedSkills: normalizeOptionalAllowlist(raw?.allowedSkills),
    accessSet: typeof raw?.accessSet === 'string' && raw.accessSet.trim() ? raw.accessSet.trim().toLowerCase().slice(0, 64) : null,
    approvalMode: AGENT_APPROVAL_MODES.includes(raw?.approvalMode) ? raw.approvalMode : null,
    ...(normalizeApprovalTtlSeconds(raw?.approvalTtlSeconds) !== null ? { approvalTtlSeconds: normalizeApprovalTtlSeconds(raw.approvalTtlSeconds) } : {}),
    ...(raw?.hostApprovalDelegation === 'low_risk_ask' ? { hostApprovalDelegation: 'low_risk_ask' } : {}),
    accountChoice: normalizeAccountChoice(raw?.accountChoice),
    ...(normalizeAgentMounts(raw?.mounts) ? { mounts: normalizeAgentMounts(raw.mounts) } : {}),
    rateLimitPerMin: Number.isInteger(raw?.rateLimitPerMin) && raw.rateLimitPerMin > 0 ? Math.min(raw.rateLimitPerMin, 10_000) : null,
    ...(typeof raw?.parentAgentId === 'string' && /^[a-z0-9_]{1,64}$/.test(raw.parentAgentId.trim()) ? { parentAgentId: raw.parentAgentId.trim() } : {}),
    ...(raw?.ephemeral === true ? { ephemeral: true } : {}),
    ...(typeof raw?.expiresAt === 'string' && Number.isFinite(Date.parse(raw.expiresAt)) ? { expiresAt: raw.expiresAt } : {}),
    ...(typeof raw?.instructions === 'string' && raw.instructions.trim() ? { instructions: raw.instructions.trim().slice(0, 8000) } : {}),
    ...(Array.isArray(raw?.pinnedSkills) && raw.pinnedSkills.length > 0 ? { pinnedSkills: normalizeStringList(raw.pinnedSkills).slice(0, 32) } : {}),
    enabled: frozen ? false : raw?.enabled !== undefined ? Boolean(raw.enabled) : true,
    oauthClientId: typeof raw?.oauthClientId === 'string' && raw.oauthClientId.trim() ? raw.oauthClientId.trim() : null,
    tokenHash: typeof raw?.tokenHash === 'string' && !stolenKey ? raw.tokenHash : null,
    tokenHashes: Array.isArray(raw?.tokenHashes) && !stolenKey ? raw.tokenHashes.filter((h) => typeof h === 'string' && h.length > 0).slice(-20) : [],
    tokenExpiries: (() => {
      if (stolenKey || !raw?.tokenExpiries || typeof raw.tokenExpiries !== 'object' || Array.isArray(raw.tokenExpiries)) return {};
      const out = {};
      for (const [h, exp] of Object.entries(raw.tokenExpiries)) {
        if (typeof h === 'string' && h.length > 0 && Number.isFinite(Number(exp))) {
          out[h] = Number(exp);
        }
      }
      return out;
    })(),
    tokenHint: typeof raw?.tokenHint === 'string' && !stolenKey ? raw.tokenHint : null,
    // When each key was made (ms), for the key list of the agent page. Keys from before this field have none.
    tokenIssuedAt: (() => {
      if (stolenKey || !raw?.tokenIssuedAt || typeof raw.tokenIssuedAt !== 'object' || Array.isArray(raw.tokenIssuedAt)) return {};
      const live = new Set([raw?.tokenHash, ...(Array.isArray(raw?.tokenHashes) ? raw.tokenHashes : [])].filter(Boolean));
      const out = {};
      for (const [h, at] of Object.entries(raw.tokenIssuedAt)) {
        if (live.has(h) && Number.isFinite(Number(at))) out[h] = Number(at);
      }
      return out;
    })(),
    // The computer that a key is on, when the `loop` command there said its name (lib/agents.mjs: computerNameOf).
    ...(!stolenKey && isPlainObject(raw?.tokenPlaces) ? {
      tokenPlaces: Object.fromEntries(Object.entries(raw.tokenPlaces)
        .filter(([h, name]) => typeof name === 'string' && name && [raw.tokenHash].concat(raw.tokenHashes).includes(h))),
    } : {}),
    createdAt: typeof raw?.createdAt === 'string' ? raw.createdAt : new Date().toISOString(),
  };
}

// What a new agent may do when nobody chose: save memories, and manage Connections (local commands,
// address changes and deletes still ask the owner). An agent that the owner limited to a Project or
// to picked items does not manage Connections. A stored agent keeps the rights that it has.
export function newAgentRights(input) {
  const limited =
    (normalizeProfileTag(input?.profile) || 'all') !== 'all' ||
    Array.isArray(input?.allowedConnections) ||
    Array.isArray(input?.allowedSkills);
  return {
    canManage: input?.canManage === undefined ? !limited : input.canManage,
    memoryAccess: input?.memoryAccess === undefined ? 'read_write' : input.memoryAccess,
  };
}

// Catalog search tools are shown at the top level unless the owner has chosen their own pins.
export function defaultPinnedTools(tools) {
  return (Array.isArray(tools) ? tools : [])
    .map((t) => (typeof t === 'string' ? t : t?.name))
    .filter((name) => typeof name === 'string' && /(^|_)(catalog_search|search_catalog)$/i.test(name))
    .slice(0, 2);
}

const ACCEPTED_ACCESS = Symbol('synced access revision');

function stampAccess(previous, next) {
  if (previous.enabled === next.enabled && JSON.stringify(previous.allowedTools) === JSON.stringify(next.allowedTools)
      && JSON.stringify(previous.disabledTools) === JSON.stringify(next.disabledTools)) return;
  const counter = parseInt(previous.accessRevision?.split(':')[1] || '0', 16) + 1;
  next.accessRevision = '00000000:' + counter.toString(16).padStart(12, '0') + ':' + randomBytes(12).toString('hex');
}

// The pins in effect: the owner's own list once they have set one (even an empty one), and the
// defaults until then. Defaults are worked out here and never saved, so they cannot overwrite a choice.
export function effectivePinnedTools(conn) {
  const saved = Array.isArray(conn?.pinnedTools) ? conn.pinnedTools : [];
  if (conn?.pinsCustomized === true || saved.length > 0) return saved;
  return defaultPinnedTools(Array.isArray(conn?.tools) ? conn.tools : conn?.toolNames);
}

// Icons a connection declares about itself (MCP serverInfo.icons): an https address or an inline image.
function normalizeServerIcons(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const icon of raw) {
    const src = typeof icon?.src === 'string' ? icon.src.trim() : '';
    if (!src || src.length > 350_000) continue;
    if (!/^https:\/\//i.test(src) && !/^data:image\/(png|jpeg|jpg|gif|webp|svg\+xml);/i.test(src)) continue;
    out.push({
      src,
      ...(typeof icon.mimeType === 'string' ? { mimeType: icon.mimeType.slice(0, 60) } : {}),
      ...(Array.isArray(icon.sizes) ? { sizes: icon.sizes.filter((x) => typeof x === 'string').slice(0, 8).map((x) => x.slice(0, 20)) } : {}),
      ...(icon.theme === 'light' || icon.theme === 'dark' ? { theme: icon.theme } : {}),
    });
    if (out.length >= 6) break;
  }
  return out;
}

function normalizeWebsiteUrl(raw) {
  if (typeof raw !== 'string' || !/^https?:\/\//i.test(raw.trim())) return null;
  try {
    return new URL(raw.trim()).href.slice(0, 500);
  } catch {
    return null;
  }
}

function normalizeSyncFailures(value) {
  return Number.isInteger(value) && value > 0 ? value : 0;
}

function normalizeSyncWarnings(raw) {
  if (!Array.isArray(raw)) return [];
  const seen = new Set();
  const out = [];
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    const val = item.trim().slice(0, 500);
    if (val && !seen.has(val)) {
      seen.add(val);
      out.push(val);
    }
    if (out.length >= 20) break;
  }
  return out;
}

function isSafeCatalogId(connId) {
  return typeof connId === 'string' && SAFE_CATALOG_ID_RE.test(connId);
}

function resolveCatalogPath(catalogsDir, connId) {
  if (!isSafeCatalogId(connId)) {
    throw httpError('Invalid connection ID for catalog path.', 400);
  }
  const base = path.resolve(catalogsDir);
  const full = path.resolve(base, `${connId}.json`);
  if (path.dirname(full) !== base) {
    throw httpError('Invalid connection ID for catalog path.', 400);
  }
  return full;
}

function emptyCatalog() {
  return {
    tools: [],
    resources: [],
    prompts: [],
    skills: [],
    serverInstructions: '',
    syncWarnings: [],
    syncVersion: 0,
  };
}

function normalizeCatalog(raw) {
  if (!isPlainObject(raw)) return emptyCatalog();
  return {
    tools: normalizeTools(raw.tools),
    resources: normalizeResources(raw.resources),
    prompts: normalizePrompts(raw.prompts),
    skills: normalizeUpstreamSkills(raw.skills),
    serverInstructions: normalizeServerInstructions(raw.serverInstructions),
    syncWarnings: normalizeSyncWarnings(raw.syncWarnings),
    syncVersion: Number.isInteger(raw.syncVersion) && raw.syncVersion > 0 ? raw.syncVersion : 0,
  };
}

function extractCatalog(conn) {
  return normalizeCatalog({
    tools: conn?.tools,
    resources: conn?.resources,
    prompts: conn?.prompts,
    skills: conn?.skills,
    serverInstructions: conn?.serverInstructions,
    syncWarnings: conn?.syncWarnings,
    syncVersion: conn?.syncVersion,
  });
}

function isEmptyCatalog(catalog) {
  return (
    catalog.tools.length === 0 &&
    catalog.resources.length === 0 &&
    catalog.prompts.length === 0 &&
    (!Array.isArray(catalog.skills) || catalog.skills.length === 0) &&
    catalog.serverInstructions === '' &&
    catalog.syncWarnings.length === 0 &&
    catalog.syncVersion === 0
  );
}

function catalogsEqual(a, b) {
  return JSON.stringify(a) === JSON.stringify(b);
}

function hasInlineCatalogFields(raw) {
  if (!isPlainObject(raw)) return false;
  for (const field of CATALOG_FIELDS) {
    if (raw[field] !== undefined) return true;
  }
  return false;
}

function extractToolNames(list) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const out = [];
  for (const item of list) {
    const name =
      typeof item === 'string'
        ? item.trim()
        : item && typeof item === 'object' && typeof item.name === 'string'
          ? item.name.trim()
          : '';
    if (name && !seen.has(name)) {
      seen.add(name);
      out.push(name);
    }
  }
  return out;
}

function toHotConnection(conn) {
  const hot = { ...conn };
  const toolNames = Array.isArray(conn?.tools)
    ? extractToolNames(conn.tools)
    : extractToolNames(conn?.toolNames);
  for (const field of CATALOG_FIELDS) {
    delete hot[field];
  }
  delete hot.toolPins;
  delete hot.heldTools;
  hot.toolNames = toolNames;
  return hot;
}

function applyCatalogToConnection(conn, catalog) {
  const hydrated = {
    ...conn,
    tools: catalog.tools,
    resources: catalog.resources,
    prompts: catalog.prompts,
    skills: Array.isArray(catalog.skills) ? catalog.skills : [],
    serverInstructions: catalog.serverInstructions,
    syncVersion: catalog.syncVersion,
  };
  delete hydrated.toolNames;
  if (catalog.syncWarnings.length > 0) {
    hydrated.syncWarnings = catalog.syncWarnings;
  } else {
    delete hydrated.syncWarnings;
  }
  delete hydrated.toolPins;
  delete hydrated.heldTools;
  return hydrated;
}

function normalizeHotConnection(raw, existing = []) {
  const name = String(raw?.name || raw?.id || 'MCP').trim() || 'MCP';
  const id =
    isValidConnectionId(raw?.id) && !existing.some((m) => m.id === raw.id)
      ? raw.id
      : uniqueId(name, existing);

  let transport = 'http';
  try {
    transport = resolveTransport(raw || {});
  } catch {
    transport = raw?.command && !raw?.url ? 'stdio' : 'http';
  }

  const isStdio = transport === 'stdio';
  const isHub = transport === 'hub';
  const url =
    isStdio || isHub ? null : typeof raw?.url === 'string' && raw.url.trim() ? raw.url.trim() : null;
  const command = isStdio
    ? typeof raw?.command === 'string' && raw.command.trim()
      ? raw.command.trim()
      : null
    : null;
  const hubProvider = normalizeHubProvider(raw?.hubProvider);
  const hubApp = normalizeHubApp(raw?.hubApp, hubProvider);
  const parentConnectionId = typeof raw?.parentConnectionId === 'string' && raw.parentConnectionId.trim()
    ? raw.parentConnectionId.trim().slice(0, 80)
    : '';
  const hubAccountId = typeof raw?.hubAccountId === 'string' && raw.hubAccountId.trim()
    ? raw.hubAccountId.replace(/[\x00-\x1f\x7f]+/g, '').trim().slice(0, 120)
    : '';
  const hubMaxCostUsd = normalizeHubMaxCostUsd(raw?.hubMaxCostUsd);
  const hubToolMap = isPlainObject(raw?.hubToolMap) ? normalizeHubToolMap(raw.hubToolMap, hubProvider, { hubApp }) : null;
  const hubMeta = isPlainObject(raw?.hubMeta)
    ? Object.fromEntries(
        Object.entries(raw.hubMeta)
          .filter(([k, v]) => typeof k === 'string' && !['__proto__', 'constructor', 'prototype'].includes(k) && (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'))
          .slice(0, 16)
          .map(([k, v]) => [k.slice(0, 48), typeof v === 'string' ? v.slice(0, 200) : v]),
      )
    : null;

  const inlineCatalog = hasInlineCatalogFields(raw) ? extractCatalog(raw) : null;
  const toolNames = inlineCatalog
    ? extractToolNames(inlineCatalog.tools)
    : extractToolNames(raw?.toolNames);
  const pinnedTools = normalizeStringList(raw?.pinnedTools);

  const hot = {
    id,
    name,
    description: normalizeDescription(raw?.description),
    ...(normalizeAccountLabel(raw?.accountLabel) ? { accountLabel: normalizeAccountLabel(raw?.accountLabel) } : {}),
    ...(raw?.defaultAccount === true ? { defaultAccount: true } : {}),
    ...(raw?.explicitAgentsOnly === true ? { explicitAgentsOnly: true } : {}),
    ...(raw?.connectLinkNotice === true ? { connectLinkNotice: true } : {}),
    ...(normalizeServiceKeyValue(raw?.serviceKey) ? { serviceKey: normalizeServiceKeyValue(raw.serviceKey) } : {}),
    ...(normalizeConnectionSource(raw?.source) ? { source: normalizeConnectionSource(raw.source) } : {}),
    ...(normalizeAgentNote(raw?.agentNote) ? { agentNote: normalizeAgentNote(raw?.agentNote) } : {}),
    ...(typeof raw?.specUrl === 'string' && raw.specUrl.trim() ? { specUrl: raw.specUrl.trim().slice(0, 2048) } : {}),
    ...(isPlainObject(raw?.apiOperations) ? { apiOperations: structuredClone(raw.apiOperations) } : {}),
    ...(parentConnectionId ? { parentConnectionId } : {}),
    ...(hubProvider ? { hubProvider } : {}),
    ...(hubApp ? { hubApp } : {}),
    ...(hubAccountId ? { hubAccountId } : {}),
    ...(hubMaxCostUsd !== null ? { hubMaxCostUsd } : {}),
    ...(hubToolMap && Object.keys(hubToolMap).length ? { hubToolMap } : {}),
    ...(hubMeta && Object.keys(hubMeta).length ? { hubMeta } : {}),
    serverIcons: normalizeServerIcons(raw?.serverIcons),
    websiteUrl: normalizeWebsiteUrl(raw?.websiteUrl),
    ...(typeof raw?.serverVersion === 'string' && raw.serverVersion.trim()
      ? { serverVersion: raw.serverVersion.replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 80) }
      : {}),
    transport,
    url,
    headers: isStdio || isHub ? {} : normalizeHeaders(raw?.headers),
    command,
    args: isStdio ? normalizeArgs(raw?.args) : [],
    env: isStdio ? normalizeEnv(raw?.env) : {},
    cwd: isStdio && typeof raw?.cwd === 'string' && raw.cwd.trim() ? raw.cwd.trim() : null,
    // The full path of the program when the Connection was saved (lib/connection-admission.mjs).
    ...(isStdio && normalizeProgramPath(raw?.programPath)
      ? { programPath: normalizeProgramPath(raw.programPath) }
      : {}),
    profiles: normalizeConnectionProfiles(raw?.profiles),
    ...(raw?.projectToolGrants ? { projectToolGrants: normalizeProjectToolGrants(raw.projectToolGrants) } : {}),
    enabled: raw?.enabled !== undefined ? Boolean(raw.enabled) : true,
    partnerSkillsEnabled: raw?.partnerSkillsEnabled === true,
    disabledTools: normalizeStringList(raw?.disabledTools),
    ...(raw?.accessRevision ? { accessRevision: raw.accessRevision } : {}),
    allowedTools: Array.isArray(raw?.allowedTools) ? normalizeStringList(raw.allowedTools) : null,
    pinnedTools,
    // Saved before pin choices were tracked: a non-empty list is a choice, an empty one is not.
    pinsCustomized: typeof raw?.pinsCustomized === 'boolean'
      ? raw.pinsCustomized
      : pinnedTools.length > 0,
    toolNames,
    oauth: normalizeOAuth(raw?.oauth),
    authRequired: Boolean(raw?.authRequired),
    // A real tool call was turned away for sign-in; a tool listing alone no longer counts as signed in.
    signInRejectedCall: Boolean(raw?.signInRejectedCall),
    // Why a sign-in could not even start (no automatic sign-in, bad setup). Agents read it and
    // connect the app another way; the dashboard shows a plain message instead of the raw error.
    signInBroken: typeof raw?.signInBroken === 'string' && raw.signInBroken ? raw.signInBroken.slice(0, 300) : null,
    // Non-secret metadata pointing to an owner-saved Vault login an agent can use to sign in.
    agentLogin: normalizeAgentLogin(raw?.agentLogin),
    lastSyncAt: typeof raw?.lastSyncAt === 'string' ? raw.lastSyncAt : null,
    lastSyncAttemptAt: typeof raw?.lastSyncAttemptAt === 'string' ? raw.lastSyncAttemptAt : null,
    syncFailures: normalizeSyncFailures(raw?.syncFailures),
    lastError: typeof raw?.lastError === 'string' ? raw.lastError : null,
    // The first failure after it worked. Set by applyConnectionPatch.
    ...(typeof raw?.stoppedAt === 'string' ? { stoppedAt: raw.stoppedAt } : {}),
    ...(normalizeWhose(raw?.whose) ? { whose: normalizeWhose(raw.whose) } : {}),
    ...(normalizeCredentialHealth(raw?.credentialHealth) ? { credentialHealth: normalizeCredentialHealth(raw.credentialHealth) } : {}),
    createdAt: typeof raw?.createdAt === 'string' ? raw.createdAt : new Date().toISOString(),
    ...(raw?.remoteAccess === 'local_only' || raw?.remoteAccess === 'ask_approval' || raw?.remoteAccess === 'remote_auto'
      ? { remoteAccess: raw.remoteAccess }
      : {}),
    ...(raw?.credential ? { credential: storedConnectionCredential(raw.credential) } : {}),
    // Old row rules stay as stored. Loop no longer reads them: it closes this connection to guests, borrowers and
    // role-limited agents (lib/mcp/access-control.mjs: legacyRowRulesClose) until the owner removes them.
    ...(raw?.rowRules !== undefined && raw?.rowRules !== null ? { rowRules: structuredClone(raw.rowRules) } : {}),
    ...(raw?.home === 'cloud' || raw?.home === 'local' ? { home: raw.home } : {}),
    ...(typeof raw?.toolSetupId === 'string' && raw.toolSetupId.trim() ? { toolSetupId: raw.toolSetupId.trim().slice(0, 64) } : {}),
    ...(isPlainObject(raw?.installSpec) ? { installSpec: structuredClone(raw.installSpec) } : {}),
    // An upstream refused a call for missing OAuth scopes; the next sign-in asks for them too.
    ...(normalizeScopeChallenge(raw?.scopeChallenge) ? { scopeChallenge: normalizeScopeChallenge(raw.scopeChallenge) } : {}),
  };
  const addedBy = normalizeAddedBy(raw?.addedBy);
  if (addedBy) hot.addedBy = addedBy;

  return { hot, inlineCatalog };
}

function normalizeAgentLogin(raw) {
  if (!isPlainObject(raw)) return null;
  const vaultKey = typeof raw.vaultKey === 'string' ? raw.vaultKey.trim() : '';
  if (!vaultKey || vaultKey.startsWith('__') || !AGENT_SECRET_KEY_PATTERN.test(vaultKey)) return null;
  const rawOrigin = typeof raw.origin === 'string' ? raw.origin.trim() : '';
  if (!rawOrigin || rawOrigin.length > 2048) return null;
  let origin;
  try {
    const parsed = new URL(rawOrigin);
    if (parsed.protocol !== 'https:' || !parsed.hostname || parsed.username || parsed.password) return null;
    origin = parsed.origin.toLowerCase();
  } catch {
    return null;
  }
  const username = typeof raw.username === 'string' && !/[\u0000-\u001f\u007f]/.test(raw.username)
    ? raw.username.trim().slice(0, 320)
    : '';
  const savedAt = typeof raw.savedAt === 'string' && raw.savedAt ? raw.savedAt : null;
  return {
    vaultKey,
    origin,
    ...(username ? { username } : {}),
    ...(savedAt ? { savedAt } : {}),
  };
}

/** The account cannot be used now: it is signed out, its key is refused, or it does not answer. */
const isStopped = (conn) => Boolean(conn.authRequired || conn.signInBroken || conn.lastError)
  || ['exhausted', 'revoked', 'invalid'].includes(conn.credentialHealth?.status);

function normalizeConnection(raw, existing = []) {
  const { hot, inlineCatalog } = normalizeHotConnection(raw, existing);
  return applyCatalogToConnection(hot, inlineCatalog || emptyCatalog());
}

// The full path of the program of a stdio Connection, as Loop found it when the Connection was saved
// (lib/connection-admission.mjs, lib/relay-daemon.mjs). '' when the value is not a full path.
function normalizeProgramPath(value) {
  if (typeof value !== 'string') return '';
  const clean = value.trim();
  if (!clean || clean.length > 1024 || UNSAFE_SHARE_TEXT.test(value) || !path.isAbsolute(clean)) return '';
  return clean;
}

function buildNewEntry(input, existing) {
  if (!isPlainObject(input)) {
    throw httpError('Connection input is required.', 400);
  }

  if (typeof input.name !== 'string' || !input.name.trim()) {
    throw httpError('Name is required.', 400);
  }
  const cleanName = input.name.trim();
  // The `loop` namespace is Loop's own (lib/reserved-names.mjs).
  if (isReservedNamespace(cleanName)) throw httpError(reservedNameMessage(cleanName), 400);

  const enabled = input.enabled !== undefined ? validateBooleanField(input.enabled, 'enabled') : true;
  const partnerSkillsEnabled =
    input.partnerSkillsEnabled !== undefined
      ? validateBooleanField(input.partnerSkillsEnabled, 'partnerSkillsEnabled')
      : false;
  const authRequired =
    input.authRequired !== undefined ? validateBooleanField(input.authRequired, 'authRequired') : false;
  const allowedTools = validateAllowedToolsStrict(input.allowedTools);

  const transport = resolveTransport(input);
  let url = null;
  let headers = {};
  let command = null;
  let args = [];
  let env = {};
  let cwd = null;

  const hubProvider = normalizeHubProvider(input.hubProvider);
  const hubApp = normalizeHubApp(input.hubApp, hubProvider);
  const parentConnectionId = typeof input.parentConnectionId === 'string' ? input.parentConnectionId.trim().slice(0, 80) : '';
  const hubAccountId = typeof input.hubAccountId === 'string'
    ? input.hubAccountId.replace(/[\x00-\x1f\x7f]+/g, '').trim().slice(0, 120)
    : '';
  const hubMaxCostUsd = normalizeHubMaxCostUsd(input.hubMaxCostUsd);
  const hubToolMap = isPlainObject(input.hubToolMap) ? normalizeHubToolMap(input.hubToolMap, hubProvider, { hubApp }) : null;
  const hubMeta = isPlainObject(input.hubMeta)
    ? Object.fromEntries(
        Object.entries(input.hubMeta)
          .filter(([k, v]) => typeof k === 'string' && !['__proto__', 'constructor', 'prototype'].includes(k) && (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'))
          .slice(0, 16)
          .map(([k, v]) => [k.slice(0, 48), typeof v === 'string' ? v.slice(0, 200) : v]),
      )
    : null;

  if (transport === 'hub') {
    if (!parentConnectionId) {
      throw httpError('parentConnectionId is required for hub transport.', 400);
    }
    if (!hubProvider) {
      throw httpError('hubProvider must be "composio" or "treg" for hub transport.', 400);
    }
    if (!hubApp) {
      throw httpError('hubApp is required for hub transport.', 400);
    }
  } else if (transport === 'stdio') {
    if (typeof input.command !== 'string' || !input.command.trim()) {
      throw httpError('Command is required for stdio transport.', 400);
    }
    command = input.command.trim();
    args = input.args !== undefined ? validateArgsStrict(input.args) : [];
    env = input.env !== undefined ? validateEnvStrict(input.env) : {};
    cwd = validateCwdStrict(input.cwd);
  } else {
    url = validateHttpUrl(input.url);
    headers = input.headers !== undefined ? validateHeadersStrict(input.headers) : {};
  }

  const syncWarnings = normalizeSyncWarnings(input.syncWarnings);

  return {
    id: uniqueId(cleanName, existing),
    name: cleanName,
    description: normalizeDescription(input.description),
    ...(normalizeAccountLabel(input.accountLabel) ? { accountLabel: normalizeAccountLabel(input.accountLabel) } : {}),
    ...(input.defaultAccount === true || input.isDefault === true ? { defaultAccount: true } : {}),
    ...(input.explicitAgentsOnly === true ? { explicitAgentsOnly: true } : {}),
    ...(input.connectLinkNotice === true ? { connectLinkNotice: true } : {}),
    // add() checks the key against the connections of the workspace before it keeps it.
    ...(normalizeServiceKeyValue(input.serviceKey) ? { serviceKey: normalizeServiceKeyValue(input.serviceKey) } : {}),
    ...(normalizeConnectionSource(input.source, { stampNow: true }) ? { source: normalizeConnectionSource(input.source, { stampNow: true }) } : {}),
    ...(normalizeAgentNote(input.agentNote) ? { agentNote: normalizeAgentNote(input.agentNote) } : {}),
    ...(typeof input.specUrl === 'string' && input.specUrl.trim() ? { specUrl: input.specUrl.trim().slice(0, 2048) } : {}),
    ...(isPlainObject(input.apiOperations) ? { apiOperations: structuredClone(input.apiOperations) } : {}),
    ...(parentConnectionId ? { parentConnectionId } : {}),
    ...(hubProvider ? { hubProvider } : {}),
    ...(hubApp ? { hubApp } : {}),
    ...(hubAccountId ? { hubAccountId } : {}),
    ...(hubMaxCostUsd !== null ? { hubMaxCostUsd } : {}),
    ...(hubToolMap && Object.keys(hubToolMap).length ? { hubToolMap } : {}),
    ...(hubMeta && Object.keys(hubMeta).length ? { hubMeta } : {}),
    serverInstructions: normalizeServerInstructions(input.serverInstructions),
    serverIcons: normalizeServerIcons(input.serverIcons),
    websiteUrl: normalizeWebsiteUrl(input.websiteUrl),
    transport,
    url,
    headers,
    command,
    args,
    env,
    cwd,
    // Kept across saves and restarts: a service has a short PATH, so the name alone is not enough later.
    ...(transport === 'stdio' && normalizeProgramPath(input.programPath) ? { programPath: normalizeProgramPath(input.programPath) } : {}),
    profiles: normalizeConnectionProfiles(input.profiles),
    enabled,
    partnerSkillsEnabled,
    disabledTools: normalizeStringList(input.disabledTools),
    allowedTools,
    pinnedTools: normalizeStringList(input.pinnedTools),
    pinsCustomized: typeof input.pinsCustomized === 'boolean'
      ? input.pinsCustomized
      : normalizeStringList(input.pinnedTools).length > 0,
    tools: normalizeTools(input.tools),
    resources: normalizeResources(input.resources),
    prompts: normalizePrompts(input.prompts),
    skills: normalizeUpstreamSkills(input.skills),
    ...(syncWarnings.length > 0 ? { syncWarnings } : {}),
    oauth: normalizeOAuth(input.oauth, { stripVaultBackedInline: true }),
    authRequired,
    agentLogin: normalizeAgentLogin(input.agentLogin),
    syncVersion: Number.isInteger(input.syncVersion) && input.syncVersion > 0 ? input.syncVersion : 0,
    lastSyncAt: typeof input.lastSyncAt === 'string' ? input.lastSyncAt : null,
    lastSyncAttemptAt: typeof input.lastSyncAttemptAt === 'string' ? input.lastSyncAttemptAt : null,
    syncFailures: normalizeSyncFailures(input.syncFailures),
    lastError: typeof input.lastError === 'string' ? input.lastError : null,
    createdAt: new Date().toISOString(),
    ...(normalizeAddedBy(input.addedBy) ? { addedBy: normalizeAddedBy(input.addedBy) } : {}),
    ...(input.remoteAccess === 'local_only' || input.remoteAccess === 'ask_approval' || input.remoteAccess === 'remote_auto'
      ? { remoteAccess: input.remoteAccess }
      : {}),
    ...(normalizeCredential(input.credential) ? { credential: normalizeCredential(input.credential) } : {}),
    ...(input.home === 'cloud' || input.home === 'local' ? { home: input.home } : {}),
    ...(typeof input.toolSetupId === 'string' && input.toolSetupId.trim() ? { toolSetupId: input.toolSetupId.trim().slice(0, 64) } : {}),
    ...(isPlainObject(input.installSpec) ? { installSpec: structuredClone(input.installSpec) } : {}),
  };
}

function applyConnectionPatch(current, patch) {
  if (!isPlainObject(patch)) {
    throw httpError('Update patch must be an object.', 400);
  }

  const next = { ...current };

  if (patch.name !== undefined) {
    if (typeof patch.name !== 'string' || !patch.name.trim()) {
      throw httpError('Name is required.', 400);
    }
    if (isReservedNamespace(patch.name) && patch.name.trim() !== current.name) {
      throw httpError(reservedNameMessage(patch.name), 400);
    }
    next.name = patch.name.trim();
  }

  if (patch.description !== undefined) {
    next.description = normalizeDescription(patch.description);
  }
  if (patch.accountLabel !== undefined) {
    const clean = normalizeAccountLabel(patch.accountLabel);
    if (clean) next.accountLabel = clean;
    else delete next.accountLabel;
  }
  if (patch.whose !== undefined) next.whose = normalizeWhose(patch.whose);
  // The Default account of a service with several accounts (GLOSSARY.md: Account): the one a call that names no
  // account uses (lib/services.mjs: pickServiceAccount). `isDefault` is the same field.
  const defaultPatch = patch.defaultAccount !== undefined ? patch.defaultAccount : patch.isDefault;
  if (defaultPatch !== undefined) {
    if (typeof defaultPatch !== 'boolean') throw httpError('defaultAccount must be true or false.', 400);
    if (defaultPatch) next.defaultAccount = true;
    else delete next.defaultAccount;
  }
  if (patch.explicitAgentsOnly !== undefined) {
    if (patch.explicitAgentsOnly === true) next.explicitAgentsOnly = true;
    else delete next.explicitAgentsOnly;
  }
  if (patch.connectLinkNotice !== undefined) {
    if (patch.connectLinkNotice === true) next.connectLinkNotice = true;
    else delete next.connectLinkNotice;
  }
  // update() and updateIf() check a new key against the connections of the workspace first.
  if (patch.serviceKey !== undefined) {
    const clean = normalizeServiceKeyValue(patch.serviceKey);
    if (clean) next.serviceKey = clean;
    else delete next.serviceKey;
  }
  if (patch.source !== undefined) {
    const clean = normalizeConnectionSource(patch.source, { stampNow: true });
    if (clean) next.source = clean;
    else delete next.source;
  }
  if (patch.agentNote !== undefined) {
    const clean = normalizeAgentNote(patch.agentNote);
    if (clean) next.agentNote = clean;
    else delete next.agentNote;
  }
  if (patch.specUrl !== undefined) {
    if (typeof patch.specUrl === 'string' && patch.specUrl.trim()) next.specUrl = patch.specUrl.trim().slice(0, 2048);
    else delete next.specUrl;
  }
  if (patch.apiOperations !== undefined) {
    if (isPlainObject(patch.apiOperations)) next.apiOperations = structuredClone(patch.apiOperations);
    else delete next.apiOperations;
  }
  if (patch.parentConnectionId !== undefined) {
    const clean = typeof patch.parentConnectionId === 'string' ? patch.parentConnectionId.trim().slice(0, 80) : '';
    if (clean) next.parentConnectionId = clean;
    else delete next.parentConnectionId;
  }
  if (patch.hubProvider !== undefined) {
    const clean = normalizeHubProvider(patch.hubProvider);
    if (clean) next.hubProvider = clean;
    else delete next.hubProvider;
  }
  if (patch.hubApp !== undefined) {
    const clean = normalizeHubApp(patch.hubApp, next.hubProvider || '');
    if (clean) next.hubApp = clean;
    else delete next.hubApp;
  }
  if (patch.hubAccountId !== undefined) {
    const clean = typeof patch.hubAccountId === 'string'
      ? patch.hubAccountId.replace(/[\x00-\x1f\x7f]+/g, '').trim().slice(0, 120)
      : '';
    if (clean) next.hubAccountId = clean;
    else delete next.hubAccountId;
  }
  if (patch.hubMaxCostUsd !== undefined) {
    const clean = normalizeHubMaxCostUsd(patch.hubMaxCostUsd);
    if (clean !== null) next.hubMaxCostUsd = clean;
    else delete next.hubMaxCostUsd;
  }
  if (patch.hubToolMap !== undefined) {
    const clean = isPlainObject(patch.hubToolMap)
      ? normalizeHubToolMap(patch.hubToolMap, next.hubProvider || '', { hubApp: next.hubApp || '' })
      : null;
    if (clean && Object.keys(clean).length) next.hubToolMap = clean;
    else delete next.hubToolMap;
  }
  if (patch.hubMeta !== undefined) {
    if (isPlainObject(patch.hubMeta)) {
      next.hubMeta = Object.fromEntries(
        Object.entries(patch.hubMeta)
          .filter(([k, v]) => typeof k === 'string' && !['__proto__', 'constructor', 'prototype'].includes(k) && (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'))
          .slice(0, 16)
          .map(([k, v]) => [k.slice(0, 48), typeof v === 'string' ? v.slice(0, 200) : v]),
      );
    } else {
      delete next.hubMeta;
    }
  }

  if (patch.serverInstructions !== undefined) {
    next.serverInstructions = normalizeServerInstructions(patch.serverInstructions);
  }
  if (patch.serverIcons !== undefined) next.serverIcons = normalizeServerIcons(patch.serverIcons);
  if (patch.websiteUrl !== undefined) next.websiteUrl = normalizeWebsiteUrl(patch.websiteUrl);
  if (patch.serverVersion !== undefined) {
    const clean = typeof patch.serverVersion === 'string'
      ? patch.serverVersion.replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 80)
      : '';
    if (clean) next.serverVersion = clean;
    else delete next.serverVersion;
  }

  if (patch.transport !== undefined || patch.type !== undefined) {
    next.transport = resolveTransport({
      transport: patch.transport,
      type: patch.type,
      command: patch.command ?? current.command,
      url: patch.url ?? current.url,
    });
  }

  if (next.transport === 'hub') {
    next.url = null;
    next.headers = {};
    next.command = null;
    next.args = [];
    next.env = {};
    next.cwd = null;
    delete next.programPath;
  } else if (next.transport === 'stdio') {
    if (patch.command !== undefined || current.transport !== 'stdio') {
      const candidateCmd = patch.command !== undefined ? patch.command : next.command;
      if (typeof candidateCmd !== 'string' || !candidateCmd.trim()) {
        throw httpError('Command is required for stdio transport.', 400);
      }
      next.command = candidateCmd.trim();
    }
    if (patch.args !== undefined) next.args = validateArgsStrict(patch.args);
    if (patch.env !== undefined) next.env = validateEnvStrict(patch.env);
    if (patch.cwd !== undefined) {
      next.cwd = validateCwdStrict(patch.cwd);
    } else if (current.transport !== 'stdio') {
      next.cwd = null;
    }
    // The saved path of the program. A patch sets it (a value that is not a full path removes it). A new
    // command (or changed args on a loop-cli-tool wrapper) with no new path loses the old one.
    if (patch.programPath !== undefined) {
      const pinned = normalizeProgramPath(patch.programPath);
      if (pinned) next.programPath = pinned;
      else delete next.programPath;
    } else if (
      next.command !== current.command ||
      (current.command === CLI_TOOL_COMMAND && patch.args !== undefined)
    ) {
      delete next.programPath;
    }
    next.url = null;
    next.headers = {};
  } else {
    if (patch.url !== undefined || current.transport === 'stdio') {
      next.url = validateHttpUrl(patch.url !== undefined ? patch.url : next.url);
    }
    if (patch.headers !== undefined) next.headers = validateHeadersStrict(patch.headers);
    next.command = null;
    next.args = [];
    next.env = {};
    next.cwd = null;
    delete next.programPath;
  }

  if (patch.profiles !== undefined) next.profiles = normalizeConnectionProfiles(patch.profiles);
  if (patch.enabled !== undefined) next.enabled = validateBooleanField(patch.enabled, 'enabled');
  if (patch.partnerSkillsEnabled !== undefined) {
    next.partnerSkillsEnabled = validateBooleanField(patch.partnerSkillsEnabled, 'partnerSkillsEnabled');
  }
  if (patch.disabledTools !== undefined) {
    next.disabledTools = normalizeStringList(patch.disabledTools);
  }
  if (patch.allowedTools !== undefined) {
    next.allowedTools = validateAllowedToolsStrict(patch.allowedTools);
  }
  // Setting the pins, even to none, is the owner's choice and replaces the defaults for good.
  if (patch.pinnedTools !== undefined) {
    next.pinnedTools = normalizeStringList(patch.pinnedTools);
    next.pinsCustomized = true;
  }
  if (patch.tools !== undefined) next.tools = normalizeTools(patch.tools);
  delete next.toolPins;
  delete next.heldTools;
  if (patch.resources !== undefined) next.resources = normalizeResources(patch.resources);
  if (patch.prompts !== undefined) next.prompts = normalizePrompts(patch.prompts);
  if (patch.skills !== undefined) next.skills = normalizeUpstreamSkills(patch.skills, current.id);
  if (patch.syncWarnings !== undefined) {
    const normalizedWarnings = normalizeSyncWarnings(patch.syncWarnings);
    if (normalizedWarnings.length > 0) {
      next.syncWarnings = normalizedWarnings;
    } else {
      delete next.syncWarnings;
    }
  }
  if (patch.oauth !== undefined) {
    next.oauth =
      patch.oauth === null ? null : normalizeOAuth(patch.oauth, { stripVaultBackedInline: true });
  }
  if (patch.scopeChallenge !== undefined) {
    const scopeChallenge = normalizeScopeChallenge(patch.scopeChallenge);
    if (scopeChallenge) next.scopeChallenge = scopeChallenge;
    else delete next.scopeChallenge;
  } else if (patch.oauth !== undefined && (patch.oauth === null || (patch.oauth.grantId || null) !== (current.oauth?.grantId || null))) {
    // A new sign-in (or none at all) answers the question; a refreshed token of the same grant does not.
    delete next.scopeChallenge;
  }
  if (patch.authRequired !== undefined) {
    next.authRequired = validateBooleanField(patch.authRequired, 'authRequired');
  }
  if (patch.signInRejectedCall !== undefined) {
    next.signInRejectedCall = validateBooleanField(patch.signInRejectedCall, 'signInRejectedCall');
  }
  // A new address or freshly supplied credentials get a fresh chance at sign-in.
  if (patch.signInBroken === undefined && (next.url !== current.url || patch.headers !== undefined || (patch.oauth !== undefined && patch.oauth !== null))) {
    next.signInBroken = null;
  }
  if (patch.signInRejectedCall === undefined && patch.headers !== undefined) {
    next.signInRejectedCall = false;
  }
  if (patch.signInBroken !== undefined) {
    next.signInBroken = typeof patch.signInBroken === 'string' && patch.signInBroken ? patch.signInBroken.slice(0, 300) : null;
  }
  if (patch.credentialHealth !== undefined) {
    const health = normalizeCredentialHealth(patch.credentialHealth);
    if (health) next.credentialHealth = health;
    else delete next.credentialHealth;
  } else if (
    next.url !== current.url ||
    patch.headers !== undefined ||
    patch.oauth === null ||
    (patch.oauth !== undefined && (patch.oauth?.grantId || null) !== (current.oauth?.grantId || null))
  ) {
    // Another address, other credentials, or another grant: what the sweep found before says nothing now.
    delete next.credentialHealth;
  }
  if (patch.agentLogin !== undefined) {
    next.agentLogin = patch.agentLogin === null ? null : normalizeAgentLogin(patch.agentLogin);
  }
  if (patch.syncVersion !== undefined) {
    next.syncVersion = Number.isInteger(patch.syncVersion) && patch.syncVersion > 0 ? patch.syncVersion : 0;
  }
  if (patch.lastSyncAt !== undefined) next.lastSyncAt = patch.lastSyncAt ?? null;
  if (patch.lastSyncAttemptAt !== undefined) next.lastSyncAttemptAt = patch.lastSyncAttemptAt ?? null;
  if (patch.syncFailures !== undefined) next.syncFailures = normalizeSyncFailures(patch.syncFailures);
  if (patch.lastError !== undefined) next.lastError = patch.lastError ?? null;
  if (patch.addedBy !== undefined) {
    const addedBy = normalizeAddedBy(patch.addedBy);
    if (addedBy) next.addedBy = addedBy;
    else delete next.addedBy;
  }
  if (patch.remoteAccess !== undefined) {
    if (patch.remoteAccess === null || patch.remoteAccess === '') {
      delete next.remoteAccess;
    } else if (patch.remoteAccess === 'local_only' || patch.remoteAccess === 'ask_approval' || patch.remoteAccess === 'remote_auto') {
      next.remoteAccess = patch.remoteAccess;
    } else {
      throw httpError('remoteAccess must be "local_only", "ask_approval", or "remote_auto".', 400);
    }
  }
  if (patch.credential !== undefined) {
    // Who may use the sign-in of this Connection (lib/credential-modes.mjs); null: a Workspace credential.
    const credential = normalizeCredential(patch.credential);
    if (credential) next.credential = credential;
    else delete next.credential;
  }
  if (patch.rowRules !== undefined) {
    // Row rules are gone. Only their removal is accepted, which opens the connection again.
    if (patch.rowRules !== null) throw httpError('Row rules are no longer supported. Send rowRules: null to remove old ones.', 400);
    delete next.rowRules;
  }
  if (patch.home !== undefined) {
    if (patch.home === null || patch.home === '') delete next.home;
    else if (patch.home === 'cloud' || patch.home === 'local') next.home = patch.home;
    else throw httpError('home must be "cloud" or "local".', 400);
  }
  if (patch.toolSetupId !== undefined) {
    if (patch.toolSetupId === null || patch.toolSetupId === '') delete next.toolSetupId;
    else if (typeof patch.toolSetupId === 'string') next.toolSetupId = patch.toolSetupId.trim().slice(0, 64);
  }
  if (patch.installSpec !== undefined) {
    if (patch.installSpec === null) delete next.installSpec;
    else if (isPlainObject(patch.installSpec)) next.installSpec = structuredClone(patch.installSpec);
    else throw httpError('installSpec must be an object or null.', 400);
  }

  // The three tools of a REST connection name it and its address: they follow a new name, description or
  // address at once, not at the next sync.
  if (
    next.transport === 'rest' &&
    patch.tools === undefined &&
    (next.name !== current.name || next.description !== current.description || next.url !== current.url || current.transport !== 'rest')
  ) {
    next.tools = normalizeTools(compileRestTools({ name: next.name || 'REST API', url: next.url || '', description: next.description || '' }).tools);
    delete next.toolPins;
    delete next.heldTools;
  }

  if (!isStopped(next)) delete next.stoppedAt;
  else if (!isStopped(current) && current.lastSyncAt) next.stoppedAt = new Date().toISOString();

  // Preserve immutable identity fields.
  next.id = current.id;
  next.createdAt = current.createdAt;
  stampAccess(current, next);
  if (patch[ACCEPTED_ACCESS]) next.accessRevision = patch[ACCEPTED_ACCESS];
  return next;
}

function argsEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function isDuplicateEntry(candidate, existingList) {
  if (candidate.transport === 'hub') {
    const candLabel = String(candidate.accountLabel || '').trim().toLowerCase();
    const candAcct = String(candidate.hubAccountId || '').trim();
    return existingList.some(
      (m) =>
        m.transport === 'hub' &&
        m.parentConnectionId === candidate.parentConnectionId &&
        m.hubProvider === candidate.hubProvider &&
        m.hubApp === candidate.hubApp &&
        String(m.hubAccountId || '').trim() === candAcct &&
        String(m.accountLabel || '').trim().toLowerCase() === candLabel,
    );
  }
  if (candidate.transport === 'stdio') {
    return existingList.some(
      (m) =>
        m.transport === 'stdio' &&
        m.command === candidate.command &&
        argsEqual(m.args || [], candidate.args || []),
    );
  }
  const candLabel = String(candidate.accountLabel || '').trim().toLowerCase();
  return existingList.some((m) => {
    if (!m.url || m.url !== candidate.url) return false;
    const mLabel = String(m.accountLabel || '').trim().toLowerCase();
    if (candLabel && mLabel && candLabel !== mLabel) return false;
    return true;
  });
}

// Loop had built-in connections (Web Feeds, Time & Math, Notify Owner) with transport "builtin". They are gone:
// Loop drops a saved one when it reads the config, and the next save writes the config without it.
function isRemovedBuiltinConnection(raw) {
  return String(raw?.transport ?? raw?.type ?? '').trim().toLowerCase() === 'builtin';
}

// The workspace renewal callback owns token generation and the Vault write. Carry the
// replaced hash through that callback to the same locked write that installs its successor.
export const oauthRotation = new AsyncLocalStorage();

function liveAfterReplay(agent, cutoff) {
  const hashes = [...new Set([...(agent.tokenHashes || []), agent.tokenHash].filter(Boolean))];
  const keep = hashes.filter((hash) => (agent.tokenIssuedAt?.[hash] || 0) > cutoff);
  if (keep.length === hashes.length) return agent;
  const primary = keep.includes(agent.tokenHash) ? agent.tokenHash : keep.at(-1) || null;
  return {
    ...agent,
    tokenHashes: keep,
    tokenHash: primary,
    tokenHint: primary === agent.tokenHash ? agent.tokenHint : null,
    tokenExpiries: Object.fromEntries(keep.filter((h) => agent.tokenExpiries?.[h]).map((h) => [h, agent.tokenExpiries[h]])),
    tokenIssuedAt: Object.fromEntries(keep.filter((h) => agent.tokenIssuedAt?.[h]).map((h) => [h, agent.tokenIssuedAt[h]])),
  };
}

// Ensure a newly issued OAuth token strictly clears any existing replay cutoff for the same agent/client,
// even when re-authentication happens within the same millisecond or under slight clock skew.
function issuedAtAfterRevocation(dir, agentId, clientId, now = Date.now()) {
  if (!agentId || !clientId) return now;
  const marker = workspaceRevocations(dir).find((m) => m.agentId === agentId && m.clientId === clientId);
  return marker ? Math.max(now, Number(marker.revokedBefore || 0) + 1) : now;
}

function buildAgentTokenMap(agents) {
  const map = new Map();
  for (const agent of Array.isArray(agents) ? agents : []) {
    if (!agent || typeof agent !== 'object') continue;
    if (typeof agent.tokenHash === 'string' && agent.tokenHash) {
      map.set(agent.tokenHash, agent);
    }
    if (Array.isArray(agent.tokenHashes)) {
      for (const h of agent.tokenHashes) {
        if (typeof h === 'string' && h && !map.has(h)) map.set(h, agent);
      }
    }
  }
  return map;
}

export class LoopStore {
  constructor(dir = defaultDataDir(), opts = {}) {
    this.dir = dir;
    this._useLedger = opts.ledger !== false;
    this._ledgerSynced = false;
    this.undo = null; // lib/undo.mjs: the workspace sets it
    this.history = new ProfileHistory(dir);
    this.file = path.join(dir, 'config.json');
    this.legacyFile = path.join(dir, 'mcps.json');
    this.catalogsDir = path.join(dir, 'catalogs');
    this._writeQueue = createWriteQueue();
    this._cache = null;
    this._catalogCache = new Map();
    this._migrated = false;
    this._migrationPromise = null;
    this._primaryWasCorrupt = false;
  }

  _withLock(fn) {
    return this._writeQueue(fn);
  }

  _catalogPath(connId) {
    return resolveCatalogPath(this.catalogsDir, connId);
  }

  async _catalogExists(connId) {
    if (!isSafeCatalogId(connId)) return false;
    try {
      await stat(this._catalogPath(connId));
      return true;
    } catch {
      return false;
    }
  }

  async _readCatalog(connId, { clone = true, ledgerCatalogs = null } = {}) {
    if (!isSafeCatalogId(connId)) return emptyCatalog();
    const filePath = this._catalogPath(connId);
    const cached = this._catalogCache.get(connId);
    let st = null;
    if (cached) {
      try {
        st = await stat(filePath);
        if (cached.mtimeMs === st.mtimeMs && cached.size === st.size && cached.ino === st.ino) {
          return clone ? structuredClone(cached.catalog) : cached.catalog;
        }
      } catch (err) {
        if (err?.code === 'ENOENT') {
          this._catalogCache.delete(connId);
        } else {
          throw err;
        }
      }
    }
    if (!st) {
      if (ledgerCatalogs && ledgerCatalogs.has(connId)) {
        const cat = normalizeCatalog(ledgerCatalogs.get(connId));
        return clone ? structuredClone(cat) : cat;
      }
      if (this._useLedger) {
        try {
          const ledgerCat = readCatalogFromLedger(this.dir, connId);
          if (ledgerCat) {
            const cat = normalizeCatalog(ledgerCat);
            return clone ? structuredClone(cat) : cat;
          }
        } catch {
          // Fall through to file read.
        }
      }
      try {
        st = await stat(filePath);
      } catch (err) {
        if (err?.code === 'ENOENT') {
          this._catalogCache.delete(connId);
          return emptyCatalog();
        }
        throw err;
      }
    }

    try {
      const raw = await readFile(filePath, 'utf8');
      const parsed = JSON.parse(raw);
      if (!isPlainObject(parsed)) {
        this._catalogCache.delete(connId);
        return emptyCatalog();
      }
      const catalog = normalizeCatalog(parsed);
      if (this._useLedger) {
        try { upsertCatalogInLedger(this.dir, connId, catalog); } catch { /* best-effort backfill */ }
      }
      this._catalogCache.set(connId, {
        mtimeMs: st.mtimeMs,
        size: st.size,
        ino: st.ino,
        catalog: structuredClone(catalog),
      });
      return clone ? catalog : this._catalogCache.get(connId).catalog;
    } catch (err) {
      this._catalogCache.delete(connId);
      if (err?.code === 'ENOENT') return emptyCatalog();
      return emptyCatalog();
    }
  }

  async _writeCatalog(connId, catalog) {
    const filePath = this._catalogPath(connId);
    const normalized = normalizeCatalog(catalog);
    const payload = JSON.stringify(normalized, null, 2) + '\n';
    if (this._useLedger) {
      try {
        upsertCatalogInLedger(this.dir, connId, normalized);
      } catch {
        // Ledger write is best-effort if workspace dir is read-only; atomic file write below decides.
      }
    }
    try {
      await atomicWriteFile(filePath, payload, {
        mode: 0o600,
        backup: false,
        fsync: true,
      });
    } catch (err) {
      this._catalogCache.delete(connId);
      throw err;
    }
    try {
      const st = await stat(filePath);
      this._catalogCache.set(connId, {
        mtimeMs: st.mtimeMs,
        size: st.size,
        ino: st.ino,
        catalog: structuredClone(normalized),
      });
    } catch {
      this._catalogCache.delete(connId);
    }
  }

  async _deleteCatalog(connId) {
    this._catalogCache.delete(connId);
    if (!isSafeCatalogId(connId)) return;
    if (this._useLedger) {
      try { deleteCatalogFromLedger(this.dir, connId); } catch { /* ignore */ }
    }
    const filePath = this._catalogPath(connId);
    try {
      await unlink(filePath);
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }
  }

  async _persistInlineCatalogs(inlineCatalogs, { excludeIds = null } = {}) {
    if (!inlineCatalogs || inlineCatalogs.size === 0) return;
    const writes = [];
    for (const [connId, catalog] of inlineCatalogs.entries()) {
      if (excludeIds && excludeIds.has(connId)) continue;
      writes.push(
        (async () => {
          if (!isEmptyCatalog(catalog) || (await this._catalogExists(connId))) {
            await this._writeCatalog(connId, catalog);
          }
        })(),
      );
    }
    if (writes.length > 0) {
      await Promise.all(writes);
    }
  }

  async _hydrateConnection(hotConn, inlineCatalogs = null, { clone = true, ledgerCatalogs = null } = {}) {
    let catalog;
    if (inlineCatalogs && inlineCatalogs.has(hotConn.id)) {
      const cat = inlineCatalogs.get(hotConn.id);
      catalog = clone ? structuredClone(cat) : cat;
    } else {
      catalog = await this._readCatalog(hotConn.id, { clone, ledgerCatalogs });
    }
    return applyCatalogToConnection(hotConn, catalog);
  }

  async _migrateLegacyInsideLock() {
    if (this._migrated) return;
    // Skip legacy migration if config.json or its backup already exists.
    try {
      await stat(this.file);
      this._migrated = true;
      return;
    } catch (err) {
      if (err?.code !== 'ENOENT') {
        this._migrated = true;
        return;
      }
    }
    try {
      await stat(backupPathFor(this.file));
      this._migrated = true;
      return;
    } catch (err) {
      if (err?.code !== 'ENOENT') {
        this._migrated = true;
        return;
      }
    }

    try {
      const legacyRaw = await readFile(this.legacyFile, 'utf8');
      const legacyData = JSON.parse(legacyRaw);
      const rawMcps = Array.isArray(legacyData?.mcps) ? legacyData.mcps : [];
      const mcps = [];
      for (const item of rawMcps) {
        mcps.push(normalizeConnection(item, mcps));
      }
      const migrated = {
        settings: { ...DEFAULT_SETTINGS },
        mcps,
        agents: [],
        profiles: [],
      };
      await this._save(migrated);
      this._migrated = true;
    } catch (err) {
      if (err?.code === 'ENOENT' || err instanceof SyntaxError) {
        this._migrated = true;
        return;
      }
      throw err;
    }
  }

  async _ensureMigrated({ locked = false } = {}) {
    if (this._migrated) return;
    if (locked) {
      await this._migrateLegacyInsideLock();
      return;
    }
    if (!this._migrationPromise) {
      this._migrationPromise = this._withLock(() => this._migrateLegacyInsideLock()).finally(() => {
        this._migrationPromise = null;
      });
    }
    await this._migrationPromise;
  }

  _normalizeHotConfigData(data) {
    const settings = normalizeSettings(data?.settings || {});
    const rawMcps = Array.isArray(data?.mcps) ? data.mcps : [];
    const mcps = [];
    const inlineCatalogs = new Map();
    for (const item of rawMcps) {
      if (isRemovedBuiltinConnection(item)) continue;
      const { hot, inlineCatalog } = normalizeHotConnection(item, mcps);
      mcps.push(hot);
      if (inlineCatalog) {
        inlineCatalogs.set(hot.id, inlineCatalog);
      }
    }
    const agents = [];
    for (const item of Array.isArray(data?.agents) ? data.agents : []) {
      agents.push(normalizeAgent(item, agents));
    }
    const profiles = normalizeProfileRecords(data?.profiles);
    const jobDefaults = normalizeJobDefaults(data?.jobDefaults);
    // Saved connections (names the owner keeps, with or without accounts). Absent in older configs.
    const savedServices = normalizeSavedServices(data?.savedServices);
    return { config: { settings, mcps, agents, profiles, jobDefaults, savedServices }, inlineCatalogs };
  }

  /**
   * The hot config. Without `shared`, a copy that the caller can change and save. With `shared`, the
   * cached object itself (deeply frozen), for read methods that return one part and copy only that
   * part: before, each read copied all agents and connections, 6 times for each tool call (arch-v2
   * step 1.9). The cache stays while config.json keeps its time, size and inode.
   */
  async _readHot({ locked = false, shared = false } = {}) {
    await this._ensureMigrated({ locked });

    let st = null;
    try {
      st = await stat(this.file);
      if (
        !this._primaryWasCorrupt &&
        this._cache &&
        this._cache.mtimeMs === st.mtimeMs &&
        this._cache.size === st.size &&
        this._cache.ino === st.ino
      ) {
        if (shared) return { config: this._cache.config, inlineCatalogs: this._cache.inlineCatalogs };
        return {
          config: structuredClone(this._cache.config),
          inlineCatalogs: new Map(
            Array.from(this._cache.inlineCatalogs.entries(), ([k, v]) => [k, structuredClone(v)]),
          ),
        };
      }
    } catch (err) {
      this._cache = null;
      if (err?.code !== 'ENOENT') throw err;
    }

    let res;
    try {
      res = await readJsonWithBackup(this.file, {
        validate: isValidConfigObject,
        fallbackToBackup: true,
      });
    } catch (err) {
      this._cache = null;
      throw err;
    }

    if (res.missing) {
      this._cache = null;
      this._primaryWasCorrupt = false;
      const base = {
        settings: { ...DEFAULT_SETTINGS },
        mcps: [],
        agents: [],
        profiles: [],
        jobDefaults: [],
      };
      return { config: base, inlineCatalogs: new Map() };
    }

    const { config: loaded, inlineCatalogs } = this._normalizeHotConfigData(res.data);

    if (res.recoveredFromBackup) {
      this._cache = null;
      this._primaryWasCorrupt = true;
      console.warn(`Recovered Loop configuration from backup (${backupPathFor(this.file)}).`);
      const repair = async () => {
        await this._persistInlineCatalogs(inlineCatalogs);
        await this._saveHot(loaded, { backup: false });
      };
      if (locked) {
        await repair().catch(() => {});
      } else {
        await this._withLock(async () => {
          try {
            const check = await readJsonWithBackup(this.file, {
              validate: isValidConfigObject,
              fallbackToBackup: false,
            });
            if (!check.missing && check.data) {
              this._primaryWasCorrupt = false;
              return;
            }
          } catch {
            // Primary is still corrupt; repair it from the valid backup.
          }
          await repair();
        }).catch(() => {});
      }
      return { config: loaded, inlineCatalogs };
    }

    this._primaryWasCorrupt = false;
    if (st) {
      const statKey = `${st.ino}:${st.mtimeMs}:${st.size}`;
      if (this._useLedger) {
        try {
          syncWorkspaceLedger(this.dir, loaded, { catalogUpdates: inlineCatalogs, statKey });
          this._ledgerSynced = true;
        } catch {
          this._ledgerSynced = false;
          // Ledger sync stays non-fatal on read-only fixtures.
        }
      }
      const frozenConfig = deepFreeze(structuredClone(loaded));
      this._cache = {
        mtimeMs: st.mtimeMs,
        size: st.size,
        ino: st.ino,
        config: frozenConfig,
        agentsByTokenHash: buildAgentTokenMap(frozenConfig.agents),
        inlineCatalogs: new Map(
          Array.from(inlineCatalogs.entries(), ([k, v]) => [k, deepFreeze(structuredClone(v))]),
        ),
      };
    }
    return { config: loaded, inlineCatalogs };
  }

  /** O(1) indexed agent lookup by SHA-256 token hash (RAM cache fast path, backed by `ws_agent_tokens`). */
  async findAgentByTokenHash(hash, { now = Date.now(), includeDisabled = false } = {}) {
    if (typeof hash !== 'string' || !hash) return null;
    await this._readHot({ shared: true });
    let agent = null;
    const cached = this._cache?.agentsByTokenHash?.get(hash) || null;
    if (cached) {
      const enabledOk = includeDisabled || cached.enabled !== false;
      const expiries = cached.tokenExpiries && typeof cached.tokenExpiries === 'object' ? cached.tokenExpiries : null;
      const exp = expiries ? Number(expiries[hash]) : NaN;
      const agentExp = cached.ephemeral && cached.expiresAt ? Date.parse(cached.expiresAt) : NaN;
      if (enabledOk && (!Number.isFinite(exp) || exp > now) && (!Number.isFinite(agentExp) || agentExp > now)) {
        agent = structuredClone(cached);
      }
    } else if (!this._cache && this._useLedger) {
      try {
        agent = findAgentByTokenHashInLedger(this.dir, hash, { now, includeDisabled });
      } catch {
        return null;
      }
    }
    const markers = workspaceRevocations(this.dir);
    if (markers.length) {
      for (const marker of markers) {
        if (agent && agent.id === marker.agentId && agent.oauthClientId === marker.clientId) {
          agent = liveAfterReplay(agent, marker.revokedBefore);
        }
        if (marker.pending) await this.cleanOAuthReplay(marker);
      }
      if (agent) {
        const liveHashes = new Set([
          ...(agent.tokenHash ? [agent.tokenHash] : []),
          ...(Array.isArray(agent.tokenHashes) ? agent.tokenHashes : []),
        ]);
        if (!liveHashes.has(hash)) return null;
      }
    }
    return agent;
  }

  async _read({ locked = false, clone = true } = {}) {
    const { config, inlineCatalogs } = await this._readHot({ locked, shared: !clone });
    let ledgerCatalogs = null;
    const allCachedInRam = config.mcps.length > 0 && config.mcps.every((c) => this._catalogCache.has(c.id));
    if (this._useLedger && config.mcps.length > 0 && !allCachedInRam) {
      try {
        const all = readAllCatalogsFromLedger(this.dir);
        if (all.size > 0) ledgerCatalogs = all;
      } catch {
        ledgerCatalogs = null;
      }
    }
    const mcps = await Promise.all(
      config.mcps.map((conn) => this._hydrateConnection(conn, inlineCatalogs, { clone, ledgerCatalogs })),
    );
    return {
      settings: config.settings,
      mcps,
      agents: config.agents,
      profiles: config.profiles,
      savedServices: Array.isArray(config.savedServices) ? config.savedServices : [],
    };
  }

  async _load(opts) {
    return this._read(opts);
  }

  _buildHotConfigObject(config) {
    // A config without saved connections is written exactly as before they existed.
    const savedServices = normalizeSavedServices(config.savedServices);
    return {
      settings: normalizeSettings(config.settings),
      mcps: (Array.isArray(config.mcps) ? config.mcps : []).map(toHotConnection),
      agents: Array.isArray(config.agents) ? config.agents : [],
      profiles: normalizeProfileRecords(config.profiles),
      jobDefaults: normalizeJobDefaults(config.jobDefaults),
      ...(savedServices.length ? { savedServices } : {}),
    };
  }

  async _saveHot(config, { backup = true, catalogUpdates = null, catalogDeletes = null } = {}) {
    const before = this._cache?.config;
    const normalized = this._buildHotConfigObject(config);
    const payload = JSON.stringify(normalized, null, 2) + '\n';
    if (Buffer.byteLength(payload, 'utf8') > MAX_CONFIG_BYTES) {
      throw Object.assign(new Error('Workspace configuration size limit exceeded.'), { status: 413 });
    }
    try {
      await atomicWriteFile(this.file, payload, {
        mode: 0o600,
        backup: backup && !this._primaryWasCorrupt,
        fsync: true,
      });
    } catch (err) {
      this._cache = null;
      throw err;
    }
    this._primaryWasCorrupt = false;
    try {
      const st = await stat(this.file);
      const statKey = `${st.ino}:${st.mtimeMs}:${st.size}`;
      if (this._useLedger) {
        try {
          syncWorkspaceLedger(this.dir, normalized, { catalogUpdates, catalogDeletes, statKey });
          this._ledgerSynced = true;
        } catch {
          this._ledgerSynced = false;
          // Keep config.json commit durable even if ledger dir cannot open.
        }
      }
      const frozenConfig = deepFreeze(structuredClone(normalized));
      this._cache = {
        mtimeMs: st.mtimeMs,
        size: st.size,
        ino: st.ino,
        config: frozenConfig,
        agentsByTokenHash: buildAgentTokenMap(frozenConfig.agents),
        inlineCatalogs: new Map(),
      };
    } catch {
      this._cache = null;
    }
    if (before) this.history.configSaved(before, normalized);
  }

  async _save(config, { backup = true } = {}) {
    const mcps = Array.isArray(config.mcps) ? config.mcps : [];
    const writes = [];
    for (const conn of mcps) {
      if (!conn?.id) continue;
      const catalog = extractCatalog(conn);
      writes.push(
        (async () => {
          if (!isEmptyCatalog(catalog) || (await this._catalogExists(conn.id))) {
            await this._writeCatalog(conn.id, catalog);
          }
        })(),
      );
    }
    if (writes.length > 0) {
      await Promise.all(writes);
    }
    await this._saveHot(config, { backup });
  }

  async _commitConnectionUpdate(config, inlineCatalogs, idx, current, next) {
    const prevHot = config.mcps[idx];
    const nextHot = toHotConnection(next);
    const prevCatalog = extractCatalog(current);
    const nextCatalog = extractCatalog(next);

    const catalogChanged = !catalogsEqual(prevCatalog, nextCatalog);
    const shouldWriteCatalog =
      catalogChanged ||
      (!isEmptyCatalog(nextCatalog) && !(await this._catalogExists(next.id)));

    if (shouldWriteCatalog) {
      await this._writeCatalog(next.id, nextCatalog);
    }

    if (inlineCatalogs.size > 0) {
      await this._persistInlineCatalogs(inlineCatalogs, {
        excludeIds: shouldWriteCatalog ? new Set([next.id]) : null,
      });
    }

    config.mcps[idx] = nextHot;
    let agentsChanged = false;
    let orderChanged = false;
    const oldKey = serviceKeyOf(current);
    const newKey = serviceKeyOf(next);
    // The account went to another connection (a move by the owner, a move back to its own address, or a new
    // address). Same rules for each.
    if (oldKey !== newKey) {
      // Into a connection that has accounts: after its last one, so it does not become that connection's default.
      const lastTarget = config.mcps.reduce((last, m, i) => (i !== idx && serviceKeyOf(m) === newKey ? i : last), -1);
      if (lastTarget > idx) {
        const [moved] = config.mcps.splice(idx, 1);
        config.mcps.splice(lastTarget, 0, moved);
        orderChanged = true;
      }
      // No Agent may use more accounts than before (lib/services.mjs, rechooseAccountsAfterKeyChange).
      if (Array.isArray(config.agents) && config.agents.length > 0) {
        const beforeConns = config.mcps.map((m) => (m.id === next.id ? prevHot : m));
        const rechosen = rechooseAccountsAfterKeyChange({
          agents: config.agents,
          before: beforeConns,
          after: config.mcps,
          oldKey,
          newKey,
        });
        if (rechosen.length > 0) agentsChanged = true;
      }
    }
    const hotChanged = JSON.stringify(prevHot) !== JSON.stringify(nextHot);
    if (hotChanged || agentsChanged || orderChanged || inlineCatalogs.size > 0) {
      await this._saveHot(config);
    }
    return next;
  }

  async transaction(fn) {
    if (typeof fn !== 'function') {
      throw httpError('Transaction callback must be a function.', 400);
    }
    return this._withLock(async () => {
      const { config: hotConfig, inlineCatalogs } = await this._readHot({ locked: true });
      const hydratedMcps = await Promise.all(
        hotConfig.mcps.map((conn) => this._hydrateConnection(conn, inlineCatalogs)),
      );
      const cfg = {
        settings: hotConfig.settings,
        mcps: hydratedMcps,
        agents: hotConfig.agents,
        profiles: hotConfig.profiles,
        jobDefaults: hotConfig.jobDefaults,
        savedServices: Array.isArray(hotConfig.savedServices) ? hotConfig.savedServices : [],
      };
      const before = JSON.stringify(cfg);
      const beforeCatalogs = new Map(
        cfg.mcps.map((m) => [m.id, JSON.stringify(extractCatalog(m))]),
      );
      const beforeIds = new Set(cfg.mcps.map((m) => m.id));

      const result = await fn(cfg);

      const after = JSON.stringify(cfg);
      if (after !== before) {
        const afterIds = new Set();
        const catalogWrites = [];
        for (const conn of Array.isArray(cfg.mcps) ? cfg.mcps : []) {
          if (!conn?.id) continue;
          afterIds.add(conn.id);
          const nextCatalog = extractCatalog(conn);
          const nextJson = JSON.stringify(nextCatalog);
          const prevJson = beforeCatalogs.get(conn.id);
          const changed = prevJson !== nextJson;
          catalogWrites.push(
            (async () => {
              if (
                changed ||
                (!isEmptyCatalog(nextCatalog) && !(await this._catalogExists(conn.id)))
              ) {
                await this._writeCatalog(conn.id, nextCatalog);
              }
            })(),
          );
        }
        if (catalogWrites.length > 0) {
          await Promise.all(catalogWrites);
        }
        await this._saveHot(cfg);
        const removedIds = [];
        for (const id of beforeIds) {
          if (!afterIds.has(id)) removedIds.push(id);
        }
        if (removedIds.length > 0) {
          await Promise.all(removedIds.map((id) => this._deleteCatalog(id)));
        }
      }
      return result;
    });
  }

  async getSettings() {
    const { config } = await this._readHot({ shared: true });
    return structuredClone(publicSettings(config.settings));
  }

  async updateSettings(patch, { personal = false, knownProfilesOnly = false } = {}) {
    if (!isPlainObject(patch)) {
      throw httpError('Settings patch must be an object.', 400);
    }

    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const next = { ...config.settings };

      if (patch.defaultProfile !== undefined) {
        if (typeof patch.defaultProfile !== 'string') {
          throw httpError('Default profile must be a non-empty string.', 400);
        }
        if (PROFILE_CONTROL_RE.test(patch.defaultProfile)) {
          throw httpError('Default profile contains invalid characters.', 400);
        }
        const trimmed = patch.defaultProfile.trim();
        if (trimmed.length > PROFILE_ID_MAX) {
          throw httpError('Default profile must be a non-empty string.', 400);
        }
        const clean = normalizeProfileTag(trimmed);
        if (!clean || clean.length > PROFILE_ID_MAX || FORBIDDEN_PROFILE_KEYS.has(clean)) {
          throw httpError('Default profile must be a non-empty string.', 400);
        }
        if (knownProfilesOnly && clean !== 'all') {
          const existingProfiles = new Set(['all']);
          for (const profile of config.profiles || []) {
            const tag = normalizeProfileTag(profile?.id);
            if (tag) existingProfiles.add(tag);
          }
          for (const mcp of config.mcps) {
            for (const p of connectionProjectIds(mcp)) {
              const tag = normalizeProfileTag(p);
              if (tag) existingProfiles.add(tag);
            }
          }
          if (!existingProfiles.has(clean)) {
            throw httpError(`Unknown profile "${clean}".`, 400);
          }
        }
        next.defaultProfile = clean;
      }
      if (patch.requireAgentToken !== undefined) {
        validateBooleanField(patch.requireAgentToken, 'requireAgentToken');
        if (patch.requireAgentToken === false) throw httpError('Loop always needs an agent key.', 400);
        next.requireAgentToken = true;
      }
      if (patch.paused !== undefined) {
        next.paused = validateBooleanField(patch.paused, 'paused');
      }
      if (patch.activityFacts !== undefined) {
        next.activityFacts = validateBooleanField(patch.activityFacts, 'activityFacts');
      }
      if (patch.notesSeenAt !== undefined) {
        const at = Date.parse(patch.notesSeenAt);
        if (!Number.isFinite(at)) throw httpError('notesSeenAt must be a time.', 400);
        const seenAt = new Date(Math.min(at, Date.now())).toISOString();
        if (!(seenAt <= next.notesSeenAt)) next.notesSeenAt = seenAt; // it never goes back
      }
      if (patch.accessSets !== undefined) {
        if (!Array.isArray(patch.accessSets)) {
          throw httpError('accessSets must be an array.', 400);
        }
        next.accessSets = normalizeAccessSets(patch.accessSets);
      }
      if (patch.oauthRefreshTtlDays !== undefined) {
        if (patch.oauthRefreshTtlDays === null || patch.oauthRefreshTtlDays === 0 || patch.oauthRefreshTtlDays === '' || patch.oauthRefreshTtlDays === 'never') {
          next.oauthRefreshTtlDays = null;
        } else {
          const days = Number(patch.oauthRefreshTtlDays);
          if (!Number.isInteger(days) || days < 1 || days > 3650) {
            throw httpError('oauthRefreshTtlDays must be null (never expires) or an integer between 1 and 3650.', 400);
          }
          next.oauthRefreshTtlDays = days;
        }
      }
      if (patch.ownerName !== undefined) {
        if (patch.ownerName === null) {
          delete next.ownerName;
        } else {
          if (typeof patch.ownerName !== 'string') {
            throw httpError('ownerName must be a string.', 400);
          }
          const cleanName = normalizeOwnerName(patch.ownerName);
          if (cleanName) next.ownerName = cleanName;
          else delete next.ownerName;
        }
      }

      await this._persistInlineCatalogs(inlineCatalogs);
      config.settings = next;
      await this._saveHot(config);
      return publicSettings(config.settings);
    });
  }

  async list(opts = {}) {
    const { mcps } = await this._read(opts);
    return mcps;
  }

  async get(id) {
    if (typeof id !== 'string' || !id) return null;
    const { config, inlineCatalogs } = await this._readHot({ shared: true });
    const found = config.mcps.find((m) => m.id === id);
    if (!found) return null;
    return this._hydrateConnection(structuredClone(found), inlineCatalogs);
  }

  async add(input, accessRevision = '', { excludeAgentId = null } = {}) {
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      if (config.mcps.length >= MAX_CONNECTIONS) {
        throw httpError('Maximum number of connections reached for this workspace.', 400);
      }
      const entry = buildNewEntry(input, config.mcps);
      assertCredentialHolder(entry.credential, config.agents);
      // An account put in a connection by hand: the connection must exist in this workspace.
      if (entry.serviceKey) {
        const chosenKey = resolveRequestedServiceKey(config, entry, entry.serviceKey);
        if (chosenKey) entry.serviceKey = chosenKey;
        else delete entry.serviceKey;
      }
      if (accessRevision) {
        validateRevision(accessRevision, false);
        entry.accessRevision = accessRevision;
      }
      const catalog = extractCatalog(entry);
      let wroteCatalog = false;
      if (!isEmptyCatalog(catalog)) {
        await this._writeCatalog(entry.id, catalog);
        wroteCatalog = true;
      }
      try {
        await this._persistInlineCatalogs(inlineCatalogs);
        const svcKey = serviceKeyOf(entry);
        if (entry.defaultAccount === true) {
          for (const other of config.mcps) {
            if (other && serviceKeyOf(other) === svcKey && other.defaultAccount) {
              delete other.defaultAccount;
            }
          }
        }
        if (Array.isArray(config.agents) && config.agents.length > 0) {
          const siblings = accountsOfService(config.mcps, svcKey);
          // A friend's account (Connect Link) is never the default: only the owner gives it to an Agent.
          const firstOwn = siblings.find((m) => !m.explicitAgentsOnly);
          if (firstOwn) {
            const toPin = excludeAgentId
              ? config.agents.filter((a) => a.id !== excludeAgentId)
              : config.agents;
            if (toPin.length > 0) {
              pinAgentsToDefaultAccount(toPin, svcKey, firstOwn.id, { connections: siblings });
            }
          }
        }
        config.mcps.push(toHotConnection(entry));
        await this._saveHot(config);
      } catch (err) {
        if (wroteCatalog) {
          await this._deleteCatalog(entry.id).catch(() => {});
        }
        throw err;
      }
      return entry;
    });
  }

  async syncConnectionAccess(id, incoming) {
    if (incoming.accessRevision) validateRevision(incoming.accessRevision, false);
    return this.updateIf(id, (current) => current.url === incoming.url && current.transport === incoming.transport,
      (current) => {
        const local = current.accessRevision || '';
        const remote = incoming.accessRevision || '';
        const concurrent = local && remote && local !== remote && local.slice(0, 21) === remote.slice(0, 21);
        if (!concurrent && remote > local) {
          return { enabled: incoming.enabled, allowedTools: incoming.allowedTools, disabledTools: incoming.disabledTools,
            [ACCEPTED_ACCESS]: incoming.accessRevision };
        }
        if (!concurrent && (local || remote)) return null;
        // Before either copy tracked edits, keep every existing restriction on the first merge.
        const left = current.allowedTools || [], right = incoming.allowedTools || [];
        const allowedTools = left.length && right.length ? left.filter((name) => right.includes(name)) : left.length ? left : right;
        const enabled = current.enabled && incoming.enabled && !(left.length && right.length && !allowedTools.length);
        const disabledTools = [...new Set([...current.disabledTools, ...incoming.disabledTools])].sort();
        const patch = { enabled, allowedTools: allowedTools.length ? [...allowedTools].sort() : null, disabledTools };
        if (concurrent) {
          const counter = parseInt(local.split(':')[1], 16) + 1;
          const tie = createHash('sha256').update([local, remote].sort().join('/')).digest('hex').slice(0, 24);
          patch[ACCEPTED_ACCESS] = '00000000:' + counter.toString(16).padStart(12, '0') + ':' + tie;
        }
        return patch;
      });
  }

  async update(id, patch) {
    if (typeof id !== 'string' || !id) return null;
    if (!isPlainObject(patch)) {
      throw httpError('Update patch must be an object.', 400);
    }

    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const idx = config.mcps.findIndex((m) => m.id === id);
      if (idx === -1) return null;

      const current = await this._hydrateConnection(config.mcps[idx], inlineCatalogs);
      const next = applyConnectionPatch(current, patch);
      if (patch.credential !== undefined) assertCredentialHolder(next.credential, config.agents);
      checkServiceKeyPatch(config, next, patch);
      // A service has at most one Default account: a new one takes the mark from the others.
      if (next.defaultAccount && !current.defaultAccount) {
        const key = serviceKeyOf(next);
        config.mcps = config.mcps.map((m, i) => {
          if (i === idx || !m.defaultAccount || serviceKeyOf(m) !== key) return m;
          const { defaultAccount: _old, ...rest } = m;
          return rest;
        });
      }
      return this._commitConnectionUpdate(config, inlineCatalogs, idx, current, next);
    });
  }

  // A failed Cloud promotion restores the complete saved catalog and sync state.
  async restoreConnectionSnapshot(snapshot) {
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const index = config.mcps.findIndex(c => c.id === snapshot.id);
      if (index < 0) throw new Error('Staged connection disappeared.');
      const current = await this._hydrateConnection(config.mcps[index], inlineCatalogs);
      return this._commitConnectionUpdate(config, inlineCatalogs, index, current, snapshot);
    });
  }

  // Atomic compare-and-swap connection update inside the store write lock.
  // Returns the updated connection if `predicate(current)` holds and a patch is returned,
  // or `null` if the connection is missing, the predicate fails, or `patchOrFn` returns null/undefined.
  async updateIf(id, predicate, patchOrFn) {
    if (typeof id !== 'string' || !id) return null;
    if (typeof predicate !== 'function') {
      throw httpError('Update predicate must be a function.', 400);
    }
    if (typeof patchOrFn !== 'function' && !isPlainObject(patchOrFn)) {
      throw httpError('Update patch must be an object or function.', 400);
    }

    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const idx = config.mcps.findIndex((m) => m.id === id);
      if (idx === -1) return null;

      const current = await this._hydrateConnection(config.mcps[idx], inlineCatalogs);
      const allowed = await predicate(structuredClone(current));
      if (!allowed) return null;

      const patch =
        typeof patchOrFn === 'function' ? await patchOrFn(structuredClone(current)) : patchOrFn;
      if (patch === null || patch === undefined) return null;

      const next = applyConnectionPatch(current, patch);
      if (patch.credential !== undefined) assertCredentialHolder(next.credential, config.agents);
      checkServiceKeyPatch(config, next, patch);
      return this._commitConnectionUpdate(config, inlineCatalogs, idx, current, next);
    });
  }

  // Atomically toggles (or explicitly sets) a connection's enabled state inside the store lock.
  async toggle(id, explicitEnabled) {
    if (typeof id !== 'string' || !id) return null;
    if (explicitEnabled !== undefined) {
      validateBooleanField(explicitEnabled, 'enabled');
    }

    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const idx = config.mcps.findIndex((m) => m.id === id);
      if (idx === -1) return null;

      const nextHot = {
        ...config.mcps[idx],
        enabled: explicitEnabled !== undefined ? explicitEnabled : !config.mcps[idx].enabled,
      };
      await this._persistInlineCatalogs(inlineCatalogs);
      stampAccess(config.mcps[idx], nextHot);
      config.mcps[idx] = nextHot;
      await this._saveHot(config);
      return this._hydrateConnection(nextHot);
    });
  }

  /**
   * Removes a Connection. `dropJobDefaults` is for a delete that the owner or an agent asked for: only then does
   * a Job Default that names this Connection go too. Loop also removes a Connection when it replaces it, moves it
   * or when a paired computer does not report its tool as ready for one inventory; the same name comes back
   * later, so the Job Default must stay (a caller that cannot see the target does not get the default).
   */
  async remove(id, { dropJobDefaults = false } = {}) {
    if (typeof id !== 'string' || !id) return false;
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const removed = config.mcps.find((m) => m.id === id);
      if (!removed) return false;
      const next = config.mcps.filter((m) => m.id !== id).map((m) => {
        if (m.transport === 'hub' && m.parentConnectionId === id) {
          return { ...m, lastError: `Parent hub "${removed.name || id}" was removed.` };
        }
        return m;
      });
      await this._persistInlineCatalogs(inlineCatalogs, { excludeIds: new Set([id]) });
      config.mcps = next;
      // A Job Default whose target is this Connection (its name or its id) points at nothing now, and it
      // would still tell each agent at startup to use it. Remove it, unless another Connection has that name.
      if (dropJobDefaults && Array.isArray(config.jobDefaults) && config.jobDefaults.length) {
        const clean = (value) => String(value || '').trim().toLowerCase();
        const gone = new Set([removed.name, id].map(clean).filter(Boolean));
        const left = new Set(next.flatMap((m) => [m.name, m.id]).map(clean));
        config.jobDefaults = config.jobDefaults.filter((d) => !gone.has(clean(d?.target)) || left.has(clean(d?.target)));
      }
      const serviceKey = serviceKeyOf(removed);
      // A friend's account (Connect Link) is never the fallback: only the owner gives it to an Agent.
      const fallback = accountsOfService(next, serviceKey).find((m) => !m.explicitAgentsOnly);
      repinAgentsAfterRemove(config.agents, serviceKey, id, fallback?.id || null);
      await this._saveHot(config);
      await this._deleteCatalog(id);
      return true;
    });
  }

  async toggleTool(id, toolName, enabled) {
    const cleanTool = String(toolName || '').trim();
    if (!cleanTool) throw httpError('Tool name is required.', 400);
    if (typeof id !== 'string' || !id) return null;

    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const idx = config.mcps.findIndex((m) => m.id === id);
      if (idx === -1) return null;

      const entry = { ...config.mcps[idx] };
      const disabled = new Set(entry.disabledTools || []);
      if (enabled) {
        disabled.delete(cleanTool);
      } else {
        disabled.add(cleanTool);
      }
      entry.disabledTools = Array.from(disabled);
      stampAccess(config.mcps[idx], entry);

      await this._persistInlineCatalogs(inlineCatalogs);
      config.mcps[idx] = entry;
      await this._saveHot(config);
      return this._hydrateConnection(entry);
    });
  }

  async pinTool(id, toolName, pinned) {
    const cleanTool = String(toolName || '').trim();
    if (!cleanTool) throw httpError('Tool name is required.', 400);
    if (typeof id !== 'string' || !id) return null;

    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const idx = config.mcps.findIndex((m) => m.id === id);
      if (idx === -1) return null;

      // Start from the pins in effect, so unpinning a default sticks and pinning another tool keeps it.
      const hydrated = await this._hydrateConnection(config.mcps[idx], inlineCatalogs);
      const set = new Set(effectivePinnedTools(hydrated));
      if (pinned) set.add(cleanTool);
      else set.delete(cleanTool);
      hydrated.pinnedTools = Array.from(set);
      hydrated.pinsCustomized = true;

      await this._persistInlineCatalogs(inlineCatalogs);
      config.mcps[idx] = toHotConnection(hydrated);
      await this._saveHot(config);
      return hydrated;
    });
  }

  // Migrates legacy plaintext OAuth tokens/clientSecret stored inline in config.json into Vault
  // and strips them from both config.json and config.json.bak.
  async migrateLegacyOAuthSecrets(vault) {
    if (!vault || typeof vault.set !== 'function') {
      return { migrated: 0, connections: [] };
    }
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const migratedConnections = [];

      for (const conn of config.mcps) {
        const oauth = conn.oauth;
        if (!oauth || typeof oauth !== 'object') continue;
        const hasInlineAccess = typeof oauth.accessToken === 'string' && oauth.accessToken.length > 0;
        const hasInlineRefresh =
          typeof oauth.refreshToken === 'string' && oauth.refreshToken.length > 0;
        const hasInlineClientSecret =
          typeof oauth.clientSecret === 'string' && oauth.clientSecret.length > 0;

        if (!hasInlineAccess && !hasInlineRefresh && !hasInlineClientSecret) continue;

        const label = conn.name || conn.id;
        if (hasInlineAccess) {
          const key = oauth.accessTokenVaultKey || `__oauth_access_${conn.id}`;
          await vault.set(key, oauth.accessToken, `OAuth access token for ${label}`);
          oauth.accessTokenVaultKey = key;
          delete oauth.accessToken;
        }
        if (hasInlineRefresh) {
          const key = oauth.refreshTokenVaultKey || `__oauth_refresh_${conn.id}`;
          await vault.set(key, oauth.refreshToken, `OAuth refresh token for ${label}`);
          oauth.refreshTokenVaultKey = key;
          delete oauth.refreshToken;
        }
        if (hasInlineClientSecret) {
          const key = oauth.clientSecretVaultKey || `__oauth_client_secret_${conn.id}`;
          await vault.set(key, oauth.clientSecret, `OAuth client secret for ${label}`);
          oauth.clientSecretVaultKey = key;
          oauth.clientSecret = null;
        }

        migratedConnections.push(conn.id);
      }

      if (migratedConnections.length > 0) {
        // Persist any legacy inline catalogs first, then save with backup:false so we never
        // copy plaintext secrets into config.json.bak, and refresh config.json.bak if present.
        await this._persistInlineCatalogs(inlineCatalogs);
        await this._saveHot(config, { backup: false });
        const bakFile = backupPathFor(this.file);
        if (existsSync(bakFile)) {
          const sanitized = JSON.stringify(this._buildHotConfigObject(config), null, 2) + '\n';
          await atomicWriteFile(bakFile, sanitized, {
            mode: 0o600,
            backup: false,
            fsync: true,
          }).catch(() => {});
        }
      }

      return { migrated: migratedConnections.length, connections: migratedConnections };
    });
  }

  // ---- Agents (each MCP client that connects to Loop gets its own identity) ----

  async validateOAuthToolGrants(grants, profile, hot = null, { appSignIns = null } = {}) {
    const entries = isPlainObject(grants) ? Object.entries(grants) : [];
    if (entries.length === 0 || entries.length > 50) throw httpError('Select at least one connection and its actions.', 400);
    const { config, inlineCatalogs } = hot || await this._readHot();
    for (const [id, names] of entries) {
      if (!Array.isArray(names) || !names.length) throw httpError('Select at least one action.', 400);
      validateAgentAllowlist(names, 'toolGrants');
      const stored = config.mcps.find(c => c.id === id && c.enabled && !c.authRequired);
      const conn = stored && projectToolConnection(await this._hydrateConnection(stored, inlineCatalogs), profile);
      const available = new Set(conn?.tools?.filter(tool => isToolEnabled(conn, tool.name)).map(tool => tool.name));
      if (conn && names.some(isNamedActionId)) {
        for (const action of listNamedActionsForConnection(conn, { appSignIns })) {
          available.add(action.id);
        }
      }
      if (!conn || names.some(name => !available.has(name))) {
        throw httpError('This connection or selected action is no longer available. Choose again.', 400);
      }
    }
  }

  // Issue the token and commit its rights together. A sibling token from an earlier grant
  // must never acquire a different set of rights during a second sign-in.
  // `newAgentDefaults`: rights for an Agent that this call makes, when the consent chose none (for example low trust
  // for a new OpenClaw identity, lib/agents/host-identities.mjs). They never change an Agent that exists.
  // `existingAgentId`: the Owner chose on the consent page to reconnect this agent. When no agent holds `clientId`
  // yet, the new client id moves to that agent, which keeps its name, Vault keys and permissions. Without it, or
  // without an exact client id match, a sign-in never joins an agent that exists.
  async bindOAuthAgent({ name, kind, clientId, profile, access, defaultCanManage, tokenHash, tokenHint, appSignIns = null, newAgentDefaults = null, accessTtlMs = undefined, computer = '', existingAgentId = null }, saveToken) {
    return this._withLock(async () => {
      const hot = await this._readHot({ locked: true });
      const agents = hot.config.agents;
      let index = clientId ? agents.findIndex(a => a.enabled && a.oauthClientId === clientId) : -1;
      let rebinding = false;
      if (existingAgentId !== null && existingAgentId !== undefined) {
        if (typeof existingAgentId !== 'string' || !existingAgentId) throw httpError('existingAgentId must be an agent id.', 400);
        if (index !== -1 && agents[index].id !== existingAgentId) {
          throw httpError('This app is already connected as another agent. Reconnect that agent instead.', 409);
        }
        if (index === -1) {
          if (!clientId) throw httpError('Only an OAuth sign-in can reconnect an agent.', 400);
          const target = agents.findIndex(a => a.id === existingAgentId);
          if (target === -1 || !isOAuthReconnectable(agents[target])) {
            throw httpError('That agent cannot be reconnected. It was removed, turned off, or is temporary.', 400);
          }
          if (agents.some(a => a.oauthClientId === clientId)) {
            throw httpError('This app is already linked to another agent.', 409);
          }
          index = target;
          rebinding = true;
        }
      }
      const previous = agents[index];
      if (!previous && agents.length >= limitOf('agentsPerWorkspace')) throw httpError('Maximum number of agents reached for this workspace.', 400);
      if (previous?.toolGrants && access && !access.toolGrants) {
        throw httpError('Choose actions explicitly to change this agent’s action grant.', 400);
      }
      if (rebinding && previous.toolGrants && access) {
        throw httpError('This agent has chosen actions. Reconnect it unchanged, then edit it in Agents.', 400);
      }
      const rights = { profile: previous?.toolGrants && !access ? previous.profile : profile };
      for (const field of ['canManage', 'memoryAccess', 'allowedConnections', 'allowedSkills', 'secrets', 'toolGrants', 'toolMode', 'modules', 'mounts', 'accessSet', 'approvalMode', 'accountChoice']) {
        if (access?.[field] !== undefined) rights[field] = access[field];
      }
      validateAgentModules(rights.modules);
      validateAgentAllowlist(rights.allowedConnections, 'allowedConnections');
      validateAgentAllowlist(rights.allowedSkills, 'allowedSkills');
      validateAgentSecrets(rights.secrets);
      const grants = rights.toolGrants ?? previous?.toolGrants;
      if (grants) await this.validateOAuthToolGrants(grants, rights.profile, hot, { appSignIns });
      let entry;
      if (previous) {
        entry = normalizeAgent({ ...previous, ...rights, ...(rebinding ? { oauthClientId: clientId } : {}) }, agents);
      } else {
        let displayName = name;
        for (let n = 2; agents.some(a => a.name.toLowerCase() === displayName.toLowerCase()); n++) {
          displayName = `${name.slice(0, 80 - String(n).length - 3)} (${n})`;
        }
        const defaults = newAgentDefaults && typeof newAgentDefaults === 'object' ? newAgentDefaults : {};
        const merged = { ...defaults, ...rights };
        entry = normalizeAgent({
          name: displayName, kind, oauthClientId: clientId, ...merged,
          accountChoice: defaultAccountChoice(hot.config.mcps, merged.accountChoice, { profile: merged.profile }),
          ...newAgentRights({ canManage: defaultCanManage, ...merged }),
        }, agents);
      }
      const now = Date.now();
      const resolvedAccessTtlMs = accessTtlMs === null
        ? null
        : (typeof accessTtlMs === 'number' && Number.isFinite(accessTtlMs) && accessTtlMs > 0
          ? accessTtlMs
          : resolveOAuthAccessTtlSeconds() * 1000);
      const sameRights = previous && Object.keys(rights).every(field => isDeepStrictEqual(entry[field], previous[field]));
      const prevExpiries = sameRights && previous?.tokenExpiries && typeof previous.tokenExpiries === 'object'
        ? previous.tokenExpiries
        : {};
      const nextExpiries = {};
      const liveHashes = [];
      if (sameRights) {
        for (const h of [...(previous.tokenHashes || []), previous.tokenHash].filter(Boolean)) {
          const exp = Number(prevExpiries[h]);
          if (Number.isFinite(exp) && exp <= now) continue;
          if (!liveHashes.includes(h)) liveHashes.push(h);
          if (Number.isFinite(exp)) nextExpiries[h] = exp;
        }
      }
      if (!liveHashes.includes(tokenHash)) liveHashes.push(tokenHash);
      if (resolvedAccessTtlMs !== null) {
        nextExpiries[tokenHash] = now + resolvedAccessTtlMs;
      } else {
        delete nextExpiries[tokenHash];
      }
      entry.tokenHashes = liveHashes.slice(-20);
      const keptSet = new Set(entry.tokenHashes);
      entry.tokenExpiries = {};
      for (const [h, exp] of Object.entries(nextExpiries)) {
        if (keptSet.has(h)) entry.tokenExpiries[h] = exp;
      }
      entry.tokenHash = tokenHash;
      entry.tokenHint = tokenHint;
      entry.tokenIssuedAt = { ...(entry.tokenIssuedAt || {}), [tokenHash]: issuedAtAfterRevocation(this.dir, entry.id, clientId, now) };
      if (computer) entry.tokenPlaces = { ...(entry.tokenPlaces || {}), [tokenHash]: computer };
      await this._persistInlineCatalogs(hot.inlineCatalogs);
      await saveToken(entry.id);
      if (previous) agents[index] = entry;
      else agents.push(entry);
      await this._saveHot(hot.config);
      return entry;
    });
  }

  // Verify whether an OAuth-bound agent is eligible to refresh without mutating tokens.
  // Owner-made permission edits are enforced live on every MCP request and never require sign-out;
  // only deletion, disablement, freeze, ephemeral expiry, unbinding, or explicit revocation block refresh.
  async checkOAuthAgentRefreshEligible({ agentId = null, clientId }) {
    const invalidGrant = (msg) =>
      Object.assign(new Error(msg), { status: 400, oauthError: 'invalid_grant', oauthDescription: msg });
    if (typeof clientId !== 'string' || !clientId.trim()) {
      throw invalidGrant('Refresh token is missing client_id.');
    }
    const cleanClientId = clientId.trim();
    const agents = await this.listAgentsShared();
    const current = agentId
      ? agents.find((a) => a.id === agentId) || null
      : agents.find((a) => a.oauthClientId === cleanClientId) || null;
    if (!current || current.oauthClientId !== cleanClientId) {
      throw invalidGrant('Agent access was removed or disconnected. Re-authenticate the agent.');
    }
    if (current.enabled === false) {
      throw invalidGrant('Agent access was disabled. Re-enable or re-authenticate the agent.');
    }
    if (current.ephemeral && current.expiresAt && Date.parse(current.expiresAt) <= Date.now()) {
      throw invalidGrant('Temporary agent access has expired. Re-authenticate the agent.');
    }
    const hasActiveToken = Boolean(current.tokenHash) || (Array.isArray(current.tokenHashes) && current.tokenHashes.length > 0);
    if (!hasActiveToken) {
      throw invalidGrant('Agent token was revoked. Re-authenticate the agent.');
    }
    return { id: current.id, name: current.name };
  }

  // Clamp ONLY one replaced OAuth access token hash to a short rotation grace window while
  // leaving other independent sessions' tokens on the same agent intact.
  async clampOAuthTokenExpiry(agentId, targetHash, graceMs = 60_000) {
    if (typeof agentId !== 'string' || !agentId || typeof targetHash !== 'string' || !targetHash) return false;
    const cleanGrace = Number.isFinite(graceMs) && graceMs >= 0 ? graceMs : 60_000;
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const agent = config.agents.find((a) => a.id === agentId);
      if (!agent || agent.tokenHash === targetHash) return false;
      if (!Array.isArray(agent.tokenHashes) || !agent.tokenHashes.includes(targetHash)) return false;
      const now = Date.now();
      const prevExpiries = agent.tokenExpiries && typeof agent.tokenExpiries === 'object' ? { ...agent.tokenExpiries } : {};
      const prevExp = Number(prevExpiries[targetHash]);
      if (Number.isFinite(prevExp) && prevExp <= now) return false;
      prevExpiries[targetHash] = Number.isFinite(prevExp) ? Math.min(prevExp, now + cleanGrace) : (now + cleanGrace);
      agent.tokenExpiries = prevExpiries;
      await this._persistInlineCatalogs(inlineCatalogs);
      await this._saveHot(config);
      return true;
    });
  }

  // Renew an OAuth access token for an already-bound enabled agent.
  // Never creates a new agent, never re-enables a disabled/frozen agent, and never overwrites permissions.
  async renewOAuthAgentToken({ agentId = null, clientId, expectedRightsDigest: _ignoredRightsDigest = null, replaceTokenHash = oauthRotation.getStore(), tokenHash, tokenHint, appSignIns: _ignoredAppSignIns = null, accessTtlMs = undefined }, saveToken) {
    const invalidGrant = (msg) =>
      Object.assign(new Error(msg), { status: 400, oauthError: 'invalid_grant', oauthDescription: msg });
    if (typeof clientId !== 'string' || !clientId.trim()) {
      throw invalidGrant('Refresh token is missing client_id.');
    }
    const cleanClientId = clientId.trim();
    return this._withLock(async () => {
      const hot = await this._readHot({ locked: true });
      const agents = hot.config.agents;
      const index = agentId
        ? agents.findIndex((a) => a.id === agentId)
        : agents.findIndex((a) => a.oauthClientId === cleanClientId);
      let current = index === -1 ? null : agents[index];
      if (!current || current.oauthClientId !== cleanClientId) {
        throw invalidGrant('Agent access was removed or disconnected. Re-authenticate the agent.');
      }
      const marker = workspaceRevocations(this.dir).find(m => m.agentId === current.id && m.clientId === cleanClientId);
      if (marker) current = liveAfterReplay(current, marker.revokedBefore);
      if (current.enabled === false) {
        throw invalidGrant('Agent access was disabled. Re-enable or re-authenticate the agent.');
      }
      const now = Date.now();
      if (current.ephemeral && current.expiresAt && Date.parse(current.expiresAt) <= now) {
        throw invalidGrant('Temporary agent access has expired. Re-authenticate the agent.');
      }
      const hasActiveToken = Boolean(current.tokenHash) || (Array.isArray(current.tokenHashes) && current.tokenHashes.length > 0);
      if (!hasActiveToken) {
        throw invalidGrant('Agent token was revoked. Re-authenticate the agent.');
      }
      const resolvedAccessTtlMs = typeof accessTtlMs === 'number' && Number.isFinite(accessTtlMs) && accessTtlMs > 0
        ? accessTtlMs
        : resolveOAuthAccessTtlSeconds() * 1000;
      const rotationGraceMs = 60 * 1000;
      const others = agents.filter((a) => a.id !== current.id);
      const entry = normalizeAgent({ ...current }, others);
      entry.createdAt = current.createdAt;
      const prevExpiries = current.tokenExpiries && typeof current.tokenExpiries === 'object' ? current.tokenExpiries : {};
      const nextExpiries = {};
      const liveHashes = [];
      const livePrior = [];
      for (const h of [...(current.tokenHashes || []), current.tokenHash].filter(Boolean)) {
        if (h === tokenHash || livePrior.includes(h)) continue;
        const prevExp = Number(prevExpiries[h]);
        if (Number.isFinite(prevExp) && prevExp <= now) continue;
        livePrior.push(h);
      }
      // Scope the 60s rotation clamp ONLY to the access token being replaced (or the lone prior
      // token on a single-session agent) so Window A refreshing does not force Window B to 401.
      const hashToClamp = typeof replaceTokenHash === 'string' && replaceTokenHash
        ? replaceTokenHash
        : livePrior.length === 1
          ? livePrior[0]
          : null;
      for (const h of livePrior) {
        const prevExp = Number(prevExpiries[h]);
        liveHashes.push(h);
        if (h === hashToClamp) {
          nextExpiries[h] = Number.isFinite(prevExp) ? Math.min(prevExp, now + rotationGraceMs) : (now + rotationGraceMs);
        } else if (Number.isFinite(prevExp)) {
          nextExpiries[h] = prevExp;
        }
      }
      liveHashes.push(tokenHash);
      nextExpiries[tokenHash] = now + resolvedAccessTtlMs;
      entry.tokenHashes = liveHashes.slice(-20);
      const keptSet = new Set(entry.tokenHashes);
      entry.tokenExpiries = {};
      for (const [h, exp] of Object.entries(nextExpiries)) {
        if (keptSet.has(h)) entry.tokenExpiries[h] = exp;
      }
      entry.tokenHash = tokenHash;
      entry.tokenHint = tokenHint;
      entry.tokenIssuedAt = { ...(entry.tokenIssuedAt || {}), [tokenHash]: marker ? Math.max(now, Number(marker.revokedBefore || 0) + 1) : now };
      await this._persistInlineCatalogs(hot.inlineCatalogs);
      await saveToken(entry.id);
      agents[index] = entry;
      await this._saveHot(hot.config);
      return entry;
    });
  }

  async listAgents() {
    return structuredClone(await this.listAgentsShared());
  }

  /** The agents for a lookup only: the cached list itself, frozen. Copy an agent before a change. */
  async listAgentsShared() {
    const { config } = await this._readHot({ shared: true });
    const markers = workspaceRevocations(this.dir);
    if (!markers.length) return config.agents;
    const agents = [...config.agents];
    for (const marker of markers) {
      const index = agents.findIndex(a => a.id === marker.agentId && a.oauthClientId === marker.clientId);
      if (index >= 0) agents[index] = liveAfterReplay(agents[index], marker.revokedBefore);
      if (marker.pending) await this.cleanOAuthReplay(marker);
    }
    return deepFreeze(agents);
  }

  async cleanOAuthReplay(marker, workspace = null) {
    try {
      const vault = workspace?.vault || new Vault(this.dir);
      const key = agentTokenVaultKey(marker.agentId);
      const saved = await vault.get(key);
      const agent = await this.revokeAllOAuthAgentTokens(marker.agentId, marker.clientId, marker.revokedBefore);
      if (saved && agent && !agent.tokenHashes.includes(hashAgentToken(saved))) {
        await vault.delete(key, null, { expectedValue: saved });
      }
      if (agent && workspace) {
        workspace.activity?.record({ agentId: agent.id, agentName: agent.name, method: 'oauth/replay-revoke', target: agent.name, ok: true });
        workspace.broadcast?.('agents', { at: Date.now() });
      }
      finishWorkspaceRevocation(this.dir, marker);
    } catch (err) {
      // Bearer lookup still applies the durable cutoff while disk cleanup is pending.
      console.warn('OAuth replay cleanup pending:', err?.code || 'storage error');
    }
  }

  /**
   * Read-only snapshot for GET /api/settings: reads hot config once (frozen) instead of cloning
   * config.json four separate times for settings, profiles, mcps, and agents.
   */
  async readSettingsSnapshot() {
    const { config } = await this._readHot({ shared: true });
    return {
      settings: structuredClone(config.settings),
      profiles: config.profiles,
      mcps: config.mcps,
      agents: config.agents,
    };
  }

  async getAgent(id) {
    if (typeof id !== 'string' || !id) return null;
    const agents = await this.listAgentsShared();
    const found = agents.find((a) => a.id === id);
    return found ? structuredClone(found) : null;
  }

  async addAgent(input) {
    if (!isPlainObject(input)) throw httpError('Agent input is required.', 400);
    if (typeof input.name !== 'string' || !input.name.trim()) {
      throw httpError('Agent name must be a non-empty string.', 400);
    }
    if (input.canManage !== undefined) validateBooleanField(input.canManage, 'canManage');
    if (input.enabled !== undefined) validateBooleanField(input.enabled, 'enabled');
    validateAgentSecrets(input.secrets);
    validateAgentAllowlist(input.allowedConnections, 'allowedConnections');
    validateAgentAllowlist(input.allowedSkills, 'allowedSkills');
    validateAgentModules(input.modules);
    validateApprovalTtlSeconds(input.approvalTtlSeconds);
    validateHostApprovalDelegation(input.hostApprovalDelegation);

    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      if (config.agents.length >= limitOf('agentsPerWorkspace')) {
        throw httpError('Maximum number of agents reached for this workspace.', 400);
      }
      const { id: _ignored, ...rest } = input;
      // A new Agent starts on the account that the owner marked as the default (inside its profile) of each
      // service that has several. With no mark it gets no choice, and a call that names no account is refused.
      rest.accountChoice = defaultAccountChoice(config.mcps, rest.accountChoice, { profile: rest.profile || 'all' });
      const entry = normalizeAgent({ ...rest, ...newAgentRights(rest) }, config.agents);
      entry.createdAt = new Date().toISOString();
      await this._persistInlineCatalogs(inlineCatalogs);
      config.agents.push(entry);
      await this._saveHot(config);
      return entry;
    });
  }

  async updateAgent(id, patch) {
    if (typeof id !== 'string' || !id) return null;
    if (!isPlainObject(patch)) {
      throw httpError('Agent patch must be an object.', 400);
    }
    if (patch.name !== undefined && (typeof patch.name !== 'string' || !patch.name.trim())) {
      throw httpError('Agent name must be a non-empty string.', 400);
    }
    if (patch.canManage !== undefined) validateBooleanField(patch.canManage, 'canManage');
    if (patch.enabled !== undefined) validateBooleanField(patch.enabled, 'enabled');
    if (patch.memoryOff !== undefined) validateBooleanField(patch.memoryOff, 'memoryOff');
    if (patch.noPersonalCredentials !== undefined) validateBooleanField(patch.noPersonalCredentials, 'noPersonalCredentials');
    if (patch.secrets !== undefined) validateAgentSecrets(patch.secrets);
    if (patch.allowedConnections !== undefined) validateAgentAllowlist(patch.allowedConnections, 'allowedConnections');
    if (patch.allowedSkills !== undefined) validateAgentAllowlist(patch.allowedSkills, 'allowedSkills');
    validateToolGrants(patch.toolGrants);
    if (patch.modules !== undefined) validateAgentModules(patch.modules);
    if (patch.approvalTtlSeconds !== undefined) validateApprovalTtlSeconds(patch.approvalTtlSeconds);
    if (patch.hostApprovalDelegation !== undefined) validateHostApprovalDelegation(patch.hostApprovalDelegation);

    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const idx = config.agents.findIndex((a) => a.id === id);
      if (idx === -1) return null;
      const current = config.agents[idx];
      const merged = { ...current };
      // A new key (lib/agents.mjs issueAgentToken): note when it was made.
      if (typeof patch.tokenHash === 'string' && patch.tokenHash && patch.tokenHash !== current.tokenHash) {
        merged.tokenIssuedAt = {
          ...(current.tokenIssuedAt || {}),
          [patch.tokenHash]: issuedAtAfterRevocation(this.dir, current.id, patch.oauthClientId ?? current.oauthClientId),
        };
      }
      // "Make permanent": the owner keeps a temporary (child) agent. Nothing makes an agent temporary again here.
      if (patch.ephemeral === false) {
        delete merged.ephemeral;
        delete merged.expiresAt;
      }
      for (const field of ['name', 'kind', 'profile', 'project', 'picture', 'mode', 'toolMode', 'modules', 'canManage', 'memoryAccess', 'memoryOff', 'noPersonalCredentials', 'secrets', 'allowedConnections', 'allowedSkills', 'toolGrants', 'pinnedSkills', 'instructions', 'accessSet', 'approvalMode', 'approvalTtlSeconds', 'hostApprovalDelegation', 'accountChoice', 'mounts', 'rateLimitPerMin', 'enabled', 'oauthClientId', 'tokenHash', 'tokenHashes', 'tokenExpiries', 'tokenHint', 'tokenPlaces']) {
        if (patch[field] !== undefined) merged[field] = patch[field];
      }
      const others = config.agents.filter((a) => a.id !== id);
      const next = normalizeAgent({ ...merged, id: current.id }, others);
      next.createdAt = current.createdAt;
      await this._persistInlineCatalogs(inlineCatalogs);
      config.agents[idx] = next;
      await this._saveHot(config);
      return next;
    });
  }

  // Changes several Agents in one write, under the lock. `fn(agents)` changes the copies of the records in place, can add a record with an id, and
  // gives a result. Each record is normalized again before the save. No change: no write. An error: no change.
  async changeAgents(fn) {
    if (typeof fn !== 'function') throw httpError('changeAgents needs a function.', 400);
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const agents = structuredClone(config.agents);
      const before = JSON.stringify(agents);
      const result = await fn(agents);
      if (JSON.stringify(agents) === before) return result;
      if (agents.length > limitOf('agentsPerWorkspace')) {
        throw httpError('Maximum number of agents reached for this workspace.', 400);
      }
      const next = [];
      for (const raw of agents) {
        const entry = normalizeAgent(raw, next);
        if (next.some((a) => a.id === entry.id)) throw httpError('Two agents cannot have the same id.', 409);
        next.push(entry);
      }
      config.agents = next;
      await this._persistInlineCatalogs(inlineCatalogs);
      await this._saveHot(config);
      return result;
    });
  }

  // Removes one key of an agent (the key list of the agent page), by the hash of the key. Other keys stay. Returns
  // the agent after the change, or null when the agent or the key is not there.
  async revokeAgentTokenHash(agentId, hash) {
    if (typeof agentId !== 'string' || typeof hash !== 'string' || !hash) return null;
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const agent = config.agents.find((item) => item.id === agentId);
      if (!agent || (agent.tokenHash !== hash && !(agent.tokenHashes || []).includes(hash))) return null;
      agent.tokenHashes = (agent.tokenHashes || []).filter((value) => value !== hash);
      if (agent.tokenExpiries && typeof agent.tokenExpiries === 'object') delete agent.tokenExpiries[hash];
      if (agent.tokenIssuedAt && typeof agent.tokenIssuedAt === 'object') delete agent.tokenIssuedAt[hash];
      if (agent.tokenHash === hash) {
        const now = Date.now();
        const remaining = agent.tokenHashes.filter((h) => {
          const exp = agent.tokenExpiries ? Number(agent.tokenExpiries[h]) : NaN;
          return !Number.isFinite(exp) || exp > now;
        });
        agent.tokenHash = remaining.length > 0 ? remaining[remaining.length - 1] : null;
        if (!agent.tokenHash) agent.tokenHint = null;
      }
      await this._persistInlineCatalogs(inlineCatalogs);
      await this._saveHot(config);
      return agent;
    });
  }

  // Compare the presented hash under the write lock so a late disconnect cannot revoke a new sign-in.
  // Revokes ONLY the presented access token hash so sibling windows/sessions of the same agent stay live.
  async revokeOAuthToken(clientId, hash) {
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const agent = config.agents.find((item) => item.oauthClientId === clientId &&
        (item.tokenHash === hash || item.tokenHashes.includes(hash)));
      if (!agent) return null;
      agent.tokenHashes = (agent.tokenHashes || []).filter((value) => value !== hash);
      if (agent.tokenExpiries && typeof agent.tokenExpiries === 'object') {
        delete agent.tokenExpiries[hash];
      }
      if (agent.tokenIssuedAt && typeof agent.tokenIssuedAt === 'object') {
        delete agent.tokenIssuedAt[hash];
      }
      if (agent.tokenHash === hash) {
        const now = Date.now();
        const remaining = agent.tokenHashes.filter((h) => {
          const exp = agent.tokenExpiries ? Number(agent.tokenExpiries[h]) : NaN;
          return !Number.isFinite(exp) || exp > now;
        });
        agent.tokenHash = remaining.length > 0 ? remaining[remaining.length - 1] : null;
        if (!agent.tokenHash) agent.tokenHint = null;
      }
      await this._persistInlineCatalogs(inlineCatalogs);
      await this._saveHot(config);
      return agent;
    });
  }

  // Revoke every OAuth access token for an agent (used on refresh-token replay detection).
  async revokeAllOAuthAgentTokens(agentId, clientId = null, cutoff = Infinity) {
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const agent = config.agents.find((item) => item.id === agentId && (!clientId || item.oauthClientId === clientId));
      if (!agent) return null;
      const cleaned = liveAfterReplay(agent, cutoff);
      if (agent === cleaned) return agent;
      Object.assign(agent, cleaned);
      await this._persistInlineCatalogs(inlineCatalogs);
      await this._saveHot(config);
      return agent;
    });
  }

  // Shares one more Vault key with an agent. Reads and writes under the lock, so a grant
  // made at the same time as an owner's edit keeps both.
  async grantAgentSecret(id, key) {
    if (typeof id !== 'string' || !id) return null;
    validateAgentSecrets([key]);
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const idx = config.agents.findIndex((a) => a.id === id);
      if (idx === -1) return null;
      const current = config.agents[idx];
      if (current.secrets.includes(key)) return current;
      if (current.secrets.length >= MAX_SECRETS_PER_AGENT) {
        throw httpError(`An agent can be granted at most ${MAX_SECRETS_PER_AGENT} secrets.`, 409);
      }
      const others = config.agents.filter((a) => a.id !== id);
      const next = normalizeAgent({ ...current, secrets: [...current.secrets, key] }, others);
      next.createdAt = current.createdAt;
      await this._persistInlineCatalogs(inlineCatalogs);
      config.agents[idx] = next;
      await this._saveHot(config);
      return next;
    });
  }

  // The owner added another account of a service (Add account). Every Agent without a choice for that
  // service stays on the first account, and the Agents the owner picked move to the new one.
  async adoptAccount(connId, agentIds = []) {
    if (typeof connId !== 'string' || !connId) return null;
    const picked = new Set((Array.isArray(agentIds) ? agentIds : []).filter((id) => typeof id === 'string'));
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const conn = config.mcps.find((m) => m.id === connId);
      if (!conn) return null;
      const key = serviceKeyOf(conn);
      const existingSiblings = accountsOfService(config.mcps, key).filter((m) => m.id !== connId);
      const first = existingSiblings[0];
      if (first) {
        pinAgentsToDefaultAccount(
          config.agents.filter((a) => !picked.has(a.id)),
          key,
          first.id,
          { connections: existingSiblings },
        );
      }
      const moved = [];
      for (const agent of config.agents) {
        if (!picked.has(agent.id)) continue;
        agent.accountChoice = { ...(agent.accountChoice || {}), [key]: connId };
        moved.push(agent.id);
      }
      await this._persistInlineCatalogs(inlineCatalogs);
      await this._saveHot(config);
      return { key, moved };
    });
  }

  // Makes one account of a multi-account service the default: for new agents, and for agents that had no
  // account of the service yet. It does not move an agent that has a choice, or that used the former default.
  async setDefaultAccount(connId) {
    if (typeof connId !== 'string' || !connId) return null;
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const idx = config.mcps.findIndex((m) => m.id === connId);
      if (idx === -1) return null;
      const conn = config.mcps[idx];
      if (!conn) return null;
      const key = serviceKeyOf(conn);
      const siblings = accountsOfService(config.mcps, key);
      // The account that was the default until now. Only an account with the mark was a default: with no mark,
      // an agent with no choice got "no default" for each call (lib/services.mjs: pickServiceAccount), so it
      // used no account of this service yet. Such an agent must get the account that the owner marks now, not
      // the first one in the list.
      const prevDefault = siblings.find((m) => m.defaultAccount === true) || null;
      if (prevDefault && prevDefault.id !== conn.id) {
        // Agents with no choice used the former default: they stay on it.
        pinAgentsToDefaultAccount(config.agents, key, prevDefault.id, { connections: siblings });
      }
      // The mark that a call reads when it does not name an account (lib/services.mjs: pickServiceAccount,
      // defaultAccountChoice). One account of a service has it. Without this the page showed "Default" and
      // each call still answered "no default".
      for (const sibling of siblings) {
        if (sibling.id !== conn.id) delete sibling.defaultAccount;
      }
      conn.defaultAccount = true;
      const firstIdx = config.mcps.findIndex((m) => serviceKeyOf(m) === key);
      if (firstIdx !== -1 && firstIdx !== idx) {
        config.mcps.splice(idx, 1);
        config.mcps.splice(firstIdx, 0, conn);
      }
      await this._persistInlineCatalogs(inlineCatalogs);
      await this._saveHot(config);
      return { key, defaultConnectionId: conn.id };
    });
  }

  // ---- Saved connections: names the owner keeps, with or without accounts (`savedServices`) ----
  // An account is in a saved connection when its `serviceKey` is `svc:<id>`. Agents never see the saved
  // connection itself: they see accounts only (`mcps`).

  async listSavedServices() {
    const { config } = await this._readHot({ shared: true });
    return structuredClone(Array.isArray(config.savedServices) ? config.savedServices : []);
  }

  // Is `key` the key of a connection of this workspace (saved, or the service of an account)?
  async isKnownServiceKey(key) {
    const clean = normalizeServiceKeyValue(key);
    if (!clean) return false;
    const { config } = await this._readHot({ shared: true });
    return knownServiceKeys(config).has(clean);
  }

  // A new saved connection. One with the same name (any case) is given back instead, with `existing: true`.
  async addSavedService({ name, category = null } = {}) {
    const cleanName = cleanSavedServiceName(name);
    if (!cleanName) throw httpError('Name is required.', 400);
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const list = Array.isArray(config.savedServices) ? config.savedServices : [];
      const same = list.find((s) => s.name.toLowerCase() === cleanName.toLowerCase());
      if (same) return { service: structuredClone(same), existing: true };
      if (list.length >= MAX_SAVED_SERVICES) {
        throw httpError('Maximum number of saved connections reached for this workspace.', 400);
      }
      const taken = new Set(list.map((s) => s.id));
      let id = randomBytes(5).toString('hex');
      while (taken.has(id)) id = randomBytes(5).toString('hex');
      const record = {
        id,
        key: savedServiceKey(id),
        name: cleanName,
        category: cleanSavedServiceCategory(category),
        createdAt: new Date().toISOString(),
      };
      config.savedServices = [...list, record];
      await this._persistInlineCatalogs(inlineCatalogs);
      await this._saveHot(config);
      return { service: structuredClone(record), existing: false };
    });
  }

  // Renames a saved connection or changes its category (`null` or '' clears it). Null when it is not there,
  // else { service, changed }. `changed: false`: the name and the category are what they were, and nothing
  // was written (the caller sends no "connections" event then).
  async updateSavedService(id, patch = {}) {
    if (typeof id !== 'string' || !id) return null;
    if (!isPlainObject(patch)) throw httpError('Update must be an object.', 400);
    let cleanName;
    if (patch.name !== undefined) {
      cleanName = cleanSavedServiceName(patch.name);
      if (!cleanName) throw httpError('Name is required.', 400);
    }
    if (patch.category !== undefined && patch.category !== null && typeof patch.category !== 'string') {
      throw httpError('category must be a string or null.', 400);
    }
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const list = Array.isArray(config.savedServices) ? config.savedServices : [];
      const idx = list.findIndex((s) => s.id === id);
      if (idx === -1) return null;
      const current = list[idx];
      const next = { ...current };
      if (cleanName !== undefined) {
        const clash = list.find((s, i) => i !== idx && s.name.toLowerCase() === cleanName.toLowerCase());
        if (clash) throw httpError(`A connection named "${clash.name}" already exists.`, 409);
        next.name = cleanName;
      }
      if (patch.category !== undefined) next.category = cleanSavedServiceCategory(patch.category);
      if (next.name === current.name && (next.category ?? null) === (current.category ?? null)) {
        return { service: structuredClone(current), changed: false };
      }
      config.savedServices = list.map((s, i) => (i === idx ? next : s));
      await this._persistInlineCatalogs(inlineCatalogs);
      await this._saveHot(config);
      return { service: structuredClone(next), changed: true };
    });
  }

  // Deletes a saved connection that has no account. One with an account is refused (409): the owner moves
  // or removes its accounts first. False when it is not there.
  async removeSavedService(id) {
    if (typeof id !== 'string' || !id) return false;
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const list = Array.isArray(config.savedServices) ? config.savedServices : [];
      const found = list.find((s) => s.id === id);
      if (!found) return false;
      const accounts = config.mcps.filter((m) => serviceKeyOf(m) === found.key);
      if (accounts.length > 0) {
        throw httpError(
          `"${found.name}" has ${accounts.length} account${accounts.length === 1 ? '' : 's'}. Move or remove ${accounts.length === 1 ? 'it' : 'them'} first.`,
          409,
        );
      }
      config.savedServices = list.filter((s) => s.id !== id);
      await this._persistInlineCatalogs(inlineCatalogs);
      await this._saveHot(config);
      return true;
    });
  }

  // A backup comes back (/api/restore). Each saved connection of the backup that is not here is made again
  // with the id it had: the `serviceKey` of its accounts, and what each Agent chose for it (`accountChoice`
  // under `svc:<id>`), then still name it. One that is here by its id stays as it is. When one with the same
  // name (any case) is here under another id, the accounts of the backup join that one. Nothing that is here
  // changes. Returns { keyMap, added, kept, skipped }; `keyMap` gives, for the key in the backup, the key here.
  async restoreSavedServices(rawList) {
    const wanted = normalizeSavedServices(rawList);
    const keyMap = new Map();
    if (wanted.length === 0) return { keyMap, added: [], kept: [], skipped: [] };
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const list = Array.isArray(config.savedServices) ? [...config.savedServices] : [];
      const added = [];
      const kept = [];
      const skipped = [];
      for (const item of wanted) {
        const here = list.find((s) => s.id === item.id)
          || list.find((s) => s.name.toLowerCase() === item.name.toLowerCase());
        if (here) {
          keyMap.set(item.key, here.key);
          kept.push(structuredClone(here));
          continue;
        }
        if (list.length >= MAX_SAVED_SERVICES) {
          skipped.push({ name: item.name, reason: 'Maximum number of saved connections reached for this workspace.' });
          continue;
        }
        const record = { ...item, createdAt: item.createdAt || new Date().toISOString() };
        list.push(record);
        keyMap.set(item.key, record.key);
        added.push(structuredClone(record));
      }
      if (added.length > 0) {
        config.savedServices = list;
        await this._persistInlineCatalogs(inlineCatalogs);
        await this._saveHot(config);
      }
      return { keyMap, added, kept, skipped };
    });
  }

  async removeAgent(id) {
    if (typeof id !== 'string' || !id) return false;
    await this.beforeAgentGoes?.(id);
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const next = config.agents.filter((a) => a.id !== id);
      if (next.length === config.agents.length) return false;
      await this._persistInlineCatalogs(inlineCatalogs);
      config.agents = next;
      await this._saveHot(config);
      return true;
    });
  }

  // ---- Profiles (first-class workspace scoping) ----

  // This is a management operation: callers enforce the account authorization
  // and connection allowlist before requesting any catalog grants.
  // knownProject: the caller found the project in listNamedProjects (it may exist only as a Skill tag).
  // Puts exact tools, or a whole Connection (toolName "*"), into a project.
  async addProjectTools(projectId, selections, { knownProject = false } = {}) {
    const project = validateProfileId(projectId);
    if (!Array.isArray(selections) || !selections.length || selections.length > 100) {
      throw httpError('Select between 1 and 100 tools. For a whole Connection use one entry with toolName "*".', 400);
    }
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      if (!knownProject && !config.profiles.some((p) => p.id === project) && !config.mcps.some((c) => connectionProjectIds(c).includes(project))) {
        throw httpError('Unknown project.', 404);
      }
      const grouped = new Map();
      for (const entry of selections) {
        if (!isPlainObject(entry) || typeof entry.connectionId !== 'string' || !entry.connectionId ||
            typeof entry.toolName !== 'string' || !entry.toolName) throw httpError('Invalid catalog tool.', 400);
        if (!grouped.has(entry.connectionId)) grouped.set(entry.connectionId, new Set());
        grouped.get(entry.connectionId).add(entry.toolName);
      }
      let added = 0, alreadyAvailable = 0, wholeAdded = 0;
      for (const [id, requested] of grouped) {
        const hot = config.mcps.find((c) => c.id === id);
        if (!hot?.enabled) throw httpError(`Connection "${id}" is ${hot ? 'off, so its tools are unavailable' : 'unavailable'}.`, 404);
        const conn = await this._hydrateConnection(hot, inlineCatalogs);
        const available = new Set(conn.tools.map((t) => t.name));
        if (requested.has('*') && !available.has('*')) {
          const count = conn.tools.filter((t) => isToolEnabled(conn, t.name)).length;
          if (hot.profiles.includes(project)) alreadyAvailable += count;
          else {
            hot.profiles = normalizeConnectionProfiles([...hot.profiles, project]);
            wholeAdded++;
            added += count;
          }
          requested.delete('*');
        }
        const grants = new Set(hot.projectToolGrants?.[project] || []);
        for (const name of requested) {
          if (!available.has(name) || !isToolEnabled(conn, name)) throw httpError(`Tool "${name}" is unavailable on Connection "${id}".`, 404);
          if (hot.profiles.includes(project) || grants.has(name)) alreadyAvailable++;
          else { grants.add(name); added++; }
        }
        if (grants.size) hot.projectToolGrants = { ...hot.projectToolGrants, [project]: [...grants].sort() };
      }
      if (added || wholeAdded) {
        await this._persistInlineCatalogs(inlineCatalogs);
        await this._saveHot(config);
      }
      return { project, added, alreadyAvailable, ...(wholeAdded ? { connectionsAdded: wholeAdded } : {}) };
    });
  }

  async listProfileRecords() {
    const { config } = await this._readHot();
    return structuredClone(config.profiles).sort(
      (a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id),
    );
  }

  /** All Job Defaults of the workspace; with `profile`, only the ones that hold there (effectiveJobDefaults). */
  async listJobDefaults({ profile = null } = {}) {
    const { config } = await this._readHot({ shared: true });
    const list = structuredClone(config.jobDefaults || []);
    return profile ? effectiveJobDefaults(list, profile) : list;
  }

  /** Replaces the whole list (PUT /api/defaults). */
  async setJobDefaults(list) {
    if (!Array.isArray(list)) throw httpError('jobDefaults must be a list.', 400);
    const next = normalizeJobDefaults(list, { strict: true });
    return this._writeJobDefaults(() => next);
  }

  /** Adds one entry, or replaces the entry for the same job and profile (POST /api/defaults). */
  async upsertJobDefault(input) {
    const entry = normalizeJobDefault(input, { strict: true });
    return this._writeJobDefaults((current) => {
      const slot = jobDefaultSlot(entry);
      const at = current.findIndex((d) => jobDefaultSlot(d) === slot || (input?.id && d.id === entry.id));
      if (at >= 0) return current.map((d, i) => (i === at ? { ...entry, id: d.id } : d));
      if (current.length >= MAX_JOB_DEFAULTS) throw httpError(`A workspace keeps at most ${MAX_JOB_DEFAULTS} job defaults.`, 400);
      return [...current, entry];
    });
  }

  /** Removes one entry by id (DELETE /api/defaults/:id). Returns false when there is none. */
  async removeJobDefault(id) {
    let removed = false;
    await this._writeJobDefaults((current) => {
      const next = current.filter((d) => d.id !== id);
      removed = next.length !== current.length;
      return next;
    });
    return removed;
  }

  async _writeJobDefaults(change) {
    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const next = normalizeJobDefaults(change(structuredClone(config.jobDefaults || [])), { strict: true });
      await this._persistInlineCatalogs(inlineCatalogs);
      config.jobDefaults = next;
      await this._saveHot(config);
      return structuredClone(next);
    });
  }

  async getProfile(id) {
    if (typeof id !== 'string' || !id) return null;
    if (PROFILE_CONTROL_RE.test(id) || id.trim().length > PROFILE_ID_MAX) return null;
    const cleanId = normalizeProfileTag(id);
    if (!cleanId || cleanId === 'all') return null;
    const { config } = await this._readHot();
    const found = config.profiles.find((p) => p.id === cleanId);
    return found ? structuredClone(found) : null;
  }

  async createProfile(input = {}) {
    if (!isPlainObject(input)) {
      throw httpError('Profile input must be an object.', 400);
    }
    const name = validateProfileName(input.name);
    const description = validateProfileDescription(input.description);
    const repositoryUrls = resolveProfileRepositoryUrls(input.repositoryUrls, input.repositoryUrl, { strict: true });
    const sharePreferences =
      input.sharePreferences !== undefined
        ? validateBooleanField(input.sharePreferences, 'sharePreferences')
        : false;
    const instructions = validateProfileInstructions(input.instructions ?? null);
    const id = validateProfileId(input.id, { fallbackName: name });

    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      if (config.profiles.some((p) => p.id === id)) {
        throw httpError(`Profile "${id}" already exists.`, 409);
      }
      if (config.profiles.length >= MAX_PROFILES) {
        throw httpError(`Maximum number of profiles (${MAX_PROFILES}) reached for this workspace.`, 400);
      }
      const now = new Date().toISOString();
      const record = {
        id,
        name,
        description,
        ...(repositoryUrls.length ? { repositoryUrl: repositoryUrls[0], repositoryUrls } : {}),
        ...(sharePreferences ? { sharePreferences: true } : {}),
        ...(instructions ? { instructions } : {}),
        ...profileAppearance(input, true),
        createdAt: now,
        updatedAt: now,
      };
      await this._persistInlineCatalogs(inlineCatalogs);
      config.profiles.push(record);
      await this._saveHot(config);
      return structuredClone(record);
    });
  }

  async updateProfile(id, patch = {}) {
    const cleanId = validateProfileId(id);
    if (!isPlainObject(patch)) {
      throw httpError('Profile patch must be an object.', 400);
    }
    const appearance = profileAppearance(patch, true);
    const nextName = patch.name !== undefined ? validateProfileName(patch.name) : undefined;
    const nextDesc =
      patch.description !== undefined ? validateProfileDescription(patch.description) : undefined;
    const hasRepoPatch = patch.repositoryUrls !== undefined || patch.repositoryUrl !== undefined;
    const nextRepos = hasRepoPatch
      ? resolveProfileRepositoryUrls(patch.repositoryUrls, patch.repositoryUrl, { strict: true })
      : undefined;
    const nextInstructions = patch.instructions !== undefined ? validateProfileInstructions(patch.instructions) : undefined;
    const nextLead = patch.lead !== undefined ? validateProfileLead(patch.lead) : undefined;
    const nextSharePreferences =
      patch.sharePreferences !== undefined
        ? validateBooleanField(patch.sharePreferences, 'sharePreferences')
        : undefined;
    // Owner-only, set by the importer in code: the PATCH route never passes it (lib/routes/memory-and-profiles.mjs).
    const nextInstall = patch.install !== undefined ? normalizeProfileInstall(patch.install) : undefined;

    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const idx = config.profiles.findIndex((p) => p.id === cleanId);
      const now = new Date().toISOString();
      // The lead is one of the Agents whose Limit names this Project.
      if (nextLead && !config.agents.some((a) => a.id === nextLead && normalizeProfileTag(a.profile) === cleanId)) {
        throw httpError('The lead must be an agent that uses this profile.', 400);
      }
      const applySetup = (record) => {
        if (nextInstructions !== undefined) {
          if (nextInstructions) record.instructions = nextInstructions;
          else delete record.instructions;
        }
        if (nextLead !== undefined) {
          if (nextLead) record.lead = nextLead;
          else delete record.lead;
        }
        if (nextSharePreferences !== undefined) {
          if (nextSharePreferences) record.sharePreferences = true;
          else delete record.sharePreferences;
        }
        if (nextInstall !== undefined) {
          if (nextInstall) record.install = nextInstall;
          else delete record.install;
        }
        return record;
      };

      if (idx !== -1) {
        const current = config.profiles[idx];
        const next = {
          ...current,
          ...appearance,
          id: current.id,
          name: nextName !== undefined ? nextName : current.name,
          description: nextDesc !== undefined ? nextDesc : current.description,
          createdAt: current.createdAt,
          updatedAt: now,
        };
        if (nextRepos !== undefined) {
          if (nextRepos.length) {
            next.repositoryUrl = nextRepos[0];
            next.repositoryUrls = nextRepos;
          } else {
            delete next.repositoryUrl;
            delete next.repositoryUrls;
          }
        }
        applySetup(next);
        await this._persistInlineCatalogs(inlineCatalogs);
        config.profiles[idx] = next;
        await this._saveHot(config);
        return structuredClone(next);
      }

      const referencedOnConnection = config.mcps.some(
        (mcp) =>
          connectionProjectIds(mcp).includes(cleanId),
      );
      const referencedOnAgent = config.agents.some(
        (agent) => normalizeProfileTag(agent.profile) === cleanId,
      );
      if (!referencedOnConnection && !referencedOnAgent) {
        return null;
      }
      if (config.profiles.length >= MAX_PROFILES) {
        throw httpError(`Maximum number of profiles (${MAX_PROFILES}) reached for this workspace.`, 400);
      }

      const promoted = {
        ...appearance,
        id: cleanId,
        name: nextName !== undefined ? nextName : cleanId,
        description: nextDesc !== undefined ? nextDesc : '',
        ...(nextRepos?.length ? { repositoryUrl: nextRepos[0], repositoryUrls: nextRepos } : {}),
        createdAt: now,
        updatedAt: now,
      };
      applySetup(promoted);
      await this._persistInlineCatalogs(inlineCatalogs);
      config.profiles.push(promoted);
      await this._saveHot(config);
      return structuredClone(promoted);
    });
  }

  async deleteProfile(id) {
    const cleanId = validateProfileId(id);

    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });

      const hadRecord = config.profiles.some((p) => p.id === cleanId);
      if (hadRecord) {
        config.profiles = config.profiles.filter((p) => p.id !== cleanId);
      }
      // The Job Defaults of the Profile go with it.
      const jobDefaultsBefore = (config.jobDefaults || []).length;
      config.jobDefaults = (config.jobDefaults || []).filter((d) => d.profile !== cleanId);
      const droppedJobDefaults = config.jobDefaults.length !== jobDefaultsBefore;

      const resetDefaultProfile = config.settings.defaultProfile === cleanId;
      if (resetDefaultProfile) {
        config.settings = { ...config.settings, defaultProfile: 'all' };
      }

      let updatedConnections = 0;
      for (let i = 0; i < config.mcps.length; i += 1) {
        const mcp = config.mcps[i];
        const currentProfiles = Array.isArray(mcp.profiles) ? mcp.profiles : ['all'];
        const hasToolGrants = Object.hasOwn(mcp.projectToolGrants || {}, cleanId);
        if (hasToolGrants || currentProfiles.some((p) => normalizeProfileTag(p) === cleanId)) {
          const nextProfiles = normalizeConnectionProfiles(
            currentProfiles.filter((p) => normalizeProfileTag(p) !== cleanId),
          );
          config.mcps[i] = { ...mcp, profiles: nextProfiles };
          if (hasToolGrants) {
            const remaining = { ...mcp.projectToolGrants };
            delete remaining[cleanId];
            if (Object.keys(remaining).length) config.mcps[i].projectToolGrants = remaining;
            else delete config.mcps[i].projectToolGrants;
          }
          updatedConnections += 1;
        }
      }

      // SECURITY INVARIANT: disable agents bound to the deleted profile and NEVER
      // widen agent.profile to 'all' (keep agent.profile === cleanId).
      let referencedAgents = 0;
      const disabledAgents = [];
      for (let i = 0; i < config.agents.length; i += 1) {
        const agent = config.agents[i];
        if (normalizeProfileTag(agent.profile) === cleanId) {
          referencedAgents += 1;
          if (agent.enabled !== false) {
            config.agents[i] = { ...agent, enabled: false };
            disabledAgents.push(agent.id);
          }
        }
      }

      // An agent that was only filed in this project stays as it is, in no project.
      let unfiledAgents = 0;
      config.agents = config.agents.map((agent) => {
        if (agent.project !== cleanId) return agent;
        unfiledAgents += 1;
        return { ...agent, project: null };
      });

      if (!hadRecord && !resetDefaultProfile && updatedConnections === 0 && referencedAgents === 0 && unfiledAgents === 0) {
        return null;
      }

      if (hadRecord || resetDefaultProfile || updatedConnections > 0 || disabledAgents.length > 0 || unfiledAgents > 0 || droppedJobDefaults) {
        await this._persistInlineCatalogs(inlineCatalogs);
        await this._saveHot(config);
      }

      return {
        deleted: true,
        id: cleanId,
        disabledAgents,
        updatedConnections,
      };
    });
  }

  async listProfiles() {
    const { config } = await this._readHot();
    const tags = new Set();
    for (const profile of config.profiles || []) {
      const clean = normalizeProfileTag(profile?.id);
      if (clean && clean !== 'all') tags.add(clean);
    }
    for (const mcp of config.mcps) {
      for (const p of connectionProjectIds(mcp)) {
        const clean = normalizeProfileTag(p);
        if (clean && clean !== 'all') tags.add(clean);
      }
    }
    return ['all', ...Array.from(tags).sort((a, b) => a.localeCompare(b))];
  }

  async importMcpJson(raw, { profile = 'all' } = {}) {
    let parsed;
    if (typeof raw === 'string') {
      try {
        parsed = JSON.parse(raw);
      } catch {
        throw httpError('Invalid JSON input.', 400);
      }
    } else {
      parsed = raw;
    }

    if (!isPlainObject(parsed)) {
      throw httpError('MCP config must be a JSON object.', 400);
    }

    const serversMap =
      parsed.mcpServers && isPlainObject(parsed.mcpServers)
        ? parsed.mcpServers
        : parsed;

    return this._withLock(async () => {
      const { config, inlineCatalogs } = await this._readHot({ locked: true });
      const added = [];
      const skipped = [];

      for (const [rawName, cfg] of Object.entries(serversMap)) {
        const name = String(rawName || '').trim();
        if (!name || !isPlainObject(cfg)) {
          skipped.push({ name: name || '(unnamed)', reason: 'Invalid server entry.' });
          continue;
        }

        if (config.mcps.length >= MAX_CONNECTIONS) {
          skipped.push({
            name,
            reason: 'Maximum number of connections reached for this workspace.',
          });
          continue;
        }

        const candidateInput = {
          name,
          transport: cfg.transport ?? cfg.type,
          url: cfg.url ?? cfg.serverUrl ?? null,
          headers: cfg.headers,
          command: cfg.command ?? null,
          args: cfg.args,
          env: cfg.env,
          ...(cfg.cwd !== undefined ? { cwd: cfg.cwd } : {}),
          ...(cfg.enabled !== undefined ? { enabled: cfg.enabled } : {}),
          ...(cfg.disabledTools !== undefined
            ? { disabledTools: cfg.disabledTools }
            : cfg.excludeTools !== undefined
              ? { disabledTools: cfg.excludeTools }
              : {}),
          ...(cfg.allowedTools !== undefined
            ? { allowedTools: cfg.allowedTools }
            : cfg.includeTools !== undefined
              ? { allowedTools: cfg.includeTools }
              : {}),
          profiles: [...(Array.isArray(cfg.profiles) ? cfg.profiles : []), profile],
        };

        if (containsVaultRef(candidateInput)) {
          skipped.push({
            name,
            reason: 'Imported MCP configs cannot reference Vault secrets directly.',
          });
          continue;
        }

        let entry;
        try {
          entry = buildNewEntry(candidateInput, config.mcps);
        } catch (err) {
          skipped.push({ name, reason: err?.message || 'Invalid server configuration.' });
          continue;
        }

        if (isDuplicateEntry(entry, config.mcps)) {
          skipped.push({ name, reason: 'Already exists.' });
          continue;
        }

        config.mcps.push(toHotConnection(entry));
        added.push(entry);
      }

      if (added.length > 0) {
        await this._persistInlineCatalogs(inlineCatalogs);
        const newCatalogWrites = [];
        for (const entry of added) {
          const catalog = extractCatalog(entry);
          if (!isEmptyCatalog(catalog)) {
            newCatalogWrites.push(this._writeCatalog(entry.id, catalog));
          }
        }
        if (newCatalogWrites.length > 0) {
          await Promise.all(newCatalogWrites);
        }
        await this._saveHot(config);
      }

      return { added, skipped };
    });
  }
}
