// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Loop MCP save tool handler (`loop__save`) decomposed by entity type.

import { execFile } from 'node:child_process';
import { structuredErrorResult } from '../../mcp-errors.mjs';
import { YOU, runAs } from '../../actor.mjs';
import { cloud } from '../../cloud.mjs';
import { connectionReadiness } from '../../connection-readiness.mjs';
import { isTokenRejected, noAutoOAuthAdvice } from '../sign-in.mjs';
import { normalizeSkillNeeds, skillNotReadyText } from '../../skill-needs.mjs';
import { sanitizeSlug } from '../../skills.mjs';
import { linkRightsFor } from '../../agent-handoff.mjs';
import { ACCOUNT_NONE, ANY_ACCOUNT } from '../../services.mjs';
import { findDuplicateEndpointConnection } from '../../connection-dedup.mjs';
import { projectToolCatalogView } from '../../project-catalog.mjs';
import { detectHubParent } from '../../hubs/index.mjs';
import { isInternalVaultKey } from '../../secret-refs.mjs';
import { isSharedConnection } from '../../shared-connection.mjs';
import { isExactDuplicateForCleanup } from '../../importers.mjs';
import {
  approvalFingerprint,
  stricterRule,
  vaultItemLeavesGuard,
  vaultItemMode,
} from '../../policies.mjs';
import { VAULT_TYPES, normalizeVaultCategory } from '../../vault.mjs';
import { MAX_SETUP_KEYS } from '../../vault-intake.mjs';
import { mayRequestCredential, openCredentialForm } from '../credential-form.mjs';
import { bindingRefuses, normalizeAllowedSinkEntry } from '../../sink.mjs';
import {
  MAX_CONTENT_LEN,
  canWriteMemory,
  containsSecretValue,
  isMemoryAccess,
  looksLikeSecret,
  memoryIsOff,
  normalizeMemoryAccess,
  ownerWritten,
  pickExternalMemoryTools,
  resolveExternalMemoryConnectionId,
} from '../../memory.mjs';
import { findByRef, notFoundMessage, refKey } from '../../item-refs.mjs';
import { isApiTransport, wantsOAuthPreflight } from '../../transports.mjs';
import { assertPersonalStoredConnection } from '../../personal-upstreams.mjs';
import { createOutboundPolicy, isPrivateOrLocalUrl, probeAuthRequirement } from '../../outbound-policy.mjs';
import { summarizeInstructions } from '../../connection-chart.mjs';
import {
  admitConnectionWrite,
  checkConnectionWrite,
  connectionInputRefs,
  deleteConnection,
  extractUrlSecrets,
  isSecretHeader,
  isValidConnectionId,
  resolveTransportLoose,
  resolveTransportStrict,
  secretArgs,
  sinkDisplay,
  sinkKey,
  sinkOf,
  sinksEqual,
  validateConnectionInput,
} from '../../connection-admission.mjs';
import { addedByFor, isAddedByAgent, isModelActor, isNamePending, memoryPinnedBy } from '../../context-names.mjs';
import { isToolEnabled } from '../../tool-enabled.mjs';
import { describeSecretRefs, normalizeVaultLabel, secretNamesText } from '../../vault-labels.mjs';
import {
  connectionMatchesProfile,
  itemEditableInProfile,
  itemMatchesProfile,
  normalizeConnectionProfiles,
  normalizeItemProfiles,
  normalizeProfileTag,
  profileNames,
} from '../../profiles.mjs';
import { removeWithUndo } from '../../undo.mjs';
import { createChildAgent, deleteChildAgent } from '../child-agents.mjs';
import { encodeInstallLink, parseBundle, planProfileInstall, publicPlan } from '../../profile-import.mjs';
import { BUNDLE_LIMITS } from '../../profile-export.mjs';
import { connectionReadiness as profileInstallReadiness } from '../../connection-readiness.mjs';
import { isPlainObject, safeLabel, searchResult, textResult } from '../tool-naming.mjs';
import {
  allowAgentHint,
  allowVaultItemHint,
  buildConnectionUrl,
  buildSignInUrl,
  canAskToAdd,
  catalogProfile,
  connectionAllowedForAccess,
  disabledModuleForType,
  findConnection,
  mcpActor,
  normalizeDashboardBase,
  skillAllowedForAccess,
  vaultFormUrl,
  writerLabel,
  memoryWriterId,
} from '../access-control.mjs';
import { MANY_DELETE_TYPES, MAX_DELETE_IDS } from '../tool-schemas.mjs';
import {
  SAVE_PUBLIC_TYPES,
  SAVE_TYPE_MODULES,
  WRITE_PUBLIC_TYPES,
  actionsForWriteTool,
  handoffHintForWriteAction,
} from '../surface-registry.mjs';
import {
  canSignInFromLink,
  canUpdateKeyFromLink,
  isCredentialHeader,
  signInFields,
  signInWaitMs,
  summarizeConnection,
  waitForSignIn,
} from '../sign-in.mjs';
import { GUARD_OWNER_ONLY, enforceApproval, refuseArgSecretRefs, resolveApprovalWaitMs } from '../execution-gateway.mjs';
import {
  APPROVAL_MODE_SET,
  VAULT_TYPE_SET,
  buildProfileConnectUrls,
  catalogStep,
  findCatalogTools,
  findMemory,
  findWorkspaceProjects,
  freeProjectId,
  itemTypeOf,
  matchProject,
  projectArg,
  projectNotFoundMessage,
  projectRecords,
  quotedList,
  resolveOriginFromAccess,
  skillNeedsFor,
} from './shared.mjs';
import { saveCatalogApp } from './catalog.mjs';
import { saveJobDefault } from './job-defaults.mjs';
import { ownerPagesFor } from './owner-pages.mjs';
import { rethrowServerFault } from '../../server-faults.mjs';

export const STORED_AS_PROFILES = new Set(['connection', 'skill', 'memory', ...VAULT_TYPES]);
// The Items that a save can put in a Project, and the words for them in a question to the owner (ADR 0001).
const SHARE_PLACED_TYPES = new Set(['memory', 'skill', 'connection', ...VAULT_TYPES]);
const SHARE_ITEM_WORDS = Object.freeze({
  memory: 'a memory',
  saved: 'a saved item',
  file: 'a file',
  task: 'a task',
  schedule: 'a schedule',
  skill: 'a skill',
  connection: 'a connection',
});
const DELETE_ABOUT_CHARS = 120;

// ---- Refusals that say what the owner can do (P2-4) ----
// The words of a refusal stay as they were. structuredContent adds a code, the field or the Vault keys that the
// refusal is about, and ownerUrl: the owner's dashboard page for it. That page opens only with the owner's sign-in,
// so the link gives the agent nothing. The agent of a guest never gets a link to the owner's pages.
export function ownerPageUrl(access, page, ref = '') {
  if (!access || access.memberAgent) return null;
  const base = normalizeDashboardBase(access.dashboardUrl);
  const clean = typeof ref === 'string' ? ref.trim() : '';
  if (page === 'connection') return clean ? `${base}#connections?conn=${encodeURIComponent(clean)}` : `${base}#connections`;
  if (page === 'agent') return clean ? `${base}#agents?agent=${encodeURIComponent(clean)}&tab=access` : `${base}#agents`;
  if (page === 'vault') return clean ? `${base}#vault?key=${encodeURIComponent(clean)}` : `${base}#vault`;
  if (page === 'billing') return `${base}#settings?tab=billing`;
  return null;
}

export function refusalResult(message, { code, field, keys, ownerUrl, ...extra } = {}) {
  const structured = {
    error: message,
    ...(code ? { code } : {}),
    ...(field ? { field } : {}),
    ...(Array.isArray(keys) && keys.length > 0 ? { keys } : {}),
    ...(ownerUrl ? { ownerUrl } : {}),
    ...extra,
  };
  return { ...textResult(message, true), structuredContent: structured };
}

const OWNER_ONLY_FIELD_RE = /^Only the Loop owner can set "([^"]+)"/;
const PROFILE_SCOPE_RE = /^This agent is limited to the "[^"]+" profile/;
const SIGNED_IN_ADDRESS_RE = /address of a signed-in connection/;

// The structured form of a refused connection write (lib/connection-admission.mjs). A code that admission set
// stays as it is; Loop names the other refusals by their words.
function admissionRefusal(err, { access, existing }) {
  rethrowServerFault(err);
  const message = err?.message || 'Could not save connection.';
  const keys = Array.isArray(err?.keys) ? err.keys.filter((k) => typeof k === 'string' && k && !isInternalVaultKey(k)) : [];
  const connectionUrl = ownerPageUrl(access, 'connection', existing?.id || '');
  const agentUrl = access?.agent?.id ? ownerPageUrl(access, 'agent', access.agent.id) : null;
  const ownerField = OWNER_ONLY_FIELD_RE.exec(message);
  let meta;
  if (err?.code === 'SECRET_NOT_SHARED') {
    meta = { code: err.code, keys, ownerUrl: agentUrl || ownerPageUrl(access, 'vault', keys[0]) };
  } else if (err?.code === 'VAULT_SINK_MISMATCH' || err?.code === 'VAULT_BINDING_MISMATCH') {
    meta = { code: err.code, keys, ownerUrl: ownerPageUrl(access, 'vault', keys[0]) };
  } else if (err?.code === 'OWNER_NOT_ASKED') {
    meta = { code: err.code, ownerUrl: connectionUrl };
  } else if (ownerField) {
    meta = { code: 'owner_only_field', field: ownerField[1], ownerUrl: connectionUrl };
  } else if (PROFILE_SCOPE_RE.test(message)) {
    meta = { code: 'profile_scope', field: 'profiles', ownerUrl: agentUrl };
  } else if (SIGNED_IN_ADDRESS_RE.test(message)) {
    meta = { code: 'signed_in_connection', field: 'url', ownerUrl: connectionUrl };
  } else if (err?.status === 403) {
    meta = { code: typeof err?.code === 'string' && err.code ? err.code : 'forbidden', ownerUrl: connectionUrl };
  } else {
    meta = { code: typeof err?.code === 'string' && err.code ? err.code : 'invalid_connection' };
  }
  return refusalResult(message, meta);
}

// A refusal of an agent without "It can change your Loop": its own access page, where only the owner turns it on.
function manageRefusalMeta(access) {
  return {
    code: 'agent_cannot_manage',
    field: 'canManage',
    ownerUrl: access?.agent?.id ? ownerPageUrl(access, 'agent', access.agent.id) : null,
  };
}

// The connection that a refused write names, for its owner page: an id, or data.id.
function connRefForRefusal(id, data) {
  const ref = id || (data && typeof data.id === 'string' ? data.id : '');
  return typeof ref === 'string' && isValidConnectionId(ref.trim()) ? ref.trim() : '';
}

function normalizeProfilesForCompare(profiles) {
  return normalizeConnectionProfiles(profiles);
}

function stringArraysEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function maskDetailUrlAndArgs(connLike) {
  const transport = resolveTransportLoose(connLike);
  if (transport === 'stdio') {
    const maskedArgs = Array.isArray(connLike.args) ? [...connLike.args] : [];
    for (const hit of secretArgs(maskedArgs)) {
      maskedArgs[hit.index] = `${hit.prefix}••••`;
    }
    const maskedConn = {
      transport: 'stdio',
      command: typeof connLike.command === 'string' ? connLike.command.trim() : '',
      args: maskedArgs,
      cwd: typeof connLike.cwd === 'string' && connLike.cwd.trim() ? connLike.cwd.trim() : null,
    };
    return {
      destination: sinkDisplay(maskedConn),
      sink: sinkOf(maskedConn),
      command: maskedConn.command,
      args: maskedArgs,
      cwd: maskedConn.cwd,
      envKeys: isPlainObject(connLike.env) ? Object.keys(connLike.env).sort() : [],
    };
  }
  const safeUrl = typeof connLike.url === 'string' ? extractUrlSecrets(connLike.url).maskUrl('••••') : null;
  return {
    destination: sinkDisplay(connLike),
    sink: sinkOf(connLike),
    ...(safeUrl ? { url: safeUrl } : {}),
  };
}

function copyTextToLocalClipboard(text) {
  return new Promise((resolve) => {
    const str = String(text ?? '');
    if (!str) return resolve({ ok: false, reason: 'empty_text' });
    const candidates =
      process.platform === 'darwin'
        ? [['pbcopy', []]]
        : process.platform === 'win32'
          ? [['clip', []]]
          : [
              ['wl-copy', []],
              ['xclip', ['-selection', 'clipboard']],
              ['xsel', ['--clipboard', '--input']],
            ];
    const tryNext = (idx) => {
      if (idx >= candidates.length) return resolve({ ok: false, reason: 'clipboard_tool_unavailable' });
      const [cmd, cmdArgs] = candidates[idx];
      let done = false;
      const finish = (res) => {
        if (done) return;
        done = true;
        resolve(res);
      };
      try {
        const child = execFile(cmd, cmdArgs, { timeout: 3000 }, (err) => {
          if (err) return tryNext(idx + 1);
          finish({ ok: true, tool: cmd });
        });
        child.stdin?.on('error', () => {});
        child.stdin?.end(str, 'utf8');
      } catch {
        tryNext(idx + 1);
      }
    };
    tryNext(0);
  });
}

function countOf(kind, n) {
  return `${n} ${n === 1 ? kind : kind === 'memory' ? 'memories' : `${kind}s`}`;
}

function nameList(names, max = 3) {
  const shown = names.slice(0, max).map((name) => safeLabel(name, 40));
  return names.length > max ? `${shown.join(', ')} and ${names.length - max} more` : shown.join(', ');
}

// One row per item on the owner's card, also when two items have the same name.
function rowsByLabel(items, label, about) {
  const rows = new Map();
  for (const item of items) {
    const name = safeLabel(label(item), 60);
    const text = Object.values(about(item)).filter((v) => v && v !== label(item)).join(' · ');
    rows.set(rows.has(name) ? `${name} (${item.id})` : name, text || item.id);
  }
  return Object.fromEntries(rows);
}

async function saveLoopInvite({ data, action, access, inviteStore, hasPlan, workspaceId, record }) {
  const inviteActions = saveActionsForType('invite', { includeSession: false });
  if (!inviteActions.includes(action)) {
    return textResult(`type "invite" supports action ${quotedList(inviteActions)}.`, true);
  }
  if (access?.memberAgent) {
    return textResult('Only the owner of this Loop can get personal Loop invite links.', true);
  }
  if (!inviteStore || typeof inviteStore.getOrCreateForUser !== 'function') {
    return textResult('Personal Loop invites are only available on hosted Loop Cloud.', true);
  }
  const workspaceKey = workspaceId || 'local';
  if (typeof hasPlan === 'function' && !(await hasPlan(workspaceKey))) {
    const billingUrl = ownerPageUrl(access, 'billing');
    return refusalResult(
      `Loop Connect is required to share invite links. Manage billing at ${billingUrl || 'the Plan settings of the Loop dashboard'}.`,
      { code: 'plan_required', ...(billingUrl ? { billingUrl, ownerUrl: billingUrl } : {}) },
    );
  }
  if (!cloud?.invites) {
    return refusalResult('Invite links are available in hosted Loop Cloud.', { code: 'cloud_feature_unavailable' });
  }
  const { InviteError, formatInviteShare } = cloud.invites;
  const hasUpdates = data?.inviterName !== undefined || data?.slug !== undefined;
  try {
    const rec = hasUpdates && typeof inviteStore.updateForUser === 'function'
      ? await inviteStore.updateForUser({
          workspaceId: workspaceKey,
          ...(data.inviterName !== undefined ? { inviterName: data.inviterName } : {}),
          ...(data.slug !== undefined ? { slug: data.slug } : {}),
        })
      : await inviteStore.getOrCreateForUser({ workspaceId: workspaceKey });
    const origin = resolveOriginFromAccess(access);
    const share = formatInviteShare(rec, origin);
    record?.({ method: 'invite/link', target: share.slug, ok: true });
    return textResult({
      inviteUrl: share.inviteUrl,
      shareMessage: share.shareMessage,
      slug: share.slug,
      inviterName: share.inviterName,
      quota: share.quota,
      used: share.used,
      remaining: share.remaining,
      displayHint: share.remaining > 0
        ? `Show "${share.inviteUrl}" (or shareMessage) directly to the user so they can share it to invite someone to Loop (${share.remaining} of ${share.quota} invites left).`
        : `Show "${share.inviteUrl}" to the user and note that all ${share.quota} invites have been used (0 remaining).`,
    });
  } catch (err) {
    if (err instanceof InviteError) {
      return textResult(err.publicMessage || err.message, true);
    }
    throw err;
  }
}

function patchSkillFrontmatter(rawMd, { nameVal, descVal, hasName, hasDesc }) {
  if (typeof rawMd !== 'string' || !rawMd.trim()) return '';
  const m = rawMd.match(/^(\uFEFF?\s*---[ \t]*\r?\n)([\s\S]*?)(\r?\n---[ \t]*(?:\r?\n|$))([\s\S]*)$/);
  if (!m) return rawMd;
  if (!hasName && !hasDesc) return rawMd;
  const [, open, fmBlock, close, body] = m;
  const lines = fmBlock.split(/\r?\n/);
  const upsertKey = (srcLines, key, value) => {
    const out = [];
    let replaced = false;
    const keyRe = new RegExp(`^${key}[ \\t]*:`);
    for (let i = 0; i < srcLines.length; i += 1) {
      if (!replaced && keyRe.test(srcLines[i])) {
        out.push(`${key}: ${JSON.stringify(value)}`);
        replaced = true;
        // Skip indented continuation lines of the previous value (e.g. folded/literal block scalar).
        while (i + 1 < srcLines.length && /^[ \t]+\S/.test(srcLines[i + 1])) i += 1;
      } else {
        out.push(srcLines[i]);
      }
    }
    if (!replaced) out.push(`${key}: ${JSON.stringify(value)}`);
    return out;
  };
  let nextLines = lines;
  if (hasName && nameVal) nextLines = upsertKey(nextLines, 'name', nameVal);
  if (hasDesc) nextLines = upsertKey(nextLines, 'description', descVal);
  return `${open}${nextLines.join('\n')}${close}${body}`;
}

/* ---------------- Per-Entity Save Handlers ---------------- */

async function handleVaultCapture(ctx) {
  const {
    type,
    id,
    args,
    data,
    vault,
    policyStore,
    approvalQueue,
    approvalId,
    approvalWaitDurationMs,
    waitForApproval,
    signal,
    access,
    record,
  } = ctx;
  const allowedArgKeys = ['type', 'action', 'id', 'data', 'approvalId', 'waitForApproval', 'waitForApprovalSeconds', 'waitMode', 'actor'];
  const unexpectedArgKeys = Object.keys(args).filter((k) => !allowedArgKeys.includes(k));
  if (!VAULT_TYPE_SET.has(type)) {
    return textResult('Capture requires a Vault type (for example "api_key", "token", "password", or "secret").', true);
  }
  if (unexpectedArgKeys.length > 0) {
    return textResult(`Capture does not accept argument(s): ${unexpectedArgKeys.join(', ')}.`, true);
  }
  if (args.data !== undefined && !isPlainObject(args.data)) {
    return textResult('Capture data must be an object with optional value and description.', true);
  }
  const allowedDataKeys = ['value', 'description'];
  const unexpectedDataKeys = Object.keys(data).filter((k) => !allowedDataKeys.includes(k));
  if (unexpectedDataKeys.length > 0) {
    return textResult(
      `Capture does not accept data field(s): ${unexpectedDataKeys.join(', ')}. Allowed data fields: value, description.`,
      true,
    );
  }
  const hasValue = Object.hasOwn(data, 'value');
  if (hasValue && (typeof data.value !== 'string' || !data.value.length || data.value.length > 65536)) {
    return textResult('Use a non-empty credential of at most 65536 characters.', true);
  }
  const hasDescription = Object.hasOwn(data, 'description') && data.description !== undefined;
  if (hasDescription && (typeof data.description !== 'string' || data.description.length > 500)) {
    return textResult('data.description must be a string of at most 500 characters.', true);
  }
  const description = hasDescription ? data.description.trim() : '';
  // The label names the item for the user (the Vault page, approval cards). Loop writes a label that it cannot keep
  // as it was in the characters of a label, and says so (labelAdjusted). A label that looks like the secret never
  // becomes a label, and never triggers a second request for the credential.
  const givenLabel = typeof id === 'string' ? id.trim() : '';
  const { label, adjusted } = normalizeVaultLabel(givenLabel, { value: hasValue ? data.value : '' });
  const labelFacts = {
    label,
    ...(givenLabel && adjusted ? { labelAdjusted: true } : {}),
    ...(!givenLabel ? { labelHint: 'Next time, give a short label that names the service and the account in id, for example "Boat.dev API key (work)".' } : {}),
  };
  const options = { label, ...(description ? { description } : {}), type, profile: access.profile };
  let receipt;
  if (hasValue) {
    const evalRes = await policyStore.evaluateAction({ action: 'save', vaultType: type });
    const blocked = await enforceApproval({
      approvalQueue,
      evalRes,
      kind: 'save',
      target: 'vault:capture',
      title: `Capture Vault ${type}: ${label}`,
      detail: { type, action: 'capture', label },
      fingerprint: approvalFingerprint({ kind: 'save', target: 'vault:capture', args: { ...options, value: data.value } }),
      approvalId,
      waitMs: approvalWaitDurationMs,
      waitForApproval,
      waitMode: args?.waitMode === 'async' ? 'async' : 'sync',
      signal,
      callToolName: 'loop__handoff',
      access,
      record,
    });
    if (blocked) return blocked;
    receipt = { ...(await vault.capture(data.value, options)), ...labelFacts };
    if (access.agent && !access.ownerSession) {
      receipt.nextStep = `Saved in the user's Vault as "${label}". No agent can use it or list it yet. If a task needs it, ${allowVaultItemHint(access, { secret: receipt.key })}`;
    }
  } else {
    // The key of the new item now, and a link that works for 24 hours,
    // also after Loop restarts (lib/vault-intake.mjs).
    receipt = { ...openCredentialForm({ access, vault, kind: type, label, ...(description ? { purpose: description } : {}) }), ...labelFacts };
  }
  return { ...textResult(receipt), structuredContent: receipt };
}

function createDeleteItems(ctx) {
  const {
    args,
    ownSaves,
    caller,
    callToolName = 'loop__write',
    approvalQueue,
    policyStore,
    approvalId,
    approvalWaitDurationMs,
    waitForApproval,
    signal,
    access,
    record,
  } = ctx;

  // The owner's delete rule (policies.actions.delete), and its one card. A delete uses it, and so does each change
  // that does the same harm as a delete: an agent's new text on a note the owner wrote (saveMemory), or an agent
  // that turns off a connection or its tools that it did not add (saveConnection). Returns null to go on.
  const askAsForDelete = async ({ target, title, detail, fingerprintArgs }) => enforceApproval({
    approvalQueue,
    evalRes: await policyStore.evaluateAction({ action: 'delete' }),
    kind: 'save',
    target,
    title,
    detail,
    fingerprint: approvalFingerprint({ kind: 'save', target, args: fingerprintArgs }),
    approvalId,
    waitMs: approvalWaitDurationMs,
    waitForApproval,
    signal,
    callToolName,
    access,
    record,
  });

  // One delete rule for every kind of item, for one item (id) or several (ids). Taking back your own
  // fresh save needs no approval; anything else follows the owner's policy, with one decision for
  // the whole list. `find` returns { item } or { error }; `about` is what the owner sees of an item.
  const deleteItems = async (kind, { refs, find, label, about, remove }) => {
    const many = args?.ids !== undefined;
    const items = new Map();
    const notDeleted = [];
    for (const ref of refs) {
      const { item, error } = await find(ref);
      if (item) items.set(item.id, item);
      else if (many) notDeleted.push({ id: ref, reason: error });
      else return textResult(error, true);
    }
    const list = [...items.values()];
    if (list.some((item) => !ownSaves.canTakeBack(caller, kind, item))) {
      const ids = list.map((item) => item.id).sort();
      const one = many ? null : list[0];
      const target = `${kind}:delete:${one ? one.id : 'batch'}`;
      const blocked = await askAsForDelete({
        target,
        title: one ? `Delete ${kind} "${label(one)}"` : `Delete ${countOf(kind, list.length)} (${nameList(list.map(label))})`,
        detail: {
          type: kind,
          action: 'delete',
          ...(one ? { id: one.id, ...about(one) } : { count: list.length, arguments: rowsByLabel(list, label, about) }),
        },
        fingerprintArgs: { type: kind, action: 'delete', ...(one ? { id: one.id } : { ids }) },
      });
      if (blocked) return blocked;
    }
    const deleted = [];
    for (const item of list) {
      try {
        const res = await remove(item);
        ownSaves.removed(caller, kind, item.id);
        if (!many) return textResult(res);
        const { deleted: _deleted, removed: _removed, forgotten: _forgotten, ...row } = res;
        deleted.push(row);
      } catch (err) {
        if (!many) throw err;
        notDeleted.push({ id: item.id, reason: err?.message || 'Could not delete it.' });
      }
    }
    return searchResult({
      deleted: deleted.length > 0,
      count: deleted.length,
      items: deleted,
      ...(notDeleted.length > 0 ? { notDeleted } : {}),
    }, 1, deleted.length === 0);
  };
  const deleteRefs = (ref) => (args?.ids !== undefined ? args.ids.map((x) => x.trim()) : [ref]);
  return { deleteItems, deleteRefs, askAsForDelete };
}

// ---- One-page setup for a connection that needs the owner (setupUrl) ----
// A web connection (not a local program, a hub or a built-in) that names Vault keys that the agent does not have,
// or a key that is bound to another destination, gets one Loop page where the owner types or picks the keys,
// allows the agent, binds the destination, and connects. The agent never sees a value, and the page never says
// whether a named key already exists. The owner does every write on that page (the agent approves nothing).
const SETUP_TRANSPORTS = new Set(['rest', 'openapi', 'graphql', 'http', 'sse']);
// The fields of an agent's write that the draft keeps (never `token`: it can hold a raw key).
const DRAFT_INPUT_FIELDS = [
  'id',
  'name',
  'description',
  'accountLabel',
  'defaultAccount',
  'agentNote',
  'transport',
  'type',
  'url',
  'specUrl',
  'apiOperations',
  'headers',
  'profiles',
  'enabled',
  'disabledTools',
  'allowedTools',
  'pinnedTools',
];
const PLACEHOLDER_ONLY_TOKEN_RE = /^(?:Bearer\s+)?(\{\{vault:[^}]+\}\})$/i;

function connectionDraftInput(admissionInput) {
  const out = {};
  for (const field of DRAFT_INPUT_FIELDS) {
    if (admissionInput[field] !== undefined) out[field] = admissionInput[field];
  }
  if (admissionInput.token !== undefined) {
    // A token that is only a placeholder becomes the Authorization header; a raw token never goes in a draft.
    const m = typeof admissionInput.token === 'string' ? PLACEHOLDER_ONLY_TOKEN_RE.exec(admissionInput.token.trim()) : null;
    if (!m) return null;
    out.headers = { ...(isPlainObject(out.headers) ? out.headers : {}), Authorization: `Bearer ${m[1]}` };
  }
  return out;
}

// True when the draft would keep a raw credential (the intake table is not the encrypted Vault).
function draftHoldsRawSecret(input) {
  if (isPlainObject(input.headers)) {
    for (const [name, value] of Object.entries(input.headers)) {
      if (typeof value !== 'string') return true;
      const rest = value
        .replace(/\{\{vault:[^}]+\}\}/g, '')
        .replace(/^\s*(?:Bearer|Basic|Token)\b/i, '')
        .trim();
      if (rest && isSecretHeader(name, rest)) return true;
    }
  }
  for (const raw of [input.url, input.specUrl]) {
    if (typeof raw === 'string' && raw && extractUrlSecrets(raw).secrets.length > 0) return true;
  }
  return false;
}

// The binding that the page offers: the sink key of the connection ("api:" with base path and query for a web
// API, "origin:" for an MCP server), so a key typed there goes only to this connection's base address.
function setupDestinationOf(conn) {
  const key = sinkKey(conn);
  const norm = key ? normalizeAllowedSinkEntry(key) : null;
  if (norm && (norm.startsWith('api:') || norm.startsWith('origin:'))) return norm;
  const origin = typeof conn?.url === 'string' ? normalizeAllowedSinkEntry(conn.url) : null;
  return origin && origin.startsWith('origin:') ? origin : null;
}

function hostOfUrl(raw) {
  try {
    return new URL(String(raw).replace(/\{\{vault:[^}]+\}\}/g, 'x')).host;
  } catch {
    return '';
  }
}

/**
 * Opens the one-page setup for a refused connection save, or returns null (the caller then gives the refusal).
 * mode 'setup': err is SECRET_NOT_SHARED; mode 'rebind': err is VAULT_SINK_MISMATCH (a shared key bound elsewhere).
 */
async function connectionSetupHandoff({
  mode,
  err,
  access,
  vault,
  existing,
  proposedNext,
  proposedTransport,
  admissionInput,
  effectivePolicy,
  id,
  newId,
}) {
  if (!access?.agent?.id || access.ownerSession || !mayRequestCredential(access)) return null;
  if (!vault || typeof vault.openCaptureForm !== 'function' || typeof vault.newCaptureKey !== 'function') return null;
  if (!SETUP_TRANSPORTS.has(proposedTransport)) return null;
  const keys = [...new Set((Array.isArray(err?.keys) ? err.keys : []).filter((k) => typeof k === 'string' && k))];
  if (keys.length === 0 || keys.some(isInternalVaultKey)) return null;
  // Only keys that the agent wrote in this call. A change that only moves the keys a connection already has
  // (G3b-03: a new address, no new key) never gets a page: that stays a plain refusal.
  const written = new Set(connectionInputRefs(admissionInput));
  if (!keys.every((k) => written.has(k))) return null;
  const url = typeof proposedNext.url === 'string' ? proposedNext.url.trim() : '';
  if (!url) return null;
  const moves = Boolean(existing) && !sinksEqual(existing, proposedNext);
  if (mode === 'rebind' && typeof vault.getMeta === 'function') {
    // The refusal names the first locked key; the page names every key of this write that is locked elsewhere,
    // so the owner sees each key that the yes lets go here (and Loop binds no other key).
    const before = new Set(existing && !moves ? connectionInputRefs(existing) : []);
    for (const key of written) {
      if (keys.includes(key) || before.has(key) || isInternalVaultKey(key)) continue;
      const meta = await vault.getMeta(key).catch(() => null);
      if (meta && bindingRefuses(meta, proposedNext)) keys.push(key);
    }
  }
  if (keys.length > MAX_SETUP_KEYS) return null;
  // Never a page that moves a signed-in connection: only the owner changes that address, in the dashboard.
  if (existing?.oauth && moves) return null;
  const destination = setupDestinationOf(proposedNext);
  if (!destination) return null;
  const input = connectionDraftInput(admissionInput);
  if (!input || draftHoldsRawSecret(input)) return null;
  // The owner saves the connection on the page: it stays in the project of the agent that asked.
  const agentProfile = normalizeProfileTag(catalogProfile(access));
  if (!existing && input.profiles === undefined && agentProfile && agentProfile !== 'all') input.profiles = [agentProfile];
  // The address passed the check of the save; the specification of an OpenAPI connection is checked here.
  if (proposedTransport === 'openapi' && proposedNext.specUrl && typeof effectivePolicy?.assertConnectionUrl === 'function') {
    try {
      await effectivePolicy.assertConnectionUrl(proposedNext.specUrl);
    } catch {
      return null;
    }
  }

  const connName = String(proposedNext.name || existing?.name || id || 'API').trim().slice(0, 80) || 'API';
  const host = hostOfUrl(url) || destination.replace(/^(?:origin:|api:)/, '');
  const privateAddress =
    isPrivateOrLocalUrl(url) ||
    (proposedTransport === 'openapi' && proposedNext.specUrl ? isPrivateOrLocalUrl(proposedNext.specUrl) : false);
  const captureKeys = mode === 'setup' ? keys.map(() => vault.newCaptureKey()) : [];
  const fromUrl = existing && typeof existing.url === 'string' ? existing.url : '';
  const draft = {
    mode,
    name: connName,
    transport: proposedTransport,
    url,
    ...(proposedNext.specUrl ? { specUrl: proposedNext.specUrl } : {}),
    ...(typeof proposedNext.description === 'string' && proposedNext.description.trim()
      ? { description: proposedNext.description.trim().slice(0, 500) }
      : {}),
    input,
    ...(existing
      ? { existingId: existing.id, fromSink: sinkKey(existing) || '', ...(moves && fromUrl ? { fromUrl } : {}), ...(moves ? { moves: true } : {}) }
      : id ? { id: newId } : {}),
    toSink: sinkKey(proposedNext) || '',
    ...(privateAddress ? { privateAddress: true } : {}),
    ...(mode === 'setup' ? { missingKeys: keys, captureKeys } : { rebindKeys: keys }),
  };
  const purpose =
    mode === 'rebind'
      ? `Use a saved key with ${connName} (${host})`
      : `${existing ? 'Update' : 'Connect'} ${connName} (${host})`;
  let formId;
  try {
    formId = vault.openCaptureForm({
      label: mode === 'rebind' ? `${connName} saved key` : keys.length === 1 ? `${connName} API key` : `${connName} keys`,
      type: 'api_key',
      profile: access.profile,
      agentId: access.agent.id,
      purpose,
      ...(captureKeys[0] ? { key: captureKeys[0] } : {}),
      destination,
      connectionDraft: draft,
    });
  } catch {
    // For example: this agent already has the most open forms. The plain refusal follows.
    return null;
  }
  const setupUrl = vaultFormUrl(access.dashboardUrl, formId);
  const keyMap = Object.fromEntries(keys.map((k, i) => [k, captureKeys[i]]));
  if (mode === 'rebind') {
    const vaultUrl = `${normalizeDashboardBase(access.dashboardUrl)}#vault?key=${encodeURIComponent(keys[0])}`;
    const receipt = {
      saved: false,
      status: 'owner_action_required',
      reason: 'secret_bound_elsewhere',
      error: err.message,
      ...(typeof err?.code === 'string' ? { code: err.code } : {}),
      setupUrl,
      formUrl: setupUrl,
      vaultUrl,
      expiresInHours: 24,
      keys,
      destination,
      nextStep:
        `Give the user setupUrl once. On that Loop page the owner can allow the saved key at ${host} and connect ${connName}, ` +
        'or change the key in the Vault (vaultUrl). You cannot change where a key may go. Do not ask for the key in chat.',
    };
    return {
      ...textResult(`${err.message} The owner can allow it on one Loop page: ${setupUrl} (or in the Vault: ${vaultUrl}). Nothing was saved.`, true),
      structuredContent: receipt,
    };
  }
  const receipt = {
    saved: false,
    status: 'input_required',
    reason: 'secret_setup_required',
    setupUrl,
    formUrl: setupUrl,
    expiresInHours: 24,
    ...(keys.length === 1 ? { key: captureKeys[0], use: `{{vault:${captureKeys[0]}}}` } : { keys: keyMap }),
    destination,
    missingSecrets: keys,
    ...(existing ? { connectionId: existing.id } : {}),
    ...(moves && fromUrl ? { fromUrl, toUrl: url } : {}),
    nextStep:
      `Give the user setupUrl once. On that one Loop page they can type or pick the ${keys.length === 1 ? 'key' : 'keys'}, allow this agent, ` +
      `bind ${host}, and ${existing ? 'update' : 'connect'} ${connName} in one click. Do not ask for a key in chat.`,
  };
  // A brand-new web API connection: the page is the next step. Every other case stays a refusal that names the
  // keys (an MCP server, a change of a saved connection), with the page as the way out.
  if (!existing && isApiTransport(proposedTransport)) {
    return { ...textResult(receipt), structuredContent: receipt };
  }
  return {
    ...textResult(`${err.message} Nothing was saved. The owner can add the ${keys.length === 1 ? 'key' : 'keys'} and ${existing ? 'update' : 'connect'} ${connName} on one Loop page: ${setupUrl}`, true),
    structuredContent: { ...receipt, error: err.message, ...(typeof err?.code === 'string' ? { code: err.code } : {}) },
  };
}

/**
 * One Loop page for a new server that takes only an API key (the sign-in probe found no OAuth: api_key_only).
 * The owner pastes or picks the key there and connects the server in one step. The draft names a new capture key
 * in the Authorization header, so the agent never sees a value. Loop starts no OAuth against this address, and the
 * outbound policy checks the address again before the page opens. Returns null when there is no page (the caller
 * then gives the plain answer).
 */
async function apiKeyOnlySetupHandoff({ access, vault, proposedNext, proposedTransport, admissionInput, policy, id, newId, keyHeader = 'Authorization' }) {
  if (!access?.agent?.id || access.ownerSession || !mayRequestCredential(access)) return null;
  if (!vault || typeof vault.openCaptureForm !== 'function' || typeof vault.newCaptureKey !== 'function') return null;
  if (!SETUP_TRANSPORTS.has(proposedTransport)) return null;
  const url = typeof proposedNext.url === 'string' ? proposedNext.url.trim() : '';
  if (!url || typeof policy?.assertConnectionUrl !== 'function') return null;
  try {
    await policy.assertConnectionUrl(url);
  } catch {
    return null;
  }
  const destination = setupDestinationOf(proposedNext);
  if (!destination) return null;
  const base = connectionDraftInput(admissionInput);
  if (!base || draftHoldsRawSecret(base)) return null;
  const captureKey = vault.newCaptureKey();
  const headers = {};
  if (isPlainObject(base.headers)) {
    for (const [name, value] of Object.entries(base.headers)) {
      if (String(name).toLowerCase() !== 'authorization') headers[name] = value;
    }
  }
  headers[keyHeader] = keyHeader === 'Authorization' ? `Bearer {{vault:${captureKey}}}` : `{{vault:${captureKey}}}`;
  const input = { ...base, headers };
  // The owner saves the connection on the page: it stays in the project of the agent that asked. An agent that is
  // limited to a project never gets a page for a connection outside it (the save refuses that write too).
  const agentProfile = normalizeProfileTag(catalogProfile(access));
  if (agentProfile && agentProfile !== 'all') {
    if (input.profiles === undefined) input.profiles = [agentProfile];
    else if (!normalizeConnectionProfiles(input.profiles).includes(agentProfile)) return null;
  }

  const connName = String(proposedNext.name || id || 'API').trim().slice(0, 80) || 'API';
  const host = hostOfUrl(url) || destination.replace(/^(?:origin:|api:)/, '');
  const draft = {
    mode: 'setup',
    reason: 'api_key_only',
    name: connName,
    transport: proposedTransport,
    url,
    ...(typeof proposedNext.description === 'string' && proposedNext.description.trim()
      ? { description: proposedNext.description.trim().slice(0, 500) }
      : {}),
    input,
    ...(id ? { id: newId } : {}),
    toSink: sinkKey(proposedNext) || '',
    ...(isPrivateOrLocalUrl(url) ? { privateAddress: true } : {}),
    missingKeys: [captureKey],
    captureKeys: [captureKey],
  };
  let formId;
  try {
    formId = vault.openCaptureForm({
      label: `${connName} API key`,
      type: 'api_key',
      profile: access.profile,
      agentId: access.agent.id,
      purpose: `Connect ${connName} (${host}) with an API key`,
      key: captureKey,
      destination,
      connectionDraft: draft,
    });
  } catch {
    // For example: this agent already has the most open forms.
    return null;
  }
  const setupUrl = vaultFormUrl(access.dashboardUrl, formId);
  return { setupUrl, formUrl: setupUrl, key: captureKey, destination, host, connName };
}

// An app of the Catalog that has a key and no sign-in (treg): the owner pastes the key on a Loop page, and that page
// saves the connection. `keyApp`: { name, header, keyPage, ownerPage } (lib/mcp/handlers/catalog.mjs).
async function openKeyAppPage(keyApp, step) {
  const setup = await apiKeyOnlySetupHandoff({ ...step, keyHeader: keyApp.header });
  if (!setup) {
    return refusalResult(`${keyApp.name} needs an API key, and this agent cannot open a page for one. The owner adds ${keyApp.name} on the Catalog page of Loop.`, {
      code: 'requires_api_key',
      ownerUrl: keyApp.ownerPage || null,
    });
  }
  const receipt = {
    saved: false,
    status: 'input_required',
    reason: 'requires_api_key',
    setupUrl: setup.setupUrl,
    formUrl: setup.formUrl,
    expiresInHours: 24,
    nextStep:
      `Give the user setupUrl once. On that one Loop page they paste their ${keyApp.name} key${keyApp.keyPage ? ` (from ${keyApp.keyPage})` : ''} and connect ${keyApp.name}. ` +
      `Do not ask for the key in chat. Then find the connection with loop__search({ type: "connections", query: "${keyApp.name}" }).`,
  };
  return { ...textResult(receipt), structuredContent: receipt };
}

async function saveConnection(ctx) {
  const {
    store,
    vault,
    pool,
    policyStore,
    approvalQueue,
    args,
    callToolName = 'loop__write',
    access,
    record,
    outboundPolicy,
    signal,
    onCatalogMutation,
    searchIndex,
    reach,
    action,
    id,
    data,
    approvalId,
    waitForApproval,
    approvalWaitDurationMs,
    approvalOverride,
    askToAdd,
    onlyNew,
    askOwnerToAdd,
    tellAdded,
    deleteItems,
    deleteRefs,
    askAsForDelete,
    connectLinks,
    workspaceId,
    dashboardUrl,
    keyApp = null,
  } = ctx;

  if (access.agent && !access.ownerSession && (args?.approval !== undefined || data?.approval !== undefined)) {
    return refusalResult('Agents cannot change approval policies. Update approval rules in the Loop dashboard.', {
      code: 'owner_only_field',
      field: 'approval',
      ownerUrl: ownerPageUrl(access, 'connection', connRefForRefusal(id, data)),
    });
  }

  const savedConnection = async (ref) => {
    const direct = ref ? await store.get(ref) : null;
    if (direct) {
      if (!connectionMatchesProfile(direct, reach, { requireEnabled: false })) {
        return { error: 'Connection is outside this agent’s project.' };
      }
      if (!connectionAllowedForAccess(direct, access, { requireEnabled: false })) {
        return { error: `Connection "${direct.id}" is not allowed for this agent.` };
      }
      return { item: direct };
    }
    const found = await findConnection(store, access, ref, { requireEnabled: false });
    return found.item ? { item: found.item } : { error: notFoundMessage('Connection', ref, found) };
  };
  const connRef = id || String(data.id || '').trim();

  if (action === 'invite') {
    if (!access.canManage) {
      return refusalResult('Only an agent with "It can change your Loop" can create Connect Links.', {
        code: 'cannot_manage',
        ownerUrl: ownerPageUrl(access, 'connection', connRefForRefusal(id, data)),
      });
    }
    if (!connectLinks || !cloud?.connectLinks) {
      return textResult('Connect Links are not enabled on this Loop server.', true);
    }
    const { item: conn, error } = await savedConnection(connRef);
    if (!conn) return textResult(error, true);
    if (isSharedConnection(conn)) {
      return textResult('Cannot create a Connect Link on a connection shared by someone else.', true);
    }
    const settingsNow = (typeof store.getSettings === 'function' ? await store.getSettings().catch(() => null) : null) || {};
    const ownerName = settingsNow.ownerName || 'Owner';
    let origin = 'http://127.0.0.1:8799';
    const rawOriginUrl = access?.dashboardUrl || dashboardUrl || '';
    if (rawOriginUrl) {
      try { origin = new URL(rawOriginUrl).origin; } catch { /* fallback */ }
    }
    try {
      const result = await cloud.connectLinks.createConnectLinkForConnection({
        source: conn,
        accountLabel: typeof data.accountLabel === 'string' ? data.accountLabel : '',
        ttlMinutes: data.ttlMinutes,
        mode: typeof data.mode === 'string' ? data.mode : '',
        headerName: typeof data.headerName === 'string' ? data.headerName : '',
        headerPrefix: data.headerPrefix,
        profiles: Array.isArray(data.profiles) ? data.profiles : (Array.isArray(data.projects) ? data.projects : null),
        ownerName,
        workspaceId: workspaceId || 'local',
        origin,
        store,
        vault,
        pool,
        connectLinks,
        policy: outboundPolicy,
        scheduleConnectionsBroadcast: () => onCatalogMutation?.('connections'),
        agentId: access.agent?.id || '',
      });
      record({
        method: 'connect_link/create',
        target: result.link.connectionId,
        connectionId: result.link.connectionId,
        account: result.link.accountLabel || '',
        ok: true,
      });
      const label = result.link.accountLabel ? ` (${result.link.accountLabel})` : '';
      return textResult(JSON.stringify({
        ok: true,
        connectUrl: result.connectUrl,
        link: result.link,
        connectionId: result.link.connectionId,
        instructions: `Send connectUrl to the person connecting ${result.link.serviceName}${label}. No Loop login is required; the link is single-use and expires at ${result.link.expiresAt}.`,
      }, null, 2));
    } catch (err) {
      rethrowServerFault(err);
      return textResult(err?.message || 'Could not create Connect Link.', true);
    }
  }

  if (action === 'sync') {
    const { item: conn, error } = await savedConnection(connRef);
    if (!conn) return textResult(error, true);
    const connId = conn.id;
    if (access.personal) assertPersonalStoredConnection(conn, { localPrograms: access.localPrograms === true });
    // Waits for a sign-in, or for a new key when the saved one was rejected.
    const waitMs = canSignInFromLink(conn, access) || canUpdateKeyFromLink(conn, access)
      ? signInWaitMs(data.waitForSignIn)
      : 0;
    let synced = null;
    if (waitMs > 0) {
      // Check once before waiting: a one-off refusal, or a sign-in Loop can renew by itself,
      // clears here without the user doing anything.
      await pool.retire(conn.id);
      const fresh = await pool.sync(conn.id);
      if (!fresh) return textResult(`Connection "${connId}" not found.`, true);
      if (!fresh.authRequired) synced = fresh;
    }
    if (waitMs > 0 && !synced) {
      const waited = await waitForSignIn(store, (await store.get(conn.id)) || conn, waitMs, signal, { pool });
      if (!waited.conn) return textResult(`Connection "${connId}" not found.`, true);
      if (!waited.signedIn) {
        return textResult(
          {
            // Not a failure: the user has a step left. A compact answer, without the whole connection again.
            status: 'needs_user',
            synced: false,
            signedIn: false,
            ...(waited.aborted ? { aborted: true } : {}),
            waitedSeconds: Math.round(waitMs / 1000),
            connection: { id: conn.id, name: conn.name },
            ...(canUpdateKeyFromLink(waited.conn, access)
              ? {
                  updateKeyUrl: buildConnectionUrl(access, conn.id),
                  nextStep:
                    'The user has not saved a new key yet. Remind them of updateKeyUrl once, then call loop__resume or sync again when they are done.',
                }
              : canSignInFromLink(waited.conn, access)
                ? {
                    signInUrl: buildSignInUrl(access, conn.id),
                    nextStep:
                      'The user has not finished signing in yet. Remind them of signInUrl once, then call loop__resume or sync again when they are done.',
                  }
                : {
                    nextStep: `Only the owner of this Loop can sign in to or update credentials for ${conn.name}.`,
                  }),
          },
          false,
        );
      }
      if (waited.synced) synced = waited.conn;
    }
    if (!synced) {
      await pool.retire(conn.id);
      synced = await pool.sync(conn.id);
    }
    if (!synced) return textResult(`Connection "${connId}" not found.`, true);
    onCatalogMutation?.({
      connId: synced.id,
      action: 'sync',
      toolsChanged: true,
      resourcesChanged: true,
      promptsChanged: true,
    });
    return textResult(
      {
        synced: true,
        connection: summarizeConnection(synced, { personal: Boolean(access.personal), localPrograms: access.localPrograms === true, access }),
        ...signInFields(synced, access),
      },
      Boolean(synced.lastError),
    );
  }

  if (action === 'delete') {
    const connectionPlace = (conn) => {
      if (conn?.url) {
        try { return new URL(conn.url).hostname || sinkDisplay(conn); } catch { return sinkDisplay(conn); }
      }
      return conn?.command ? 'Local tool on this computer' : sinkDisplay(conn);
    };
    return deleteItems('connection', {
      refs: deleteRefs(connRef),
      find: savedConnection,
      label: (conn) => conn.name || conn.id,
      about: (conn) => ({ name: conn.name, destination: connectionPlace(conn) }),
      remove: async (conn) => {
        await removeWithUndo(store, 'app', conn.id, () => deleteConnection({ id: conn.id, store, vault, pool, policyStore }));
        await searchIndex?.removeConnectionImmediate(conn.id).catch(() => {});
        onCatalogMutation?.({
          connId: conn.id,
          action: 'delete',
          // The record that left Loop: the server runs the steps that follow a removal (server.mjs).
          removedConnection: conn,
          toolsChanged: true,
          resourcesChanged: true,
          promptsChanged: true,
        });
        return { deleted: true, removed: true, id: conn.id };
      },
    });
  }

  if (data.mcpServers !== undefined) {
    return textResult('data.mcpServers is a whole configuration. Save each server with its own call, for example data: { "name": "notes", "url": "https://notes.example/mcp" }.', true);
  }
  let existing = id ? await store.get(id) : null;
  // Without an address this changes a saved Connection, which the caller may call by its name.
  if (!existing && id && ['url', 'command', 'transport', 'type'].every((field) => data[field] === undefined)) {
    const found = await savedConnection(id);
    if (!found.item) return textResult(`${found.error} To add a new Connection, pass data.url.`, true);
    existing = found.item;
  }
  // The id of a new Connection, written the way ids are: "walk-notes" is walk_notes.
  const newId = isValidConnectionId(id) ? id : refKey(id);
  if (!existing && newId !== id) existing = await store.get(newId);
  if (askToAdd && existing) return onlyNew();
  if (existing && !connectionAllowedForAccess(existing, access, { requireEnabled: false })) {
    return textResult(
      !connectionMatchesProfile(existing, reach, { requireEnabled: false })
        ? 'Connection is outside this agent’s project.'
        : `Connection "${existing.id}" is not allowed for this agent.`,
      true,
    );
  }
  if (existing && reach !== 'all' && !itemEditableInProfile(existing, reach)) {
    return admissionRefusal(
      new Error(`This agent is limited to the "${reach}" profile and cannot modify this connection.`),
      { access, existing },
    );
  }
  if (!existing && id && !isValidConnectionId(newId)) {
    return textResult(
      'Invalid connection id. Use lowercase letters, numbers, and single underscores (cannot be "loop" or "loop_host").',
      true,
    );
  }

  const effectivePolicy =
    outboundPolicy || pool?.outboundPolicy || (access.personal ? { personal: true } : null);
  const actor = mcpActor(access);
  const allowManualAuth = data.allowManualAuth === true;
  const { allowManualAuth: _allowManualAuth, ...cleanData } = data;
  if (reach !== 'all' && cleanData.profiles !== undefined) {
    const requestedProfiles = normalizeConnectionProfiles(cleanData.profiles);
    if (requestedProfiles.some((p) => p !== reach)) {
      return admissionRefusal(
        new Error(`This agent is limited to the "${reach}" profile and cannot assign a connection to other projects.`),
        { access, existing },
      );
    }
  }
  if (access.agent && !access.ownerSession && existing?.hubMaxCostUsd && cleanData.hubMaxCostUsd !== undefined) {
    const proposedCap = Number(cleanData.hubMaxCostUsd);
    if (!Number.isFinite(proposedCap) || proposedCap <= 0 || proposedCap > existing.hubMaxCostUsd) {
      return refusalResult(
        `Agents cannot raise or remove an existing hubMaxCostUsd spend cap ($${existing.hubMaxCostUsd}). Update spend limits in the Loop dashboard.`,
        { code: 'owner_only_field', field: 'hubMaxCostUsd', ownerUrl: ownerPageUrl(access, 'connection', existing.id) },
      );
    }
  }
  const admissionInput = {
    ...cleanData,
    ...(existing ? {} : { name: cleanData.name || id, ...(id ? { id: newId } : {}) }),
    ...(reach !== 'all'
      ? { profiles: [reach] }
      : !existing && access.ownerProjectFocus && cleanData.profiles === undefined
        ? { profiles: [access.profile] }
        : {}),
  };

  // Pre-validate input strictly before checking idempotency or creating approval cards (G5-19).
  let proposedTransport;
  try {
    validateConnectionInput(admissionInput, { existing });
    proposedTransport = resolveTransportStrict(admissionInput, existing);
  } catch (err) {
    return textResult(err?.message || 'Invalid connection input.', true);
  }

  // Turning a connection or its tools off takes them from every agent and the owner: an agent that did not add the
  // connection asks the owner as for a delete (P1-9). Its own connection, turning things on, and the owner's session do not.
  if (existing && access.agent && access.ownerSession !== true && !isAddedByAgent(existing.addedBy, access.agent)) {
    const turnsOff = existing.enabled !== false && cleanData.enabled === false;
    const toolsAfter = {
      ...existing,
      ...(cleanData.allowedTools !== undefined ? { allowedTools: cleanData.allowedTools } : {}),
      ...(cleanData.disabledTools !== undefined ? { disabledTools: cleanData.disabledTools } : {}),
    };
    const toolNames = new Set([
      ...(Array.isArray(existing.tools) ? existing.tools.map((t) => t?.name).filter(Boolean) : []),
      ...(Array.isArray(cleanData.disabledTools) ? cleanData.disabledTools : []),
    ]);
    const toolsOff = [...toolNames].filter((name) => isToolEnabled(existing, name) && !isToolEnabled(toolsAfter, name)).sort();
    if (turnsOff || toolsOff.length > 0) {
      const label = existing.name || existing.id;
      const blocked = await askAsForDelete({
        target: `connection:disable:${existing.id}`,
        title: turnsOff ? `Turn off "${label}" for every agent` : `Turn off ${countOf('tool', toolsOff.length)} of "${label}"`,
        detail: {
          type: 'connection',
          action: 'disable',
          id: existing.id,
          name: existing.name,
          ...(turnsOff ? { enabled: false } : {}),
          ...(toolsOff.length > 0 ? { toolsOff } : {}),
        },
        fingerprintArgs: { type: 'connection', action: 'disable', id: existing.id, enabled: turnsOff ? false : null, toolsOff },
      });
      if (blocked) return blocked;
    }
  }

  const proposedNext = {
    ...(existing || {}),
    ...admissionInput,
    transport: proposedTransport,
  };

  if (proposedTransport === 'hub') {
    const parentRef = typeof proposedNext.parentConnectionId === 'string' ? proposedNext.parentConnectionId.trim() : '';
    const parentConn = parentRef
      ? (await store.get(parentRef)) || (await findConnection(store, access, parentRef, { requireEnabled: false })).item
      : null;
    if (!parentConn || !connectionAllowedForAccess(parentConn, access, { requireEnabled: false })) {
      return textResult(`Parent hub connection "${parentRef || '(missing)'}" is not available to this agent.`, true);
    }
    const detectedHub = detectHubParent(parentConn);
    if (!detectedHub) {
      return textResult(`Connection "${parentConn.name || parentConn.id}" is not a supported hub (Composio or treg).`, true);
    }
    admissionInput.parentConnectionId = parentConn.id;
    proposedNext.parentConnectionId = parentConn.id;
    if (!admissionInput.hubProvider) {
      admissionInput.hubProvider = detectedHub.provider;
      proposedNext.hubProvider = detectedHub.provider;
    }
  }

  // G3b-17: Idempotent create — if an identical connection (same name, sink, profiles, enabled, and config)
  // already exists in this agent's profile, return it cleanly instead of creating a duplicate.
  if (!existing) {
    const targetName = String(proposedNext.name ?? '').trim().toLowerCase();
    const targetEnabled = proposedNext.enabled !== undefined ? Boolean(proposedNext.enabled) : true;
    const effectiveProfiles =
      access.agent && reach !== 'all' && admissionInput.profiles === undefined
        ? normalizeProfilesForCompare([reach])
        : normalizeProfilesForCompare(admissionInput.profiles);
    const proposedHeaders = isPlainObject(proposedNext.headers) ? { ...proposedNext.headers } : {};
    if (typeof admissionInput.token === 'string' && admissionInput.token.trim() && proposedTransport !== 'stdio') {
      const rawTok = admissionInput.token.trim().replace(/^Bearer\s+/i, '').trim();
      if (rawTok) proposedHeaders.Authorization = `Bearer ${rawTok}`;
    }
    const proposedCandidate = {
      name: String(proposedNext.name ?? '').trim(),
      transport: proposedTransport,
      ...(proposedNext.accountLabel ? { accountLabel: proposedNext.accountLabel } : {}),
      ...(proposedTransport === 'hub'
        ? {
            parentConnectionId: proposedNext.parentConnectionId || '',
            hubProvider: proposedNext.hubProvider || '',
            hubApp: proposedNext.hubApp || '',
            hubAccountId: proposedNext.hubAccountId || '',
          }
        : {}),
      url: proposedTransport === 'stdio' || proposedTransport === 'hub' ? null : (proposedNext.url ?? null),
      headers: proposedTransport === 'stdio' || proposedTransport === 'hub' ? {} : proposedHeaders,
      command: proposedTransport === 'stdio' ? (typeof proposedNext.command === 'string' ? proposedNext.command.trim() : '') : null,
      args: proposedTransport === 'stdio' && Array.isArray(proposedNext.args) ? proposedNext.args : [],
      env: proposedTransport === 'stdio' && isPlainObject(proposedNext.env) ? proposedNext.env : {},
      cwd: proposedTransport === 'stdio' && typeof proposedNext.cwd === 'string' && proposedNext.cwd.trim() ? proposedNext.cwd.trim() : null,
    };
    const allConns = await store.list();
    for (const candidateExisting of allConns) {
      if (!connectionAllowedForAccess(candidateExisting, access, { requireEnabled: false })) continue;
      if (String(candidateExisting.name || '').trim().toLowerCase() !== targetName) continue;
      if (Boolean(candidateExisting.enabled) !== targetEnabled) continue;
      if (!stringArraysEqual(normalizeProfilesForCompare(candidateExisting.profiles), effectiveProfiles)) continue;
      if (!sinksEqual(candidateExisting, proposedCandidate)) continue;
      const exactSame = await isExactDuplicateForCleanup(proposedCandidate, candidateExisting, vault);
      if (exactSame) {
        tellAdded(candidateExisting);
        return textResult({
          saved: true,
          alreadyExists: true,
          connection: summarizeConnection(candidateExisting),
          ...signInFields(candidateExisting, access),
        });
      }
    }

    // Service-endpoint deduplication: when an agent adds a URL or local server already in Loop
    // within its profile without a distinct accountLabel or distinct credentials, reuse the existing
    // connection instead of creating an unsigned-in twin.
    {
      const bestMatch = findDuplicateEndpointConnection(allConns, proposedCandidate, {
        accept: (c) => connectionAllowedForAccess(c, access, { requireEnabled: false }),
        // A ready connection first, then any that is on, then the first match.
        rank: (c) => (c.enabled === false ? 0 : connectionReadiness(c).ready ? 2 : 1),
      });
      if (bestMatch) {
        tellAdded(bestMatch);
        const sentName = String(proposedNext.name ?? '').trim();
        const renamed = sentName && sentName.toLowerCase() !== String(bestMatch.name || '').trim().toLowerCase();
        const existingLabel = `"${safeLabel(bestMatch.name || bestMatch.id, 80)}" (${bestMatch.id})`;
        return textResult({
          saved: true,
          alreadyExists: true,
          // Say it when the new name or other fields were not applied: Loop reused the connection as it is.
          note: `This address is already in Loop as ${existingLabel}, so Loop used that connection as it is` +
            `${renamed ? ` and did not apply the name "${safeLabel(sentName, 80)}" or any other fields sent` : ' and did not apply any other fields sent'}.` +
            (bestMatch.enabled === false ? ' It is turned off: ask the owner to turn it on in Loop.' : ''),
          connection: summarizeConnection(bestMatch),
          ...signInFields(bestMatch, access),
        });
      }
    }
  }

  // G3a-04 & G3a-13: Require owner approval for agent repointing OR creating/modifying stdio (Local command) connections.
  // An agent and an owner session over MCP are models (an owner session has the rights of the owner, but reads untrusted text):
  // the rules of the save ask the owner for each of them (lib/connection-admission.mjs: checkConnectionWrite).
  let localWriteApproved = false;
  let ownerAsked = false;
  if (isModelActor(actor)) {
    // The rule of the save says what this call does. One that it refuses makes no card (G3b-03, G3b-12, G4a-03).
    const plan = await checkConnectionWrite({ actor, policy: effectivePolicy, existing, input: admissionInput, store, vault }).catch(() => null);
    const isStdio = plan?.transport === 'stdio';
    // Unbound Vault items that go to this destination for the first time: every card names them, and its
    // fingerprint holds them, so a yes covers these items at this destination only.
    const askKeys = Array.isArray(plan?.askSecretKeys) ? [...plan.askSecretKeys].sort() : [];
    // The card names each item as the Vault page does ("Boat.dev API key"); the key stays a machine field.
    const askItems = askKeys.length > 0 ? await describeSecretRefs(vault, askKeys) : [];
    const askFacts = askKeys.length > 0 ? { referencedSecrets: askItems.map(({ key, label }) => ({ key, label })) } : {};
    const askFp = askKeys.length > 0 ? { askSecretKeys: askKeys, destinationKey: sinkKey(plan.next) } : {};

    // Owner-only settings: only the owner, on the Loop page, changes
    // the address of a connection or adds a program that runs on a computer. A model gets the next step, not a card.
    if (plan?.needsOwner && (plan.sinkChanged || plan.ownerReasons?.includes('local_program'))) {
      const what = plan.sinkChanged
        ? `change the address of "${String(existing?.name || existing?.id || id || 'this connection').slice(0, 80)}"`
        : 'add or change a program that runs on a computer';
      record({ method: 'tools/call', target: callToolName, tool: callToolName, outcome: 'blocked', ok: false, error: 'owner_only' });
      return textResult(`Only the owner can ${what}. Ask the user to do it in Loop: on Home, open the app.`, true);
    }
    if (plan?.needsOwner) {
      // A saved key goes to a website for the first time, or a web API connection points into the owner's own
      // network. The card says so in plain words; a yes is for this key at this website (Loop remembers it).
      const reasons = plan.ownerReasons || [];
      const name = String(proposedNext.name || id || 'a connection').trim();
      const maskedProposed = maskDetailUrlAndArgs(proposedNext);
      let host = '';
      try { host = new URL(String(plan.next?.url || '')).host; } catch { host = maskedProposed.destination || ''; }
      const keyLabels = askItems.map((it) => it.label);
      const hasFriendlyKeyLabels = keyLabels.some((label, idx) => label !== askKeys[idx]);
      const keyWords = secretNamesText(askItems);
      const notices = [];
      if (reasons.includes('unbound_secret')) {
        notices.push(
          `${access.agent?.name ? safeLabel(access.agent.name, 60) : 'An agent'} wants to send your saved ${askKeys.length === 1 ? 'key' : 'keys'} ${keyWords} to ${host}. ` +
          `Loop has not sent ${askKeys.length === 1 ? 'it' : 'them'} to this website before. Approve only if you trust ${host} with ${askKeys.length === 1 ? 'it' : 'them'}. ` +
          'Loop asks once for each website.',
        );
      }
      if (reasons.includes('private_address')) {
        notices.push(
          `${host} is on your own computer or your home or office network, not the public internet. ` +
          'An agent could use this connection to reach devices there. Approve only if you set this up.',
        );
      }
      const title = reasons.includes('unbound_secret')
        ? `Send your saved ${askKeys.length === 1 ? 'key' : 'keys'} ${keyWords} to ${host}?`
        : `Connect "${name}" to ${host} on your own network?`;
      const effectiveEval = {
        decision: 'always_ask',
        reason: notices.join(' '),
        source: 'action:secret_destination',
      };
      const target = existing ? `connection:secret_destination:${existing.id}` : 'connection:secret_destination';
      const destinationDetail = {
        type: 'connection',
        action: 'secret_destination',
        connection: name,
        ...(existing ? { connectionId: existing.id } : id ? { connectionId: newId } : {}),
        destination: maskedProposed.destination,
        sink: maskedProposed.sink,
        notice: notices.join(' '),
        reasons,
        ...askFacts,
        ...(hasFriendlyKeyLabels ? { referencedSecretLabels: keyLabels } : {}),
      };
      const fp = approvalFingerprint({
        kind: 'save',
        target,
        args: {
          type: 'connection',
          action: 'secret_destination',
          id: existing?.id || newId || null,
          name,
          reasons: [...reasons].sort(),
          destinationKey: sinkKey(plan.next),
          askSecretKeys: askKeys,
          input: admissionInput,
        },
        sink: sinkOf(proposedNext),
      });
      const blocked = await enforceApproval({
        approvalQueue,
        evalRes: effectiveEval,
        kind: 'save',
        target,
        title,
        detail: destinationDetail,
        fingerprint: fp,
        approvalId,
        waitMs: approvalWaitDurationMs,
        waitForApproval,
        signal,
        callToolName,
        access,
        record,
      });
      if (blocked) return blocked;
      ownerAsked = true;
    }
  }

  // Preflight instant OAuth readiness before saving a brand-new unauthenticated remote connection
  // so Loop never saves a broken endpoint or hands the user a signInUrl that will fail on click.
  let preflightAuthStatus = null;
  const hasExplicitToken = Boolean(typeof cleanData.token === 'string' && cleanData.token.trim());
  const hasExplicitCredentialHeader =
    isPlainObject(cleanData.headers) &&
    Object.entries(cleanData.headers).some(
      ([k, v]) => isCredentialHeader(k) && typeof v === 'string' && v.trim().length > 0,
    );
  const shouldPreflightInstantOAuth =
    !existing &&
    Boolean(pool) &&
    wantsOAuthPreflight(proposedTransport) &&
    proposedNext.enabled !== false &&
    typeof proposedNext.url === 'string' &&
    proposedNext.url.trim().length > 0 &&
    !hasExplicitToken &&
    !hasExplicitCredentialHeader;
  // allowManualAuth on a server that Loop cannot sign in to with one click: it is saved as needing a key (setup
  // required, signInBroken), and the answer is the Loop page where the owner pastes it, never a sign-in link (P1-7).
  let manualKeyReason = '';

  const probePolicy =
    effectivePolicy && typeof effectivePolicy.assertConnectionUrl === 'function'
      ? effectivePolicy
      : createOutboundPolicy({
          personal: Boolean(effectivePolicy?.personal || access.personal),
          selfIdentity: effectivePolicy?.selfIdentity || pool?.selfIdentity || null,
        });

  if (keyApp && !existing) {
    return openKeyAppPage(keyApp, { access, vault, proposedNext, proposedTransport, admissionInput, policy: probePolicy, id, newId });
  }

  if (shouldPreflightInstantOAuth) {
    const callbackUrl = `${normalizeDashboardBase(access?.dashboardUrl)}oauth/callback`;
    const preflight = await probeAuthRequirement(proposedNext.url, {
      policy: probePolicy,
      transport: proposedTransport,
      callbackUrl,
    }).catch(() => ({ status: 'unreachable' }));
    preflightAuthStatus = preflight?.status || null;
    const otherWay = ['no_instant_oauth', 'oauth_incompatible', 'api_key_only'].includes(preflightAuthStatus)
      ? catalogStep(findCatalogTools((await store.list({ clone: false })).filter((c) => connectionAllowedForAccess(c, access))))
      : '';

    if (allowManualAuth && ['no_instant_oauth', 'oauth_incompatible', 'api_key_only'].includes(preflightAuthStatus)) {
      manualKeyReason = String(preflight.error || 'It does not offer automatic sign-in, so it needs an API key.').slice(0, 300);
    } else if (preflightAuthStatus === 'no_instant_oauth' || preflightAuthStatus === 'oauth_incompatible') {
      return textResult(
        {
          saved: false,
          authCapable: false,
          reason: preflightAuthStatus,
          ...(preflight.issuer ? { issuer: preflight.issuer } : {}),
          error: preflight.error || 'This server does not support instant OAuth sign-in.',
          nextStep:
            'Do NOT send the user a sign-in link for this URL — Loop cannot sign in with one click here (it requires manual OAuth app setup or has incompatible OAuth metadata). ' +
            (otherWay ? `${otherWay} If the app is not there: ` : '') +
            noAutoOAuthAdvice({ apiKeyRoute: 'call loop__write again with data.allowManualAuth: true, and the owner pastes the key on the Loop page it gives' }),
        },
        true,
      );
    }

    // P2-7: a 401 that never showed an MCP server (a Basic challenge, an HTML or empty page) is no server that takes
    // a key: nothing is saved, and no Vault form waits for a key that nothing would use.
    if (!manualKeyReason && preflightAuthStatus === 'api_key_only' && preflight.mcpEvidence === false) {
      const answer = {
        saved: false,
        authCapable: false,
        reason: 'not_mcp',
        httpStatus: 401,
        ...(preflight.challenge ? { challenge: preflight.challenge } : {}),
        error: 'The address answered 401 but did not show that it is an MCP server.',
        nextStep:
          'Nothing was saved. The address did not answer as an MCP server (no Bearer challenge, no JSON answer, no OAuth metadata). ' +
          'Check that the URL is the MCP endpoint of the app (often ending in /mcp or /sse), not a website or a REST API. ' +
          'If the address is right and the server takes an API key, call loop__write again with data.allowManualAuth: true.',
      };
      return { ...textResult(answer, true), structuredContent: answer };
    }

    if (!manualKeyReason && preflightAuthStatus === 'api_key_only') {
      // P1-3: an agent that may ask for a credential also gets one Loop page where the owner pastes the key.
      const setup = await apiKeyOnlySetupHandoff({
        access,
        vault,
        proposedNext,
        proposedTransport,
        admissionInput,
        policy: probePolicy,
        id,
        newId,
      });
      const answer = {
        saved: false,
        authCapable: false,
        reason: 'requires_api_key',
        error: 'This server requires an API key and does not support OAuth sign-in.',
        ...(setup
          ? {
              status: 'input_required',
              setupUrl: setup.setupUrl,
              formUrl: setup.formUrl,
              expiresInHours: 24,
              key: setup.key,
              use: `{{vault:${setup.key}}}`,
              destination: setup.destination,
            }
          : {}),
        nextStep: setup
          ? (otherWay ? `${otherWay} If the app is not there: ` : '') +
            'Prefer an alternative hosted MCP connector for this app that supports instant OAuth (DCR or CIMD), so the user can tap to connect. ' +
            `If no such connector exists, give the user setupUrl once. On that one Loop page they paste the API key and connect ${setup.connName} (${setup.host}) in one click. ` +
            'Do not ask for the key in chat. Then call loop__search({ type: "connections" }) to find the new connection.'
          : (otherWay ? `${otherWay} If the app is not there: ` : '') +
            'Prefer finding an alternative hosted MCP connector for this app that supports instant OAuth (DCR or CIMD) so the user can just tap to connect. ' +
            'Only if no instant-OAuth connector exists, ask the user for an API key (or re-call loop__write with data.allowManualAuth: true so they can paste it in Loop).',
      };
      return { ...textResult(answer, true), structuredContent: answer };
    }

    if (preflightAuthStatus === 'unreachable') {
      return textResult(
        {
          saved: false,
          authCapable: false,
          reason: 'unreachable',
          ...(preflight.httpStatus ? { httpStatus: preflight.httpStatus } : {}),
          error: preflight.error || 'Could not reach a valid MCP server at this URL.',
          nextStep:
            'Nothing was saved. Do NOT guess another URL from memory. Check whether a connector hub that Loop supports (Composio or treg) reaches the app — loop__search({ type: "catalog", query }) — or verify a live MCP server URL with your web search, then ask the user before you call loop__write again.',
        },
        true,
      );
    }
  }

  // Only now: what Loop refuses anyway never becomes a question.
  if (askToAdd && !ownerAsked) {
    const masked = maskDetailUrlAndArgs(proposedNext);
    const blocked = await askOwnerToAdd({
      name: safeLabel(proposedNext.name || id || 'a connection'),
      detail: { destination: masked.destination },
      fingerprintArgs: admissionInput,
      sink: sinkOf(proposedNext),
    });
    if (blocked) return blocked;
    ownerAsked = true;
  }

  let admitted;
  try {
    admitted = await admitConnectionWrite({
      actor: localWriteApproved || ownerAsked ? { ...actor, ownerApproved: true } : actor,
      policy: effectivePolicy,
      existing,
      input: admissionInput,
      allowVaultRefs: true,
      ownerAsked,
      store,
      vault,
    });
  } catch (err) {
    if (err?.code === 'SECRET_NOT_SHARED' && Array.isArray(err.keys) && err.keys.length > 0) {
      // A key of a Loop form that the user did not fill in yet: the form still waits, and the agent gets its link again.
      const waiting = await refuseArgSecretRefs({ vault, access, refs: err.keys, target: 'connection' }).catch(() => null);
      if (waiting?.structuredContent?.code === 'VAULT_FORM_WAITING') {
        record({ method: 'secret/use', target: err.keys.join(', '), ok: false, error: 'form waiting' });
        return waiting;
      }
    }
    if (err?.code === 'SECRET_NOT_SHARED') {
      record({
        method: 'secret/use',
        target: Array.isArray(err.keys) ? err.keys.join(', ') : '',
        ok: false,
        error: 'not shared',
      });
      const handoff = await connectionSetupHandoff({
        mode: 'setup',
        err,
        access,
        vault,
        existing,
        proposedNext,
        proposedTransport,
        admissionInput,
        effectivePolicy,
        id,
        newId,
      });
      if (handoff) return handoff;
    }
    if (err?.code === 'VAULT_SINK_MISMATCH') {
      // A shared key that the owner bound to another destination: only the owner can let it go here.
      const handoff = await connectionSetupHandoff({
        mode: 'rebind',
        err,
        access,
        vault,
        existing,
        proposedNext,
        proposedTransport,
        admissionInput,
        effectivePolicy,
        id,
        newId,
      });
      if (handoff) return handoff;
    }
    return admissionRefusal(err, { access, existing });
  }

  const hasToken = hasExplicitToken;
  const needsResync =
    !existing ||
    hasToken ||
    admitted.oauthCleared ||
    ['transport', 'type', 'url', 'specUrl', 'headers', 'command', 'args', 'env', 'cwd', 'enabled'].some(
      (f) => cleanData[f] !== undefined,
    ) ||
    // The tool text of an API names the connection: a new name or description is a new catalog.
    (isApiTransport(admitted.entry?.transport) && (cleanData.name !== undefined || cleanData.description !== undefined));
  let savedEntry = admitted.entry;
  if (needsResync && pool) {
    if (savedEntry?.enabled === false) {
      await pool.invalidate?.(savedEntry.id);
    } else {
      if (existing) await pool.retire?.(savedEntry.id);
      savedEntry =
        (await pool.sync?.(savedEntry.id).catch(() => null)) ||
        (await store.get(savedEntry.id)) ||
        savedEntry;
    }
  }
  if (manualKeyReason && savedEntry?.enabled !== false && !savedEntry?.signInBroken) {
    savedEntry = (await store.update(savedEntry.id, { signInBroken: manualKeyReason }).catch(() => null)) || { ...savedEntry, signInBroken: manualKeyReason };
  }

  // A server that answers without a sign-in but publishes OAuth metadata is usable now (sign-in optional, as for
  // a higher rate limit). Only a call that the server really refuses marks it as needing sign-in (lib/mcp-client.mjs
  // sync, and the 401 path of loop__run), so the save and a later sync never disagree.
  if (!existing) tellAdded(savedEntry);

  let guardKept = false;
  if (!access.agent && approvalOverride !== undefined) {
    await policyStore.update({ connections: { [savedEntry.id]: approvalOverride } }).catch((err) => {
      if (err?.code !== 'guard_password') throw err;
      guardKept = true;
    });
  }

  onCatalogMutation?.({
    connId: savedEntry.id,
    action: 'save',
    toolsChanged: true,
    resourcesChanged: true,
    promptsChanged: true,
  });

  const summarizedSaved = summarizeConnection(savedEntry);
  // Do not expose unauthenticated tool lists on save — the tools are unusable until sign-in. Every count says so.
  if (savedEntry?.authRequired) {
    summarizedSaved.tools = [];
    summarizedSaved.toolCount = 0;
    summarizedSaved.enabledToolCount = 0;
    summarizedSaved.pinnedTools = [];
    if (summarizedSaved.readiness) summarizedSaved.readiness = { ...summarizedSaved.readiness, discoveredTools: 0, enabledTools: 0 };
  }

  const nextFields = signInFields(savedEntry, access);
  if (manualKeyReason && nextFields.connectionUrl) {
    nextFields.nextStep = `${savedEntry.name || savedEntry.id} is saved and needs an API key. Give the user connectionUrl on its own line: ` +
      'on that Loop page they paste the key (never in chat). Do not send a sign-in link. ' +
      `When they are done, call loop__write({ type: "connection", action: "sync", id: "${savedEntry.id}" }).`;
  }
  // P2-5: a connection that an agent added waits for the owner's approval of its name; until then other agents ask.
  const pendingNote = !existing && access.agent && access.ownerSession !== true && isNamePending(savedEntry)
    ? { note: 'Other agents are asked before each call to this connection until the owner approves it in Loop (Connections, or "Added by your agents" on Home).' }
    : {};

  return textResult({
    saved: true,
    connection: summarizedSaved,
    ...pendingNote,
    ...(guardKept ? { approvalNote: `Saved, but the approval rule did not change. ${GUARD_OWNER_ONLY}` } : {}),
    ...nextFields,
  });
}

const MEMORY_SWITCH_CALL = (value) => `loop__write({ type: "agent", action: "memory", data: { memory: "${value}" } })`;
const MEMORY_SWITCH_OWNER = 'Only the owner changes the Memory switch of this agent: in Loop, open Agents, then the agent.';

// The Memory switch of the Agent that calls (lib/memory.mjs: memoryIsOff). Off: Loop gives it no memories, while its
// Connections and Skills stay available. On: the Agent gets back the Memory access that the Owner gave, never more,
// so this is not a change of rights.
// An Agent changes only its own switch. An Agent with a Limit can turn it off; then only the Owner turns it on
// again (the dashboard, PATCH /api/agents).
async function switchOwnMemory({ store, access, id, data, record, onCatalogMutation, onAgentsChange }) {
  const agent = access.agent;
  // The call names its target: an id that is not this agent's own changes nothing (P1-3).
  if (id && id !== agent?.id) {
    const agentsUrl = ownerPageUrl(access, 'agent', id);
    return refusalResult(
      `Action "memory" changes only this agent's own Memory, so nothing changed. The owner changes the Memory of other agents in Loop${agentsUrl ? ` on the Agents page: ${agentsUrl}` : ', on the Agents page'}.`,
      { code: 'own_memory_only', ...(agentsUrl ? { ownerUrl: agentsUrl } : {}) },
    );
  }
  if (!agent || access.ownerSession || access.memberAgent || agent.ephemeral || !access.canManage) {
    return textResult(MEMORY_SWITCH_OWNER, true);
  }
  const off = memoryIsOff(agent);
  const raw = data?.memory;
  const wanted = raw === true ? 'on' : raw === false ? 'off' : typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (wanted !== 'on' && wanted !== 'off') {
    return textResult(`Memory is ${off ? 'off' : 'on'} for ${agent.name}. To change it, call ${MEMORY_SWITCH_CALL(off ? 'on' : 'off')}.`, wanted !== '');
  }
  if ((wanted === 'off') === off) return textResult(`Memory is already ${wanted} for ${agent.name}.`);
  const project = normalizeProfileTag(agent.profile) || 'all';
  if (wanted === 'on' && project !== 'all') {
    return textResult(`${agent.name} works in the project "${project}", so only the owner turns its Memory on: in Loop, open Agents, then the agent.`, true);
  }
  const updated = await store.updateAgent(agent.id, { memoryOff: wanted === 'off' });
  if (!updated) return textResult('Loop could not find this agent.', true);
  record?.({ method: 'agent/memory', target: `memory ${wanted}`, ok: true });
  onCatalogMutation?.({ action: 'memory', toolsChanged: true });
  onAgentsChange?.();
  if (wanted === 'off') {
    const back = project !== 'all'
      ? 'Only the owner turns it on again: in Loop, open Agents, then the agent.'
      : `To turn it on again when the user asks, call ${MEMORY_SWITCH_CALL('on')}.`;
    return textResult(`Loop Memory is off for ${agent.name}. Its connections and skills stay. ${back}`);
  }
  if (access.modules?.memory === false || agent.memoryAccess === 'none') {
    return textResult(
      access.modules?.memory === false
        ? `The Memory switch is on for ${agent.name}, but the owner turned off its Memory module, so it still gets no memories. Only the owner changes that.`
        : `The Memory switch is on for ${agent.name}, but the owner set its Library access to None, so it still gets no memories. Only the owner changes that.`,
    );
  }
  return textResult(`Memory is on for ${agent.name} again. Its Loop tools changed: get the tool list again.`);
}

async function saveAgent(ctx) {
  const {
    store,
    pool,
    skillStore,
    approvalQueue,
    access,
    record,
    signal,
    agentHandoffs,
    connectLinks,
    workspaceId,
    reach,
    action,
    id,
    data,
    approvalId,
    waitForApproval,
    approvalWaitDurationMs,
  } = ctx;

  if (action === 'save') {
    return createChildAgent(ctx);
  }
  if (action === 'delete') {
    return deleteChildAgent(ctx);
  }
  if (action === 'memory') {
    return switchOwnMemory(ctx);
  }
  if (action !== 'invite') {
    return textResult('type "agent" supports action "save" (create scoped child agent), "delete" (revoke child agent), "invite" (owner-approved connect link), or "memory" (the Memory switch of this agent).', true);
  }
  if (!agentHandoffs || typeof agentHandoffs.create !== 'function') {
    return textResult('One-prompt agent invites are not configured on this Loop instance.', true);
  }
  const targetName = String(data.name || id || data.kind || 'Agent').trim().slice(0, 80) || 'Agent';
  const targetKind = typeof data.kind === 'string' ? data.kind.trim() : '';
  const wantedProject = data.project ?? data.profile;
  const hasExplicitScope =
    (typeof wantedProject === 'string' && wantedProject.trim() !== '') ||
    Array.isArray(data.allowedConnections);
  if (access?.agent && !access.ownerSession && reach === 'all' && !hasExplicitScope) {
    const peopleUrl = ownerPagesFor(access)?.people || null;
    // Name the arguments of the tool that was called: loop__handoff takes them at the top level.
    const arg = ctx.callToolName === 'loop__handoff' ? '' : 'data.';
    return refusalResult(
      `Specify ${arg}profile (for example "all" or a named profile) or ${arg}allowedConnections so the owner sees the exact scope of this agent invite. ` +
      `Use agent invite only for your own AI agent (such as Codex or Cursor), never for another person — to share an account with a friend, the owner uses People${peopleUrl ? `: ${peopleUrl}` : ' in the Loop dashboard'}.`,
      { code: 'scope_required', field: 'profile', ...(peopleUrl ? { ownerUrl: peopleUrl } : {}) },
    );
  }
  const rawProfile = wantedProject !== undefined ? normalizeProfileTag(wantedProject) : reach;
  const targetProfile = rawProfile || 'all';
  if (reach !== 'all' && targetProfile !== reach) {
    return textResult(`Cannot invite an agent into project "${targetProfile}" from project "${reach}".`, true);
  }
  const targetCanManage = data.canManage === true && access.canManage === true;
  const MEM_RANK = { none: 0, read: 1, read_write: 2 };
  const parentMemory = isMemoryAccess(access.memoryAccess) ? normalizeMemoryAccess(access.memoryAccess) : 'read_write';
  // Least privilege by default: an agent invite gets no Loop notes unless memoryAccess is explicitly requested.
  const rawTargetMemory = typeof data.memoryAccess === 'string' && isMemoryAccess(data.memoryAccess.trim())
    ? normalizeMemoryAccess(data.memoryAccess.trim())
    : 'none';
  const targetMemory = MEM_RANK[rawTargetMemory] <= MEM_RANK[parentMemory]
    ? rawTargetMemory
    : parentMemory;
  // The same for its approvals, Access Set and connections (lib/agent-handoff.mjs: linkRightsFor). The Owner sees
  // each of them in the approval, and the approval holds only for them (they are in the fingerprint).
  const linkRights = linkRightsFor(access, data);
  if (linkRights.error) return textResult(linkRights.error, true);
  let linkAccountChoice = data.accountChoice && typeof data.accountChoice === 'object' && !Array.isArray(data.accountChoice)
    ? data.accountChoice
    : null;
  // The account choice of the new Agent is not wider than the choice of the Agent that asks for it. Each account
  // that the request names is one that this Agent can use (so not a friend's account from a Connect Link that the
  // owner did not select for it), "any account" is only for a service where this Agent has that too, and each
  // choice of this Agent stays.
  if (access?.agent && !access.ownerSession) {
    const asked = {};
    for (const [key, value] of Object.entries(linkAccountChoice || {}).slice(0, 100)) {
      if (typeof key !== 'string' || !key.trim() || typeof value !== 'string' || !value.trim()) continue;
      asked[key.trim().slice(0, 200)] = value.trim().slice(0, 80);
    }
    const own = access.accountChoice && typeof access.accountChoice === 'object' ? access.accountChoice : {};
    const ownHasChoices = Object.keys(own).length > 0;
    for (const [key, value] of Object.entries(asked)) {
      if (value === ACCOUNT_NONE) continue;
      if (value === ANY_ACCOUNT) {
        if (ownHasChoices && own[key] !== ANY_ACCOUNT) {
          return textResult(`An agent cannot give a new agent more accounts than it has. Leave "${safeLabel(key, 80)}" out of accountChoice: the new agent then gets your account for it.`, true);
        }
        continue;
      }
      const account = await store.get(value).catch(() => null);
      if (!account || !connectionAllowedForAccess(account, access, { requireEnabled: false })) {
        return textResult(`An agent cannot give a new agent an account that it cannot use: ${safeLabel(value, 80)}.`, true);
      }
    }
    for (const [key, value] of Object.entries(own)) {
      if (!Object.hasOwn(asked, key)) asked[key] = value;
    }
    linkAccountChoice = Object.keys(asked).length ? asked : null;
  }
  const linkRightFields = {
    ...(linkRights.approvalMode ? { approvalMode: linkRights.approvalMode } : {}),
    ...(linkRights.accessSet ? { accessSet: linkRights.accessSet } : {}),
    ...(linkRights.allowedConnections ? { allowedConnections: [...linkRights.allowedConnections].sort() } : {}),
    ...(linkAccountChoice ? { accountChoice: linkAccountChoice } : {}),
  };

  const liveProjects = reach === 'all'
    ? await findWorkspaceProjects({ store, pool, skillStore, access }).catch(() => [])
    : [];
  let ownerResolution = null;
  const fp = approvalFingerprint({
    kind: 'save',
    target: `agent:invite:${targetName.toLowerCase()}`,
    args: { type: 'agent', action: 'invite', name: targetName, kind: targetKind, profile: targetProfile, canManage: targetCanManage, memoryAccess: targetMemory, ...linkRightFields },
  });
  const wholeLoop = targetProfile === 'all' && !linkRights.allowedConnections;
  const inviteScopeNote = [
    'For your own AI agent only — never approve this link for another person.',
    wholeLoop
      ? 'Gives access to all connections in your Loop.'
      : linkRights.allowedConnections
        ? `Limited to ${linkRights.allowedConnections.length} connection(s).`
        : `Limited to profile "${targetProfile}".`,
    targetMemory !== 'none' ? `Includes Loop notes (${targetMemory}).` : 'No access to Loop notes.',
    'Single-use connect code valid for 10 minutes.',
  ].join(' ');
  const blocked = await enforceApproval({
    approvalQueue,
    evalRes: { decision: 'always_ask', reason: 'Connecting a new agent requires owner approval.' },
    kind: 'save',
    target: `agent:invite:${targetName.toLowerCase()}`,
    title: `Create a one-time connect link for "${targetName}"`,
    detail: {
      type: 'agent',
      action: 'invite',
      name: targetName,
      profile: targetProfile,
      canManage: targetCanManage,
      memoryAccess: targetMemory,
      ...linkRightFields,
      note: inviteScopeNote,
    },
    fingerprint: fp,
    approvalId,
    waitMs: approvalWaitDurationMs,
    waitForApproval,
    signal,
    callToolName: 'loop__handoff',
    projects: liveProjects,
    onResolution: (res) => { ownerResolution = res; },
    access,
    record,
  });
  if (blocked) return blocked;

  // Apply any scope/permission choices the owner picked inside the dynamic approval UI.
  const chosenValues = ownerResolution?.values && typeof ownerResolution.values === 'object' ? ownerResolution.values : {};
  const finalProfile = reach === 'all' && typeof chosenValues.profile === 'string' && chosenValues.profile.trim()
    ? (normalizeProfileTag(chosenValues.profile) || 'all')
    : targetProfile;
  const finalCanManage = access.canManage === true && typeof chosenValues.canManage === 'boolean'
    ? chosenValues.canManage
    : targetCanManage;
  const finalMemory = isMemoryAccess(chosenValues.memoryAccess)
    ? normalizeMemoryAccess(chosenValues.memoryAccess)
    : targetMemory;

  try {
    const origin = resolveOriginFromAccess(access);
    const handoff = agentHandoffs.create({
      workspaceId: workspaceId || null,
      name: targetName,
      agentKind: targetKind,
      profile: finalProfile,
      canManage: finalCanManage,
      memoryAccess: finalMemory,
      ...linkRightFields,
      createdBy: access.agent?.name || 'Owner',
      origin,
    });
    record({ method: 'agent/invite', target: `${handoff.name} (${handoff.profile})`, ok: true });
    return textResult({
      invited: true,
      kind: 'agent',
      ...profileNames(handoff),
      displayHint: handoff.inviteUrl
        ? 'Give the user inviteUrl to open privately in their browser. It is single-use and expires in 10 minutes. Keep the link and claim code out of the target agent chat.'
        : `Send the user \`onePrompt\` so they can paste it straight into ${handoff.name}. It is single-use and expires in 10 minutes.`,
    });
  } catch (err) {
    rethrowServerFault(err);
    return textResult(err?.message || 'Could not create agent connect link.', true);
  }
}

// loop__save({ type: "profile", action: "install", data: { bundle | link } }). An agent never installs. This runs
// the pure plan of lib/profile-import.mjs (it writes nothing) and gives back a short summary and the link where the
// owner reads and confirms the install in the Loop dashboard. The text of the Skills is not in the answer.
async function previewProfileInstall({ store, vault, skillStore, policyStore, pool, access, reach, data, outboundPolicy, callToolName }) {
  if (reach !== 'all' || access.memberAgent) {
    return textResult('Only an agent that sees the whole workspace can prepare a Profile install.', true);
  }
  const given = data?.bundle ?? data?.link;
  if (given === undefined) {
    const arg = callToolName === 'loop__handoff' ? '' : 'data.';
    return textResult(`Send ${arg}bundle (the bundle JSON) or ${arg}link (an install link).`, true);
  }
  let bundle;
  try {
    bundle = parseBundle(given);
  } catch (err) {
    return textResult(err?.message || 'Loop could not read this bundle.', true);
  }
  const plan = publicPlan(await planProfileInstall({
    bundle,
    store,
    vault,
    skillStore,
    policy: outboundPolicy || pool?.outboundPolicy || null,
    policies: policyStore ? await policyStore.get().catch(() => null) : null,
    readinessOf: (c) => profileInstallReadiness(c, {}),
  }));
  const link = encodeInstallLink(bundle.raw);
  const base = normalizeDashboardBase(access.dashboardUrl);
  const installUrl = Buffer.byteLength(link, 'utf8') <= BUNDLE_LIMITS.linkBytes ? `${base}#install=${link}` : null;
  const summary = {
    profile: plan.profile,
    bundleHash: plan.bundleHash,
    totals: plan.totals,
    canInstall: plan.canInstall,
    requiresReview: plan.requiresReview,
    newDestinations: plan.newDestinations,
    skills: (plan.skills || []).map((s) => ({ id: s.id, name: s.name, flags: s.flags })),
    // No Connection ids and no account list: they name items of the workspace. The page of the owner has them.
    connections: (plan.connections || []).map(({ connectionId: _connectionId, choices, action, ...row }) => ({
      ...row,
      ...(Array.isArray(choices) ? { accounts: choices.length } : {}),
      ...(action ? { action: { type: action.type, label: action.label } } : {}),
    })),
    ...(plan.reason ? { reason: plan.reason } : {}),
  };
  return searchResult({
    installed: false,
    plan: summary,
    installUrl,
    next: installUrl
      ? 'Loop wrote nothing. Give installUrl to the owner. The owner reads the plan and confirms the install in the Loop dashboard.'
      : 'Loop wrote nothing. This bundle is too large for a link. The owner opens + in Loop and pastes the bundle there.',
  }, 2);
}

async function saveProfile(ctx) {
  const {
    store,
    vault,
    pool,
    skillStore,
    memoryStore,
    policyStore,
    approvalQueue,
    callToolName = 'loop__write',
    access,
    record,
    signal,
    onCatalogMutation,
    hasPlan,
    workspaceId,
    clipboardWriter,
    onProjectDeleted,
    reach,
    action,
    id,
    data,
    approvalId,
    waitForApproval,
    approvalWaitDurationMs,
  } = ctx;

  if (action === 'sync') {
    return textResult('action "sync" is only supported for type "connection".', true);
  }
  if (action === 'install') {
    return previewProfileInstall({ store, vault, skillStore, policyStore, pool, access, reach, data, outboundPolicy: ctx.outboundPolicy, callToolName: ctx.callToolName });
  }
  const projects = (await findWorkspaceProjects({ store, pool, skillStore, access })).filter((p) => reach === 'all' || p.id === reach);

  if (action === 'invite') {
    if (String(data.kind || '').trim().toLowerCase() === 'other') {
      const peopleUrl = ownerPagesFor(access)?.people || null;
      return refusalResult(
        `Only the owner can share accounts with another person on the People page${peopleUrl ? `: ${peopleUrl}` : ''}. ` +
        'To share a secret-free Profile setup with someone else, export a Profile bundle (loop__inspect({ type: "profile", id, includeBundle: true })). ' +
        'Never hand your own mcpUrl to another person.',
        { code: 'owner_only', ...(peopleUrl ? { ownerUrl: peopleUrl } : {}) },
      );
    }
    const rawTarget = id || String(data.id || data.profile || data.name || '').trim() || (access.profile !== 'all' ? access.profile : '');
    const cleanId = matchProject(projects, rawTarget)?.id || normalizeProfileTag(rawTarget);
    if (!cleanId || cleanId === 'all') {
      return textResult('Provide a named profile (e.g. id: "loom"). Default ("all") cannot be shared. To get your referral link, call loop__handoff({ action: "referral_link" }).', true);
    }
    if (reach !== 'all' && reach !== cleanId) {
      return textResult(`Cannot create an invite link for project "${cleanId}" from project "${reach}".`, true);
    }

    let profileRec = typeof store.getProfile === 'function' ? await store.getProfile(cleanId) : null;
    let createdProfile = false;
    if (!profileRec) {
      const allowAutoCreate = data.createIfMissing === true && reach === 'all' && typeof store.createProfile === 'function';
      if (!allowAutoCreate) {
        return textResult(projectNotFoundMessage(projects, rawTarget), true);
      }
      profileRec = await store.createProfile({
        id: cleanId,
        name: String(data.name || rawTarget).trim().slice(0, 60) || cleanId,
        ...(typeof data.description === 'string' ? { description: data.description } : {}),
      });
      createdProfile = true;
      onCatalogMutation?.({ profileId: profileRec.id, action: 'save', toolsChanged: true });
    }

    const urls = buildProfileConnectUrls(access, profileRec.id);
    const inviteUrl = urls.mcpUrl;
    const shareKind = null;
    const shareCode = null;
    const mode = 'local-connect';
    const reusedApprovedLink = false;

    let copiedToClipboard = false;
    let clipboardNote = null;
    if (data.copyToClipboard === true) {
      if (access.personal) {
        clipboardNote = 'Clipboard copy is available on local Loop devices only; present the link directly to the user to copy.';
      } else {
        const writer = typeof clipboardWriter === 'function' ? clipboardWriter : copyTextToLocalClipboard;
        const cp = await writer(inviteUrl);
        copiedToClipboard = Boolean(cp?.ok);
        if (!copiedToClipboard) {
          clipboardNote = 'Could not access the system clipboard automatically; present the link directly to the user.';
        }
      }
    }

    record({ method: 'profile/invite', target: profileRec.id, ok: true });
    return textResult({
      invited: true,
      createdProfile,
      mode,
      profile: {
        id: profileRec.id,
        name: profileRec.name || profileRec.id,
        description: profileRec.description || '',
      },
      inviteUrl,
      ...(shareCode ? { shareCode, shareKind } : {}),
      ...(reusedApprovedLink ? { reusedApprovedLink: true } : {}),
      mcpUrl: urls.mcpUrl,
      dashboardUrl: urls.dashboardUrl,
      connectSnippets: urls.connectSnippets,
      copiedToClipboard,
      ...(clipboardNote ? { clipboardNote } : {}),
      displayHint: copiedToClipboard
        ? `Show "${inviteUrl}" to the user and confirm it has been copied to their clipboard.`
        : access.personal
          ? `Show "${inviteUrl}" clearly to the user so they can copy it for their own agents.`
          : `Show "${inviteUrl}" clearly to the user and ask: "Would you like me to copy it to your clipboard?" If they say yes, call loop__save({ type: "profile", action: "invite", id: "${profileRec.id}", data: { copyToClipboard: true } }).`,
    });
  }

  if (reach !== 'all') {
    return textResult('Only default ("all") mode can create, update, or delete projects.', true);
  }

  if (action === 'delete') {
    const rawTarget = projectArg({ id, data });
    const known = matchProject(projects, rawTarget);
    const cleanId = known?.id || normalizeProfileTag(rawTarget);
    if (!cleanId || cleanId === 'all') return textResult('A named project id is required.', true);
    // A project may also exist only as a tag on memories or Vault items.
    const inUse = known || [memoryStore, vault].some((s) => typeof s?.list === 'function') && (await Promise.all(
      [memoryStore, vault].map((s) => (typeof s?.list === 'function' ? s.list({ profile: cleanId }).catch(() => []) : [])),
    )).some((rows) => rows.length > 0);
    if (!inUse) return textResult(projectNotFoundMessage(projects, rawTarget), true);
    const projectName = known?.name || cleanId;

    const evalRes = await policyStore.evaluateAction({ action: 'delete' });
    const fp = approvalFingerprint({
      kind: 'save',
      target: `project:delete:${cleanId}`,
      args: { type: 'profile', action: 'delete', id: cleanId },
    });
    const blocked = await enforceApproval({
      approvalQueue,
      evalRes,
      kind: 'save',
      target: `project:delete:${cleanId}`,
      title: `Delete project "${projectName}"`,
      detail: { type: 'project', action: 'delete', id: cleanId, name: projectName, note: 'Its Connections, Skills, memories and Vault items stay in Loop.' },
      fingerprint: fp,
      approvalId,
      waitMs: approvalWaitDurationMs,
      waitForApproval,
      signal,
      callToolName,
      access,
      record,
    });
    if (blocked) return blocked;

    const { done } = await removeWithUndo(store, 'profile', cleanId, async () => {
      const storeRes = typeof store.deleteProfile === 'function' ? await store.deleteProfile(cleanId) : null;
      const [vaultRes, memRes, skillRes] = await Promise.all([
        typeof vault?.stripProfile === 'function' ? vault.stripProfile(cleanId) : { updated: 0 },
        typeof memoryStore?.stripProfile === 'function' ? memoryStore.stripProfile(cleanId) : { updated: 0 },
        typeof skillStore?.stripProfile === 'function' ? skillStore.stripProfile(cleanId) : { updated: 0 },
      ]);
      return storeRes || vaultRes?.updated || memRes?.updated || skillRes?.updated ? { storeRes, vaultRes, memRes, skillRes } : null;
    });
    if (!done) return textResult(projectNotFoundMessage(projects, rawTarget), true);
    const { storeRes, vaultRes, memRes, skillRes } = done;
    await onProjectDeleted?.(cleanId);
    onCatalogMutation?.({ profileId: cleanId, action: 'delete', toolsChanged: true });
    record({ method: 'profile/delete', target: cleanId, ok: true });
    return textResult({
      deleted: true,
      id: cleanId,
      updatedConnections: storeRes?.updatedConnections || 0,
      updatedSkills: skillRes?.updated || 0,
      updatedMemories: memRes?.updated || 0,
      updatedSecrets: vaultRes?.updated || 0,
      disabledAgents: storeRes?.disabledAgents || [],
    });
  }

  // action === 'save' (create or update). An id, or a name that one project has, changes that
  // project. A new name never changes a project that only has the same id.
  const explicitId = id || String(data.id || '').trim();
  const rawTarget = explicitId || String(data.name || '').trim();
  let cleanId = normalizeProfileTag(rawTarget);
  if (!cleanId || cleanId === 'all') {
    return textResult('A project name or id is required (it cannot be "all").', true);
  }
  const sameName = projects.filter((p) => normalizeProfileTag(p.name || p.id) === cleanId);
  const known = explicitId ? matchProject(projects, explicitId) : sameName.length === 1 ? sameName[0] : null;
  if (known) cleanId = known.id;
  else if (!explicitId) cleanId = freeProjectId(cleanId, projects);
  const existingProfile = typeof store.getProfile === 'function' ? await store.getProfile(cleanId) : null;
  let savedProfile;
  let created = false;
  try {
    if (existingProfile) {
      savedProfile = await store.updateProfile(cleanId, {
        ...(data.name !== undefined ? { name: data.name } : {}),
        ...(data.description !== undefined ? { description: data.description } : {}),
        ...(data.repositoryUrl !== undefined ? { repositoryUrl: data.repositoryUrl } : {}),
        ...(data.repositoryUrls !== undefined ? { repositoryUrls: data.repositoryUrls } : {}),
      });
    } else {
      savedProfile = await store.createProfile({
        id: cleanId,
        name: String(data.name || rawTarget).trim().slice(0, 60) || cleanId,
        ...(data.description !== undefined ? { description: data.description } : {}),
        ...(data.repositoryUrl !== undefined ? { repositoryUrl: data.repositoryUrl } : {}),
        ...(data.repositoryUrls !== undefined ? { repositoryUrls: data.repositoryUrls } : {}),
      });
      created = true;
    }
  } catch (err) {
    rethrowServerFault(err);
    return textResult(err?.publicMessage || err?.message || 'Could not save project.', true);
  }
  onCatalogMutation?.({ profileId: savedProfile.id, action: created ? 'save' : 'update', toolsChanged: true });
  const urls = buildProfileConnectUrls(access, savedProfile.id);
  record({ method: 'profile/save', target: savedProfile.id, ok: true });
  return textResult({
    saved: true,
    created,
    profile: savedProfile,
    mcpUrl: urls.mcpUrl,
    dashboardUrl: urls.dashboardUrl,
  });
}

const SKILL_PLACEHOLDER_USERS = new Set([
  'me', 'you', 'user', 'username', 'name', 'example', 'alice', 'bob',
  'your-name', 'your_name', 'ubuntu', 'runner', 'ci', 'dev', 'admin', 'root',
]);

export function skillContentWarnings(content) {
  const text = String(content || '');
  if (!text) return [];
  const patterns = [
    /(?:^|[\s"'`(=:])(\/(?:Users|home)\/([^/\s"'`<>()${}*]+)\/)/g,
    /(?:^|[\s"'`(=:])([A-Za-z]:\\Users\\([^\\\s"'`<>()${}*]+)\\)/g,
  ];
  for (const re of patterns) {
    let match;
    while ((match = re.exec(text)) !== null) {
      const userSeg = String(match[2] || '').trim().toLowerCase();
      if (!userSeg || SKILL_PLACEHOLDER_USERS.has(userSeg)) continue;
      return [
        `Skill content contains a machine-specific home path ("${match[1]}..."). Replace it with $HOME or a relative path so other machines and agents can use it.`,
      ];
    }
  }
  return [];
}

function projectEditDistance(a, b) {
  if (a === b) return 0;
  const m = a.length;
  const n = b.length;
  if (!m) return n;
  if (!n) return m;
  let prev = Array.from({ length: n + 1 }, (_, i) => i);
  for (let i = 1; i <= m; i += 1) {
    const curr = [i];
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost);
    }
    prev = curr;
  }
  return prev[n];
}

function findNearProject(records, cleanId) {
  if (!cleanId || cleanId.length < 4 || !Array.isArray(records) || !records.length) return null;
  let best = null;
  let bestDist = Infinity;
  for (const rec of records) {
    const candidates = [normalizeProfileTag(rec?.id), normalizeProfileTag(rec?.name)].filter((c) => c && c !== 'all');
    for (const cand of candidates) {
      const maxLen = Math.max(cleanId.length, cand.length);
      const limit = maxLen >= 7 ? 2 : 1;
      if (Math.abs(cleanId.length - cand.length) > limit) continue;
      const dist = projectEditDistance(cleanId, cand);
      if (dist > 0 && dist <= limit && dist < bestDist) {
        best = rec;
        bestDist = dist;
      }
    }
  }
  return best;
}

const JUNK_PROJECT_SLUGS = new Set([
  'all', 'none', 'null', 'undefined', 'general', 'default', 'personal', 'misc', 'other',
  'tmp', 'temp', 'test', 'tests', 'notes', 'note', 'work', 'home', 'desktop', 'downloads',
  'documents', 'code', 'dev', 'src', 'app',
]);

async function ensureNamedProjects({
  requestedProfiles,
  store,
  access,
  askToAdd = false,
  onCatalogMutation = null,
  memoryStore = null,
  searchIndex = null,
  signal = null,
}) {
  const rawList = Array.isArray(requestedProfiles)
    ? requestedProfiles
    : typeof requestedProfiles === 'string' && requestedProfiles.trim()
      ? [requestedProfiles]
      : [];
  if (!rawList.length) return { profiles: requestedProfiles, createdProjects: [], warnings: [] };

  const records = (await projectRecords(store).catch(() => [])).slice();
  const resolved = [];
  const createdProjects = [];
  const warnings = [];
  const canCreate = Boolean(!askToAdd && access?.canManage && typeof store?.createProfile === 'function');
  let skippedJunk = false;

  for (const item of rawList) {
    const raw = typeof item === 'string' ? item.trim() : '';
    if (!raw) continue;
    const cleanId = normalizeProfileTag(raw);
    if (!cleanId) continue;
    if (cleanId === 'all') {
      resolved.push('all');
      continue;
    }
    const existing = matchProject(records, raw);
    if (existing) {
      resolved.push(existing.id);
      continue;
    }
    if (JUNK_PROJECT_SLUGS.has(cleanId)) {
      skippedJunk = true;
      warnings.push(`Skipped auto-creating generic project "${cleanId}".`);
      continue;
    }
    const near = findNearProject(records, cleanId);
    if (near) {
      return {
        error:
          `Nothing was saved. Project "${cleanId}" does not exist and looks close to saved project "${near.id}" ("${near.name || near.id}"). ` +
          `Pass projects: ["${near.id}"] if you meant that project, or create "${cleanId}" explicitly with loop__write({ type: "profile", id: "${cleanId}", data: { name: "${raw.slice(0, 60) || cleanId}" } }).`,
      };
    }
    if (canCreate) {
      try {
        const displayName = raw.slice(0, 60) || cleanId;
        const created = await store.createProfile({ id: cleanId, name: displayName });
        records.push(created);
        createdProjects.push(created.id);
        onCatalogMutation?.({ profileId: created.id, action: 'save', toolsChanged: true });
        resolved.push(created.id);
        continue;
      } catch (err) {
        if (err?.status !== 409) {
          warnings.push(`Could not auto-create project "${cleanId}": ${err?.publicMessage || err?.message || 'unknown error'}.`);
        }
      }
    }
    resolved.push(cleanId);
  }

  return {
    profiles: resolved.length
      ? normalizeItemProfiles(resolved)
      : skippedJunk
        ? ['all']
        : normalizeItemProfiles(requestedProfiles),
    createdProjects,
    warnings,
  };
}

async function saveSkill(ctx) {
  const {
    store,
    skillStore,
    args,
    access,
    signal,
    onCatalogMutation,
    searchIndex,
    caller,
    ownSaves,
    reach,
    action,
    id,
    data,
    askToAdd,
    onlyNew,
    askOwnerToAdd,
    tellAdded,
    deleteItems,
    deleteRefs,
  } = ctx;

  if (action === 'sync' || action === 'invite') {
    return textResult(`action "${action}" is not supported for type "skill".`, true);
  }

  const savedSkill = async (ref) => {
    const direct = await skillStore.get(ref);
    const all = direct || typeof skillStore.list !== 'function' ? [] : await skillStore.list({ profile: reach }).catch(() => []);
    const found = findByRef(all.filter((s) => skillAllowedForAccess(s, access)), ref);
    const skill = direct || (found.item && await skillStore.get(found.item.systemId || found.item.id));
    if (!skill || !itemMatchesProfile(skill, reach) || !skillAllowedForAccess(skill, access)) {
      return { error: notFoundMessage('Skill', ref, found) };
    }
    return { item: skill };
  };

  if (action === 'delete') {
    const skillId = id || String(data.id || '').trim();
    if (!skillId && args?.ids === undefined) return textResult('Skill id is required.', true);
    return deleteItems('skill', {
      refs: deleteRefs(skillId),
      find: async (ref) => {
        const { item, error } = await savedSkill(ref);
        if (!item) return { error };
        if (!itemEditableInProfile(item, reach)) {
          return { error: `Cannot delete skill "${item.id}" from project "${reach}" because it is in several projects.` };
        }
        if (item.bundled) return { error: `Bundled Loop skill "${item.id}" cannot be deleted.` };
        return { item };
      },
      label: (skill) => skill.name || skill.id,
      about: (skill) => (skill.description ? { description: summarizeInstructions(skill.description, DELETE_ABOUT_CHARS) } : {}),
      remove: async (skill) => {
        const { done } = await removeWithUndo(store, 'skill', skill.id, () => skillStore.remove(skill.id));
        if (!done) throw new Error(`Skill "${skill.id}" not found.`);
        await searchIndex?.removeItemImmediate('skill', skill.id).catch(() => {});
        onCatalogMutation?.({ skillId: skill.id, action: 'delete', toolsChanged: true, promptsChanged: true });
        return { deleted: true, removed: true, id: skill.id };
      },
    });
  }

  // action === 'save' (add or partial-update a skill without wiping omitted fields)
  const slugInput = id || (typeof data.id === 'string' ? data.id.trim() : '') || String(data.name || '').trim();
  const candidate = slugInput || String(data.name || '').trim();
  if (candidate.startsWith('system:')) return textResult('Bundled Loop skills are read-only.', true);
  const targetSlug = /^[a-z0-9][a-z0-9._-]{0,99}$/i.test(candidate)
    ? candidate
    : candidate
        .toLowerCase()
        .replace(/[^a-z0-9._-]+/g, '-')
        .replace(/^[^a-z0-9]+/i, '')
        .replace(/-+$/g, '')
        .slice(0, 100);
  let existingAny = null;
  if (targetSlug) {
    const lowerSlug = targetSlug.toLowerCase();
    const existingSkill = await skillStore.get(targetSlug);
    const existingLower =
      !existingSkill && lowerSlug !== targetSlug ? await skillStore.get(lowerSlug) : null;
    existingAny = existingSkill || existingLower;
    if (!existingAny && typeof skillStore.list === 'function') {
      const allSkills = await skillStore.list().catch(() => []);
      const found = allSkills.find((s) => String(s?.id || '').toLowerCase() === lowerSlug) || null;
      if (found) existingAny = (await skillStore.get(found.id).catch(() => null)) || found;
    }
    // The store writes a dotted or underscored id as a hyphenated slug. Look that up too,
    // so the guards see the Skill that the save would overwrite.
    // The store makes its slug from the full id (64 characters), not from the id cut above, so
    // look up both.
    for (const finalSlug of new Set([sanitizeSlug(targetSlug), sanitizeSlug(candidate)])) {
      if (existingAny || !finalSlug || finalSlug === targetSlug) continue;
      const finalLower = finalSlug.toLowerCase();
      const finalSkill = await skillStore.get(finalSlug);
      const finalLowerSkill =
        !finalSkill && finalLower !== finalSlug ? await skillStore.get(finalLower) : null;
      existingAny = finalSkill || finalLowerSkill;
      if (!existingAny && typeof skillStore.list === 'function') {
        const allSkills = await skillStore.list().catch(() => []);
        const found = allSkills.find((s) => String(s?.id || '').toLowerCase() === finalLower) || null;
        if (found) existingAny = (await skillStore.get(found.id).catch(() => null)) || found;
      }
    }
    // Without new text this changes a saved Skill, which the caller may call by its name.
    if (!existingAny && id && data.content === undefined && data.markdown === undefined) {
      existingAny = (await savedSkill(id)).item || null;
    }
    if (access.agent && (existingAny?.bundled || lowerSlug === 'loop')) {
      return textResult('Bundled Loop skills cannot be overwritten by agents.', true);
    }
    if (existingAny && !itemEditableInProfile(existingAny, reach)) {
      return textResult(
        `Cannot overwrite skill "${targetSlug}" because it is outside project "${reach}".`,
        true,
      );
    }
    if (existingAny && !skillAllowedForAccess(existingAny, access)) {
      return textResult(
        `Cannot overwrite skill "${targetSlug}" because it is outside this agent's access.`,
        true,
      );
    }
  }
  if (askToAdd && existingAny) return onlyNew();
  const existingBody =
    existingAny && typeof existingAny.content === 'string'
      ? existingAny.content.replace(/^\uFEFF?\s*---[ \t]*\r?\n[\s\S]*?\r?\n---[ \t]*(?:\r?\n|$)/, '')
      : '';
  const skillName =
    data.name !== undefined
      ? String(data.name).trim()
      : existingAny?.name || id || slugInput;
  const skillDescription =
    data.description !== undefined
      ? String(data.description ?? '').trim()
      : existingAny?.description || '';
  const content =
    data.content !== undefined
      ? String(data.content)
      : data.markdown !== undefined
        ? String(data.markdown)
        : existingAny && typeof existingAny.content === 'string' && /^\uFEFF?\s*---[ \t]*\r?\n[\s\S]*?\r?\n---[ \t]*(?:\r?\n|$)/.test(existingAny.content)
          ? patchSkillFrontmatter(existingAny.content, {
              nameVal: skillName,
              descVal: skillDescription,
              hasName: data.name !== undefined && skillName !== existingAny.name,
              hasDesc: data.description !== undefined && skillDescription !== (existingAny.description || ''),
            })
          : existingBody;
  if (!existingAny && !targetSlug) {
    return textResult('Skill name or id is required.', true);
  }
  if (!content.trim()) {
    return textResult('Skill content is required and cannot be empty.', true);
  }
  let skillNeeds;
  if (data.needs !== undefined) {
    try {
      skillNeeds = normalizeSkillNeeds(data.needs);
    } catch (err) {
      return textResult(err.message, true);
    }
  }
  let skillPinned;
  if (data.pinned !== undefined) {
    if (typeof data.pinned !== 'boolean') {
      return textResult('Skill pinned flag must be a boolean.', true);
    }
    skillPinned = data.pinned;
  }
  let skillProfiles =
    reach !== 'all'
      ? [reach]
      : data.profiles !== undefined
        ? data.profiles
        : existingAny
          ? existingAny.profiles
          : access.ownerProjectFocus
            ? [access.profile]
            : undefined;
  // Each agent that can read the skill gets its text, and the description goes into a Profile Export. Only the
  // text that this call sends is checked, so an old skill with an example value can still get other changes.
  if ([data.content, data.markdown, data.name, data.description].some((v) => typeof v === 'string' && containsSecretValue(v))) {
    return textResult(
      'This skill holds what looks like a secret or credential, so nothing was saved. Have the user put it in the Vault with loop__handoff({ action: "capture_secret", label }) (never paste it in chat), then write {{vault:KEY}} in the skill.',
      true,
    );
  }
  let createdProjects = [];
  const warnings = skillContentWarnings(content);
  if (askToAdd) {
    const blocked = await askOwnerToAdd({
      name: safeLabel(skillName || slugInput || 'a skill'),
      detail: {
        description: skillDescription.slice(0, 300),
        content: content.slice(0, 4000),
        ...(content.length > 4000 ? { contentLength: content.length } : {}),
        ...(skillNeeds?.length ? { needs: skillNeeds } : {}),
        ...(skillPinned !== undefined ? { pinned: skillPinned } : {}),
      },
      fingerprintArgs: { id: slugInput, name: skillName, description: skillDescription, content, profiles: skillProfiles ?? null, needs: skillNeeds ?? null, pinned: skillPinned ?? null },
    });
    if (blocked) return blocked;
  }
  if (reach === 'all' && data.profiles !== undefined) {
    const ensured = await ensureNamedProjects({
      requestedProfiles: skillProfiles,
      store,
      access,
      askToAdd,
      onCatalogMutation,
      memoryStore: ctx.memoryStore,
      searchIndex,
      signal,
    });
    if (ensured.error) return textResult(ensured.error, true);
    skillProfiles = ensured.profiles;
    createdProjects = ensured.createdProjects;
    warnings.push(...ensured.warnings);
  }
  let saved;
  try {
    saved = await skillStore.saveSkillMarkdown(existingAny?.id || slugInput, {
      // The guards above found no Skill at this id. If one is there at the write, they did not check it.
      createOnly: !existingAny,
      name: skillName || slugInput,
      description: skillDescription,
      content,
      source: String(data.source || existingAny?.source || (access.agent?.name ? `Saved by ${access.agent.name}` : 'Local')),
      addedBy: addedByFor(mcpActor(access)),
      ...(skillProfiles !== undefined ? { profiles: skillProfiles } : {}),
      ...(skillNeeds !== undefined ? { needs: skillNeeds } : {}),
      ...(skillPinned !== undefined ? { pinned: skillPinned } : {}),
    });
  } catch (err) {
    if (err?.code !== 'SKILL_EXISTS') throw err;
    return textResult(`${err.message} Search for it, then save again with its id if you may change it.`, true);
  }

  ownSaves.saved(caller, 'skill', await skillStore.get(saved.id), { created: !existingAny, previous: existingAny });
  if (!existingAny) tellAdded(saved);

  await searchIndex?.upsertSkillImmediate(saved, { signal }).catch(() => {});
  onCatalogMutation?.({ skillId: saved.id, action: existingAny ? 'update' : 'save', toolsChanged: true, promptsChanged: true });
  // A Skill that names its Connections says at once which of them do not work yet.
  const needsStatus = saved.needs?.length
    ? skillNeedsFor(saved, await store.list({ clone: false }).catch(() => []), access)
    : null;
  return textResult({
    saved: true,
    updated: Boolean(existingAny),
    skill: {
      id: saved.id,
      name: saved.name,
      description: saved.description || '',
      source: saved.source || 'Local',
      profiles: normalizeItemProfiles(saved.profiles),
      files: saved.files || [],
      ...(saved.pinned ? { pinned: true } : {}),
      ...(saved.needs?.length ? { needs: saved.needs } : {}),
    },
    ...(createdProjects.length ? { createdProfiles: createdProjects } : {}),
    ...(warnings.length ? { warnings } : {}),
    ...(needsStatus && !needsStatus.ready ? { notReady: skillNotReadyText(needsStatus) } : {}),
  });
}

async function saveVaultItem(ctx) {
  const {
    vault,
    policyStore,
    approvalQueue,
    args,
    callToolName = 'loop__write',
    access,
    record,
    signal,
    type,
    reach,
    action,
    id,
    data,
    approvalId,
    waitForApproval,
    approvalWaitDurationMs,
    approvalOverride,
  } = ctx;

  if (action === 'sync') {
    return textResult('action "sync" is only supported for type "connection".', true);
  }

  const key = id || String(data.key || data.id || '').trim();
  if (!key) return textResult('Vault key (id or data.key) is required.', true);
  if (isInternalVaultKey(key)) {
    return textResult('Vault keys starting with "__" are reserved.', true);
  }

  const isAgent = Boolean(access.agent && !access.ownerSession);
  const isShared = isAgent ? access.secrets.includes(key) : true;
  if (isAgent && (args?.approval !== undefined || data?.approval !== undefined)) {
    return refusalResult('Agents cannot set or change Vault approval policies.', {
      code: 'owner_only_field',
      field: 'approval',
      ownerUrl: ownerPageUrl(access, 'vault', key),
    });
  }
  // The Vault group to file it under: args.category, or data.category. Undefined keeps the current one.
  const rawCategory = args?.category !== undefined ? args.category : data?.category;
  if (rawCategory !== undefined && rawCategory !== null && typeof rawCategory !== 'string') {
    return textResult('category must be a string.', true);
  }
  const vaultCategory = rawCategory === undefined ? undefined : normalizeVaultCategory(rawCategory);

  if (action === 'delete') {
    if (isAgent && !isShared) {
      return textResult(`Vault secret "${key}" not found.`, true);
    }
    const meta = await vault.getMeta(key);
    if (!meta || !itemEditableInProfile(meta, reach)) {
      return textResult(`Vault secret "${key}" not found.`, true);
    }
    if (meta.type === 'payment' && typeof vault.getInternal === 'function') {
      const hasCardMaker = typeof vault.getMeta === 'function'
        ? Boolean(await vault.getMeta('__card_maker').catch(() => null))
        : false;
      if (hasCardMaker) {
        let isVirtualCard = false;
        try {
          const rawCardMaker = await vault.getInternal('__card_maker');
          const parsedCardMaker = rawCardMaker ? JSON.parse(rawCardMaker) : null;
          isVirtualCard = Boolean(parsedCardMaker?.cards && Object.hasOwn(parsedCardMaker.cards, key));
        } catch {
          isVirtualCard = true;
        }
        if (isVirtualCard) {
          return textResult(
            `Virtual payment card "${key}" cannot be deleted over MCP because it must be closed at the card issuer first. Ask the owner to close this virtual card in Loop Vault.`,
            true,
          );
        }
      }
    }

    const evalRes = await policyStore.evaluateAction({
      action: 'delete',
      vaultType: meta.type,
      itemApproval: meta.approval,
    });
    const fp = approvalFingerprint({
      kind: 'save',
      target: `vault:delete:${key}`,
      args: { type, action: 'delete', id: key },
    });
    const blocked = await enforceApproval({
      approvalQueue,
      evalRes,
      kind: 'save',
      target: `vault:delete:${key}`,
      title: `Delete Vault ${meta.type} "${key}"`,
      detail: { type: meta.type, action: 'delete', key },
      fingerprint: fp,
      approvalId,
      waitMs: approvalWaitDurationMs,
      waitForApproval,
      signal,
      callToolName,
      access,
      record,
    });
    if (blocked) return blocked;

    const { done, undo } = await removeWithUndo(ctx.store, 'secret', key, () => vault.delete(key));
    return textResult({ deleted: Boolean(done), removed: Boolean(done), key, undo, undoAvailable: Boolean(undo) });
  }

  // action === 'save'
  if (data.value === undefined || data.value === null) {
    if (isAgent && !isShared) {
      return textResult('Secret value (data.value) is required.', true);
    }
    const existingMeta = await vault.getMeta(key);
    if (existingMeta) {
      if (!itemEditableInProfile(existingMeta, reach)) {
        if (!itemMatchesProfile(existingMeta, reach)) {
          return textResult('Secret value (data.value) is required.', true);
        }
        return textResult(
          `Cannot update Vault secret "${key}" from project "${reach}" because it is in several projects.`,
          true,
        );
      }
      const nextDesc =
        data.description !== undefined
          ? String(data.description ?? '').trim()
          : existingMeta.description;
      const nextType = isAgent ? existingMeta.type : type;
      const nextApproval = isAgent
        ? existingMeta.approval
        : approvalOverride || existingMeta.approval;

      const policies = await policyStore.get();
      const metaAfter = { type: isAgent ? existingMeta.type : type, approval: nextApproval };
      if (vaultItemLeavesGuard(policies, existingMeta, metaAfter)) {
        return textResult(`Vault item "${key}" is on Guard. ${GUARD_OWNER_ONLY}`, true);
      }
      let evalRes = await policyStore.evaluateAction({
        action: 'save',
        vaultType: existingMeta.type,
        itemApproval: existingMeta.approval,
      });
      if (nextType !== existingMeta.type) {
        evalRes = stricterRule(
          evalRes,
          await policyStore.evaluateAction({
            action: 'save',
            vaultType: nextType,
            itemApproval: existingMeta.approval,
          }),
        );
      }
      if (access.agent && vaultItemMode(policies, existingMeta) === 'guard') {
        evalRes = stricterRule(evalRes, {
          decision: 'always_ask',
          guard: true,
          reason: `Vault item "${key}" is on Guard`,
          source: `secret:${key}`,
        });
      }
      const nextUsername = data.username !== undefined ? String(data.username ?? '').trim() : undefined;
      const nextProfiles = reach === 'all' && data.profiles !== undefined ? normalizeItemProfiles(data.profiles) : undefined;
      if (evalRes?.decision === 'always_ask') {
        const fp = approvalFingerprint({
          kind: 'save',
          target: `vault:save:${key}`,
          args: {
            type: nextType,
            key,
            description: nextDesc,
            approval: nextApproval,
            ...(vaultCategory !== undefined ? { category: vaultCategory } : {}),
            ...(nextUsername !== undefined ? { username: nextUsername } : {}),
            ...(nextProfiles !== undefined ? { profiles: nextProfiles } : {}),
            metadataOnly: true,
          },
        });
        const blocked = await enforceApproval({
          approvalQueue,
          evalRes,
          kind: 'save',
          target: `vault:save:${key}`,
          title: `Update Vault ${nextType} "${key}"`,
          detail: {
            type: nextType,
            key,
            description: nextDesc,
            approval: nextApproval,
            ...(nextUsername !== undefined ? { username: nextUsername } : {}),
            ...(nextProfiles !== undefined ? { profiles: nextProfiles } : {}),
          },
          fingerprint: fp,
          approvalId,
          waitMs: approvalWaitDurationMs,
          waitForApproval,
          signal,
          callToolName,
          access,
          record,
        });
        if (blocked) return blocked;
      }

      const metaPatch = isAgent
        ? { ...(data.description !== undefined ? { description: data.description } : {}) }
        : {
            ...(data.description !== undefined ? { description: data.description } : {}),
            type,
            ...(approvalOverride !== undefined ? { approval: approvalOverride } : {}),
          };
      if (vaultCategory !== undefined) metaPatch.category = vaultCategory;
      if (nextUsername !== undefined) metaPatch.username = nextUsername;
      if (nextProfiles !== undefined) {
        metaPatch.profiles = nextProfiles;
      }
      const updatedMeta = await vault.updateMeta(key, metaPatch);
      return textResult({
        saved: true,
        key: updatedMeta.key,
        type: updatedMeta.type,
        category: updatedMeta.category,
        ...(updatedMeta.username ? { username: updatedMeta.username } : {}),
        approval: updatedMeta.approval,
        description: updatedMeta.description,
        profiles: normalizeItemProfiles(updatedMeta.profiles),
        masked: updatedMeta.masked,
        placeholder: `{{vault:${updatedMeta.key}}}`,
        viewInLoop: access.dashboardUrl
          ? `${normalizeDashboardBase(access.dashboardUrl)}#vault?key=${encodeURIComponent(updatedMeta.key)}`
          : null,
      });
    }
    return textResult('Secret value (data.value) is required.', true);
  }

  const rawValue = typeof data.value === 'string' ? data.value : JSON.stringify(data.value);
  if (rawValue.length === 0) {
    return textResult('Secret value (data.value) must not be empty.', true);
  }

  const existingMeta = !isAgent || isShared ? await vault.getMeta(key) : null;
  if (existingMeta && !itemEditableInProfile(existingMeta, reach)) {
    return textResult(`Cannot save Vault secret "${key}".`, true);
  }

  const effectiveType = isAgent && existingMeta ? existingMeta.type : type;
  const effectiveApproval = isAgent
    ? existingMeta
      ? existingMeta.approval
      : 'inherit'
    : approvalOverride !== undefined
      ? approvalOverride
      : existingMeta?.approval || 'inherit';
  const effectiveDescription =
    data.description !== undefined
      ? String(data.description ?? '').trim()
      : existingMeta?.description || '';
  const effectiveProfiles =
    reach !== 'all'
      ? [reach]
      : data.profiles !== undefined
        ? data.profiles
        : !existingMeta && access.ownerProjectFocus
          ? [access.profile]
          : undefined;

  const policies = await policyStore.get();
  const metaAfter = { type: effectiveType, approval: effectiveApproval };
  if (existingMeta && vaultItemLeavesGuard(policies, existingMeta, metaAfter)) {
    return textResult(`Vault item "${key}" is on Guard. ${GUARD_OWNER_ONLY}`, true);
  }
  let evalRes = await policyStore.evaluateAction({
    action: 'save',
    vaultType: effectiveType,
    itemApproval: existingMeta ? existingMeta.approval : 'inherit',
  });
  if (access.agent && existingMeta && vaultItemMode(policies, existingMeta) === 'guard') {
    evalRes = stricterRule(evalRes, {
      decision: 'always_ask',
      guard: true,
      reason: `Vault item "${key}" is on Guard`,
      source: `secret:${key}`,
    });
  }
  const effectiveUsername = data.username !== undefined
    ? String(data.username ?? '').trim()
    : undefined;
  const normalizedEffectiveProfiles = effectiveProfiles !== undefined
    ? normalizeItemProfiles(effectiveProfiles)
    : undefined;
  if (evalRes?.decision === 'always_ask') {
    const valueHash = approvalFingerprint({ kind: 'vault-val', target: key, args: rawValue });
    const fp = approvalFingerprint({
      kind: 'save',
      target: `vault:save:${key}`,
      args: {
        type: effectiveType,
        key,
        description: effectiveDescription,
        approval: effectiveApproval,
        ...(vaultCategory !== undefined ? { category: vaultCategory } : {}),
        ...(effectiveUsername !== undefined ? { username: effectiveUsername } : {}),
        ...(normalizedEffectiveProfiles !== undefined ? { profiles: normalizedEffectiveProfiles } : {}),
        valueHash,
      },
    });
    const blocked = await enforceApproval({
      approvalQueue,
      evalRes,
      kind: 'save',
      target: `vault:save:${key}`,
      title: `Save Vault ${effectiveType} "${key}"`,
      detail: {
        type: effectiveType,
        key,
        description: effectiveDescription,
        approval: effectiveApproval,
        ...(effectiveUsername !== undefined ? { username: effectiveUsername } : {}),
        ...(normalizedEffectiveProfiles !== undefined ? { profiles: normalizedEffectiveProfiles } : {}),
      },
      fingerprint: fp,
      approvalId,
      waitMs: approvalWaitDurationMs,
      waitForApproval,
      signal,
      callToolName,
      access,
      record,
    });
    if (blocked) return blocked;
  }

  if (isAgent && !isShared) {
    const hiddenMeta = await vault.getMeta(key);
    if (hiddenMeta) {
      return textResult(`Cannot save Vault secret "${key}".`, true);
    }
  }

  const meta = await vault.set(key, rawValue, {
    description: effectiveDescription,
    type: effectiveType,
    approval: effectiveApproval,
    ...(effectiveUsername !== undefined ? { username: effectiveUsername } : {}),
    ...(vaultCategory !== undefined ? { category: vaultCategory } : {}),
    ...(normalizedEffectiveProfiles !== undefined ? { profiles: normalizedEffectiveProfiles } : {}),
  });

  const sharedWithAgent = !isAgent || access.secrets.includes(meta.key);
  return textResult({
    saved: true,
    key: meta.key,
    type: meta.type,
    category: meta.category,
    ...(meta.username ? { username: meta.username } : {}),
    approval: meta.approval,
    description: meta.description,
    profiles: normalizeItemProfiles(meta.profiles),
    masked: meta.masked,
    placeholder: `{{vault:${meta.key}}}`,
    sharedWithThisAgent: sharedWithAgent,
    ...(sharedWithAgent
      ? {}
      : {
          nextStep: `Saved "${meta.key}" to Vault. This agent cannot reference {{vault:${meta.key}}} in tool calls until the owner shares it with ${access.agent?.name || 'this agent'} in the Vault of Loop.`,
        }),
    viewInLoop: access.dashboardUrl
      ? `${normalizeDashboardBase(access.dashboardUrl)}#vault?key=${encodeURIComponent(meta.key)}`
      : null,
  });
}

// Why this caller may not change or delete a note, or '' when it may. A session in a profile changes only the
// notes of that profile (the owner, in a profile, also the global notes). A note that the owner wrote changes
// only by the owner or an agent that manages Loop. A note that the owner pinned changes only in the dashboard:
// its text goes in full into the startup context of each agent, and the owner approved that text only. Each
// caller here is a model that can read planted text (a web page, a mail), also one with the rights of the owner.
function memoryWriteRefusal(note, access) {
  if (access.profile && access.profile !== 'all') {
    const own = note.profile === access.profile && !(Array.isArray(note.alsoIn) && note.alsoIn.length);
    const globalByOwner = access.ownerProjectFocus === true && !note.profile;
    if (!own && !globalByOwner) {
      return `Memory "${note.key}" is not only in the profile "${access.profile}" of this session, so it cannot change here.`;
    }
  }
  if (memoryPinnedBy(note) === 'owner') {
    return `Memory "${note.key}" is pinned by the owner of this Loop, so each agent gets its text at startup. Only the owner changes, unpins or deletes it, in the Loop dashboard. To add information, save a new note.`;
  }
  if (access.agent && !access.canManage && ownerWritten(note)) {
    return `Memory "${note.key}" was written by the owner of this Loop. Only the owner, or an agent that can manage Loop, changes it.`;
  }
  return '';
}

// Where a note goes: a session in a profile writes to that profile (the owner, in a profile, can write a global
// note with profile "all"); a session in the whole workspace writes to the profile it names, or makes a global note.
// `profile` is undefined when the save names no place.
function memoryTargetProfile(access, data) {
  const named = [data.profile, data.project].find((v) => typeof v === 'string' && v.trim());
  const list = [data.profiles, data.projects].find(Array.isArray);
  const asked = named !== undefined
    ? normalizeProfileTag(named) || 'all'
    : list ? (normalizeItemProfiles(list).find((p) => p && p !== 'all') || 'all') : undefined;
  const scope = typeof data.scope === 'string' ? data.scope.trim().toLowerCase() : '';
  const wantsGlobal = asked === 'all' || scope === 'global' || scope === 'preference';
  if (access.profile && access.profile !== 'all') {
    if (wantsGlobal && access.ownerProjectFocus === true) return { profile: 'all' };
    if (asked !== undefined && asked !== access.profile && !wantsGlobal) {
      return { error: `This session works in the profile "${access.profile}". To save a note in "${asked}", enter that profile first.` };
    }
    return { profile: access.profile };
  }
  if (wantsGlobal) return { profile: 'all' };
  return { profile: asked };
}

async function saveMemory(ctx) {
  const {
    store,
    memoryStore,
    args,
    access,
    record,
    caller,
    ownSaves,
    action,
    id,
    data,
    deleteItems,
    deleteRefs,
    askAsForDelete,
  } = ctx;

  if (action !== 'save' && action !== 'delete') {
    return textResult('A memory takes action "save" or "delete".', true);
  }
  if (access.memoryEnabled === false && access.memoryAccess !== 'none') {
    record?.({ method: 'memory/write-denied', target: 'memory', ok: false, error: 'memory_disabled' });
    return textResult('Loop Memory is off for this agent. Its connections and skills still work.', true);
  }
  if (!canWriteMemory(access)) {
    record?.({ method: 'memory/write-denied', target: 'memory', ok: false, error: 'memory_write_denied' });
    return textResult(
      `This agent does not have permission to write Loop Memory. Let ${access.agent?.name || 'it'} save notes on the Agents page of Loop.${allowAgentHint(access)}`,
      true,
    );
  }
  if (!memoryStore) return textResult('Loop Memory is not configured.', true);
  const memoryConfig = typeof memoryStore.getConfig === 'function' ? await memoryStore.getConfig().catch(() => null) : null;
  if (memoryConfig?.mode === 'off') {
    return textResult(
      'Loop Memory is turned off in this workspace. Use your native agent memory instead, or turn Loop Memory on in the Loop dashboard.',
      true,
    );
  }

  if (action === 'delete') {
    const targetId = id || String(data.id || data.key || '').trim();
    if (!targetId && args?.ids === undefined) return textResult('id or key is required to delete a memory.', true);
    return deleteItems('memory', {
      refs: deleteRefs(targetId),
      find: async (ref) => {
        const { item, matches } = await findMemory(memoryStore, access, ref);
        if (!item) return { error: notFoundMessage('Memory', ref, { matches, type: 'memory' }) };
        const refusal = memoryWriteRefusal(item, access);
        return refusal ? { error: refusal } : { item };
      },
      label: (memory) => memory.key,
      about: (memory) => ({ key: memory.key, title: memory.title, content: summarizeInstructions(memory.content || '', DELETE_ABOUT_CHARS) }),
      remove: async (memory) => {
        await removeWithUndo(store, 'note', memory.id, () => memoryStore.remove(memory.id));
        record({ method: 'memory/delete', target: memory.key, ok: true });
        return { deleted: true, id: memory.id, key: memory.key };
      },
    });
  }

  const sentContent = typeof data.content === 'string' ? data.content : typeof data.text === 'string' ? data.text : '';
  if ([sentContent, data.key, data.title, data.source, data.id, id].some((v) => typeof v === 'string' && looksLikeSecret(v))) {
    return textResult(
      'This looks like a secret or credential, so nothing was saved. Have the user put it in the Vault with loop__handoff({ action: "capture_secret", label }) (never paste it in chat), then refer to it as {{vault:KEY}}.',
      true,
    );
  }
  // The store keeps the first part of a longer text. An agent must not hear "saved" for a note that was cut.
  const sentLength = sentContent.trim().length;
  if (sentLength > MAX_CONTENT_LEN) {
    return textResult(
      `A memory holds at most ${MAX_CONTENT_LEN} characters and this one has ${sentLength}, so nothing was saved. Keep one fact, preference or decision in each note.`,
      true,
    );
  }

  // External Connection mode: long-term notes go to the one external backend, so that memory is not split.
  // Only pinned notes (startup context) stay in Loop.
  const isProjectLocked = access.profile !== 'all' && !access.ownerProjectFocus;
  const extTarget = resolveExternalMemoryConnectionId(memoryConfig, access.profile, {
    allowGlobalFallback: !isProjectLocked,
  });
  // While that service is signed out or does not answer, a new note stays in Loop Memory with a mark, so no note
  // is lost; the owner moves the marked notes to the service later (POST /api/memory/move-waiting).
  let waitingFor = '';
  let waitingName = '';
  if (extTarget.connectionId && data.pinned !== true) {
    const profileConns = (await projectToolCatalogView(store, access.profile).list()).filter((c) => connectionAllowedForAccess(c, access));
    const extConn = profileConns.find((c) => c.id === extTarget.connectionId) || null;
    const extName = extConn ? (extConn.name || extConn.id) : extTarget.connectionId;
    const picked = extConn ? pickExternalMemoryTools(extConn) : null;
    const usable = Boolean(extConn && picked?.saveTool)
      && !extConn.authRequired
      && !isTokenRejected(extConn)
      && connectionReadiness(extConn, { tokenRejected: isTokenRejected(extConn), personal: Boolean(access?.personal), localPrograms: access?.localPrograms === true }).ready
      && !(typeof memoryStore.problems === 'function' && memoryStore.problems().some((p) => p.connectionId === extTarget.connectionId));
    const isUpdate = Boolean(id || (typeof data.id === 'string' && data.id.trim()));
    if (usable || isUpdate) {
      const saveHint = picked?.saveTool
        ? `\`${extConn.id}__${picked.saveTool.name}\` via \`loop__run\``
        : `the "${extName}" connection (search its tools with \`loop__search({ type: "tools", query: "${extTarget.connectionId}" })\`)`;
      return textResult(
        `Loop Memory uses "${extName}" as the one long-term memory of this workspace. Save long-term notes with ${saveHint}, or pass \`pinned: true\` only for a short note that agents get at startup.`,
        true,
      );
    }
    waitingFor = extTarget.connectionId;
    waitingName = extName;
  }

  const target = id || (typeof data.id === 'string' ? data.id.trim() : '');
  let existing = null;
  if (target) {
    const found = await findMemory(memoryStore, access, target);
    existing = found.item;
    if (!existing && target.startsWith('mem_')) {
      return textResult(notFoundMessage('Memory', target, { matches: found.matches, type: 'memory' }), true);
    }
  }
  const key = typeof data.key === 'string' && data.key.trim() ? data.key.trim() : (!existing && target ? target : '');
  const placed = memoryTargetProfile(access, data);
  if (placed.error) return textResult(placed.error, true);
  if (!existing && key) {
    // A key names the note to update in the profile that this save writes to. This is the note that the store
    // updates (lib/memory.mjs: noteForKey), not the first note with the key: an agent could give one of its own
    // notes the key of a note that the owner pinned, and the write rule below then tested the wrong note.
    existing = await memoryStore.noteForKey({ key, ...(placed.profile !== undefined ? { profile: placed.profile } : {}) }).catch(() => null);
  }
  if (existing) {
    const refusal = memoryWriteRefusal(existing, access);
    if (refusal) return textResult(refusal, true);
  }
  if (!sentContent.trim() && !existing) {
    return textResult('data.content is required: one short Markdown note (a fact, a preference or a decision).', true);
  }
  if (data.pinned === true && access.memberAgent === true) {
    return textResult('A guest agent cannot pin a note. The owner pins notes in the Loop dashboard.', true);
  }
  // Only a pin of the owner puts a note in the startup context of every agent (lib/memory.mjs: buildMemoryIndex),
  // and the owner pins in the dashboard. Each write here came through a model, also the write of a local app with
  // no key that has the rights of the owner (lib/mcp/access-control.mjs), so a pin here is the pin of an agent:
  // it waits for the owner.
  const pinnedBy = 'agent';
  const writer = !access.agent && access.ownerSession === true ? 'Owner session' : writerLabel(access);
  // A note of the owner tells every agent what to follow. An agent's new text on it does the same harm as deleting
  // it, so it asks the owner as a delete does; the note stays the owner's and names the agent (editedBy).
  const byAgent = !ownerWritten({ writtenBy: writer });
  const newText = (note) => data.append === true || (sentContent.trim() !== '' && sentContent.trim() !== note.content);
  const ownerNoteEdit = Boolean(existing && byAgent && ownerWritten(existing));
  let approvedEditOf = '';
  if (ownerNoteEdit && newText(existing)) {
    const proposed = data.append === true ? `${existing.content}\n\n+ ${sentContent.trim()}` : sentContent.trim();
    const blocked = await askAsForDelete({
      target: `memory:edit:${existing.id}`,
      title: `${data.append === true ? 'Add to' : 'Change'} your note "${existing.key}"`,
      detail: {
        type: 'memory',
        action: 'edit',
        id: existing.id,
        key: existing.key,
        title: existing.title,
        content: summarizeInstructions(existing.content, DELETE_ABOUT_CHARS),
        newContent: summarizeInstructions(proposed, DELETE_ABOUT_CHARS),
      },
      fingerprintArgs: { type: 'memory', action: 'edit', id: existing.id, content: sentContent.trim(), append: data.append === true },
    });
    if (blocked) return blocked;
    approvedEditOf = existing.id;
  }

  try {
    const { memory, created, deduplicated, similar, hint } = await memoryStore.save({
      ...(existing ? { id: existing.id } : {}),
      ...(key ? { key } : {}),
      ...(typeof data.title === 'string' ? { title: data.title } : {}),
      ...(typeof data.kind === 'string' ? { kind: data.kind } : {}),
      ...(data.tags !== undefined ? { tags: data.tags } : {}),
      ...(data.append === true ? { append: true } : {}),
      content: sentContent.trim() ? sentContent : existing.content,
      ...(placed.profile !== undefined ? { profile: placed.profile } : {}),
      ...(typeof data.pinned === 'boolean' ? { pinned: data.pinned, pinnedBy } : {}),
      writtenBy: writer,
      writerId: memoryWriterId(access),
      ...(ownerNoteEdit ? { editedBy: writer } : {}),
      ...(typeof data.source === 'string' ? { source: data.source } : {}),
      ...(waitingFor ? { waitingFor } : {}),
    }, {
      // The same rules, on the note that the store changes, inside its lock: a note of the owner that this save
      // did not ask about (it changed, or another note has the key now) is refused, not changed without a yes.
      mayUpdate: (note) => memoryWriteRefusal(note, access)
        || (byAgent && ownerWritten(note) && newText(note) && note.id !== approvedEditOf
          ? `Memory "${note.key}" was written by the owner and changed while Loop asked. Send the save again.`
          : ''),
      // A model writes this note: it must state a fact ("ok" or "done" is not one). The owner's own notes are free.
      requireFact: true,
      // A near copy of a note is not saved unless the agent says it is another fact (data.force).
      refuseSimilar: data.force !== true,
    });
    if (!memory && similar) {
      record({ method: 'memory/save', target: key || 'memory', ok: false, error: 'similar_note' });
      return textResult({
        saved: false,
        similar,
        nextStep: 'This is close to the note above, so nothing was saved. To change that note, save again with its id ' +
          '(or with data.append: true to add to it). If this is a different fact, send the same save again with data.force: true.',
      });
    }
    ownSaves?.saved(caller, 'memory', memory, { created, previous: existing, undoable: true });
    record({ method: 'memory/save', target: memory.key, ok: true });
    // The store says when this note was already there (deduplicated) or looks like others (similar).
    const sameness = {
      ...(deduplicated ? { deduplicated: true } : {}),
      ...(similar ? { similar } : {}),
      ...(hint ? { hint } : {}),
    };
    // An agent's pin waits for the owner (lib/memory.mjs: memoryPinnedBy): the answer does not say "pinned".
    const pinAsk = data.pinned === true && memoryPinnedBy(memory) !== 'owner'
      ? { pinned: false, pinRequested: true, pinNote: 'The owner pins notes in Loop, so this pin waits for them.' }
      : {};
    const shown = pinAsk.pinRequested
      ? (({ pinnedBy: _pinnedBy, ...rest }) => ({ ...rest, pinned: false, pinRequested: true }))(profileNames(memory))
      : profileNames(memory);
    if (waitingFor) {
      return textResult({
        saved: true,
        created,
        ...sameness,
        memory: shown,
        ...pinAsk,
        waitingFor,
        note: `"${waitingName}" is signed out or does not answer, so Loop kept this note in Loop Memory. The owner moves it to "${waitingName}" when it is back.`,
      });
    }
    return textResult({ saved: true, created, ...sameness, memory: shown, ...pinAsk });
  } catch (err) {
    rethrowServerFault(err);
    // The same error shape as every other refused call: a code, the reason, and what to do next.
    const code = typeof err?.code === 'string' && err.code ? err.code : 'MEMORY_NOT_SAVED';
    return structuredErrorResult({
      code, status: Number.isInteger(err?.status) ? err.status : 400, phase: 'validate',
      message: err?.message || 'Could not save memory.',
      recovery: {
        action: code === 'NOTE_TOO_SHORT' ? 'fix_input' : 'ask_user',
        instructions: code === 'NOTE_TOO_SHORT'
          ? 'Write the whole fact as one sentence, then call loop__write again. Nothing was saved.'
          : 'Nothing was saved. Fix the note as the message says, or tell the user why it was not saved.',
      },
    });
  }
}

export { noAutoOAuthAdvice } from '../sign-in.mjs';

const SAVE_ENTITY_HANDLERS = Object.freeze({
  // An app of the Catalog is saved by its id, through the same steps. An empty catalogId says nothing.
  connection: (ctx) => ((ctx.data.catalogId ?? '') !== '' && (ctx.action === 'save' || ctx.action === 'invite')
    ? saveCatalogApp(ctx, saveConnection)
    : saveConnection(ctx)),
  job_default: saveJobDefault,
  agent: saveAgent,
  profile: saveProfile,
  skill: saveSkill,
  memory: saveMemory,
  api_key: saveVaultItem,
  login: saveVaultItem,
  payment: saveVaultItem,
  note: saveVaultItem,
});

/** What a save or a delete changes is written down under the name of the agent that asked for it (lib/actor.mjs). */
export function handleSave(options) {
  const by = addedByFor(mcpActor(options.access));
  return runAs(by.kind === 'agent' ? by.name : YOU, options.store?.dir, () => saveOrDelete(options));
}

async function saveOrDelete({
  store,
  vault,
  pool,
  skillStore,
  memoryStore,
  policyStore,
  approvalQueue,
  args,
  callToolName = 'loop__write',
  enforceWriteRegistry = false,
  access,
  record,
  outboundPolicy = null,
  signal = null,
  approvalWaitOverrideMs = undefined,
  onCatalogMutation = null,
  searchIndex = null,
  inviteStore = null,
  hasPlan = null,
  agentHandoffs = null,
  connectLinks = null,
  rememberToken = null,
  onAgentsChange = null,
  workspaceId = null,
  clipboardWriter = null,
  caller = null,
  ownSaves,
  onProjectDeleted = null,
  dataDir = null,
  onStopAgents = null,
  accessView = null,
  broadcast = null,
}) {
  if (args?.category !== undefined && typeof args.category !== 'string') {
    return textResult('category must be a string.', true);
  }
  if (args?.id !== undefined && typeof args.id !== 'string') {
    return textResult('id must be a string.', true);
  }

  // A project is stored as a profile. `reach` says what this caller may change; `access.profile`
  // (the profile a session entered) only says where its new items go.
  const itemType = itemTypeOf(args?.type);
  const type = itemType === 'project' ? 'profile' : itemType;
  const disabledSaveMod = disabledModuleForType(access, itemType, SAVE_TYPE_MODULES);
  if (disabledSaveMod) {
    return textResult(`The "${disabledSaveMod}" module is disabled for this agent.`, true);
  }
  const reach = catalogProfile(access);
  const action = typeof args?.action === 'string' && args.action.trim()
    ? args.action.trim().toLowerCase()
    : 'save';
  const rawSent = args?.data && typeof args.data === 'object' && !Array.isArray(args.data) ? args.data : {};
  // An id inside data names the Connection as well as one beside it: a save with it changes that Connection,
  // and never starts a new one (with a sign-in check at its address) that then clashes with the saved id.
  const dataId = type === 'connection' && typeof rawSent.id === 'string' ? rawSent.id.trim() : '';
  if (type === 'connection' && typeof args?.id === 'string' && args.id.trim() && dataId && dataId !== args.id.trim()) {
    return textResult(`id ${JSON.stringify(args.id.trim())} and data.id ${JSON.stringify(dataId)} name different connections. Send one id.`, true);
  }
  const id = typeof args?.id === 'string' && args.id.trim() ? args.id.trim() : dataId;
  const sent = dataId ? (({ id: _dataId, ...rest }) => rest)(rawSent) : rawSent;
  // An agent reads "projects". Connections, Skills, memories and Vault items store it as "profiles".
  const { projects: sentProjects, ...sentRest } = sent;
  const data = sentProjects !== undefined && sent.profiles === undefined && STORED_AS_PROFILES.has(type)
    ? { ...sentRest, profiles: sentProjects }
    : sent;
  const approvalId = typeof args?.approvalId === 'string' ? args.approvalId.trim() : '';
  const waitForApproval = args?.waitForApproval ?? false;
  const approvalWaitDurationMs = resolveApprovalWaitMs({
    waitForApproval,
    waitForApprovalSeconds: args?.waitForApprovalSeconds,
    optionsApprovalWaitMs: approvalWaitOverrideMs,
  });
  const rawApproval =
    typeof args?.approval === 'string'
      ? args.approval.trim().toLowerCase()
      : typeof data?.approval === 'string'
        ? data.approval.trim().toLowerCase()
        : undefined;
  const approvalOverride =
    rawApproval !== undefined && APPROVAL_MODE_SET.has(rawApproval) ? rawApproval : undefined;

  // Adding something new is the one change that an agent without the right may ask the owner for.
  const askToAdd = (type === 'connection' || type === 'skill') && action === 'save' && canAskToAdd(access);
  const onlyNew = () => refusalResult(
    `This agent can add a new ${type}, but it is not allowed to change one that is in Loop. Turn on "It can change your Loop" for ${access.agent?.name || 'it'} on the Agents page of Loop.${allowAgentHint(access)}`,
    manageRefusalMeta(access),
  );
  const askOwnerToAdd = ({ name, detail, fingerprintArgs, sink }) => enforceApproval({
    approvalQueue,
    evalRes: {
      decision: 'always_ask',
      reason: `${access.agent.name || 'This agent'} cannot change your Loop by itself.`,
      source: 'agent:add',
    },
    kind: 'save',
    target: `${type}:add`,
    title: `${access.agent.name || 'An agent'} wants to add ${name}`,
    detail: { type, action: 'add', [type]: name, ...detail },
    fingerprint: approvalFingerprint({ kind: 'save', target: `${type}:add`, args: fingerprintArgs, ...(sink ? { sink } : {}) }),
    approvalId,
    waitMs: approvalWaitDurationMs,
    waitForApproval,
    signal,
    callToolName,
    access,
    record,
  });
  // Home shows at once what an agent added.
  const tellAdded = (item) => {
    if (access.agent) broadcast?.('added', { kind: type, id: item.id, name: safeLabel(item.name || item.id), agent: safeLabel(access.agent.name || 'An agent', 60) });
  };

  // Memory is written with the Memory access of the agent ('read_write'), never with canManage (saveMemory checks).
  if (type === 'memory') {
    if (access.memoryAccess !== 'none' && access.memoryEnabled === false) {
      record?.({ method: 'memory/write-denied', target: type, ok: false, error: 'memory_disabled' });
      return textResult('Loop Memory is off for this agent. Its connections and skills still work.', true);
    }
    if (!canWriteMemory(access)) {
      record?.({ method: 'memory/write-denied', target: type, ok: false, error: 'memory_write_denied' });
      return textResult(
        `This agent does not have permission to write Loop Memory. Let ${access.agent?.name || 'it'} save notes on the Agents page of Loop.${allowAgentHint(access)}`,
        true,
      );
    }
  } else if (type === 'agent') {
    const imessageExempt = Boolean(
      access.agent?.kind === 'imessage'
      && access.accessSetRecord?.kind !== 'read_only'
      && access.memoryAccess !== 'read'
      && access.memoryAccess !== 'none',
    );
    // The Memory switch checks its own caller and target (switchOwnMemory).
    if (action !== 'memory' && !access.canManage && !imessageExempt) {
      const verb = action === 'save'
        ? 'create child agents'
        : action === 'delete'
          ? 'delete child agents'
          : 'create agent connect invites';
      return refusalResult(
        `This agent is not allowed to ${verb}. Turn on "It can change your Loop" for ${access.agent?.name || 'it'} on the Agents page of Loop.${allowAgentHint(access)}`,
        manageRefusalMeta(access),
      );
    }
  } else if (action === 'capture' && VAULT_TYPE_SET.has(type) && !Object.hasOwn(data, 'value') && mayRequestCredential(access)) {
    // Non-managing non-guest agents with Vault access may open a one-time capture form (never direct value write).
  } else if (!access.canManage && !askToAdd) {
    return refusalResult(
      `This agent is not allowed to change Loop items. Turn on "It can change your Loop" for ${access.agent?.name || 'it'} on the Agents page of Loop.${allowAgentHint(access)}`,
      manageRefusalMeta(access),
    );
  }

  if (type === 'invite') {
    if (enforceWriteRegistry) {
      return textResult(`Invalid type "invite" for loop__write. ${handoffHintForWriteAction('invite', action)}`, true);
    }
    return saveLoopInvite({ data, action, access, inviteStore, hasPlan, workspaceId, record });
  }
  if (type === 'person') {
    const peopleUrl = ownerPagesFor(access)?.people || null;
    return refusalResult(
      `Only the owner can share their accounts with another person in Settings → People${peopleUrl ? `: ${peopleUrl}` : ''}. ` +
      'Never use agent invite for another person. To share a reusable setup without accounts, export a Profile install link (loop__inspect({ type: "profile", id })).',
      { code: 'owner_only', ...(peopleUrl ? { ownerUrl: peopleUrl } : {}) },
    );
  }

  const baseCtx = {
    store,
    vault,
    pool,
    skillStore,
    memoryStore,
    policyStore,
    approvalQueue,
    args,
    access,
    record,
    outboundPolicy,
    signal,
    onCatalogMutation,
    searchIndex,
    hasPlan,
    agentHandoffs,
    connectLinks,
    rememberToken,
    onAgentsChange,
    workspaceId,
    clipboardWriter,
    caller,
    ownSaves,
    onProjectDeleted,
    dataDir,
    onStopAgents,
    accessView,
    broadcast,
    callToolName,
    type,
    reach,
    action,
    id,
    data,
    approvalId,
    waitForApproval,
    approvalWaitDurationMs,
    approvalOverride,
    askToAdd,
    onlyNew,
    askOwnerToAdd,
    tellAdded,
  };

  const registryTool = enforceWriteRegistry ? 'loop__write' : 'loop__save';
  const validActions = actionsForWriteTool(registryTool, type, { includeSession: false });
  const allowedTypes = enforceWriteRegistry ? WRITE_PUBLIC_TYPES : SAVE_PUBLIC_TYPES;
  if (validActions.length === 0) {
    return textResult(`Invalid save type. Use ${quotedList(allowedTypes)}.`, true);
  }
  if (!validActions.includes(action)) {
    const handoffHint = enforceWriteRegistry ? handoffHintForWriteAction(type, action) : '';
    const allToolActions = actionsForWriteTool(registryTool, type);
    return textResult(
      `Invalid action "${action}" for type "${type}".${handoffHint ? ` ${handoffHint}` : ''} Use ${quotedList(allToolActions)}.`,
      true,
    );
  }

  if (action === 'capture') {
    return handleVaultCapture(baseCtx);
  }
  if (args?.ids !== undefined) {
    if (action !== 'delete' || !MANY_DELETE_TYPES.has(type)) {
      return textResult(`ids works only with action "delete" for type ${quotedList([...MANY_DELETE_TYPES])}. Use id for one item.`, true);
    }
    if (!Array.isArray(args.ids) || args.ids.length === 0 || args.ids.length > MAX_DELETE_IDS || args.ids.some((ref) => typeof ref !== 'string' || !ref.trim())) {
      return textResult(`ids must be a list of 1 to ${MAX_DELETE_IDS} item ids.`, true);
    }
    if (id) return textResult('Use id for one item, or ids for several, not both.', true);
  }

  const { deleteItems, deleteRefs, askAsForDelete } = createDeleteItems(baseCtx);
  const entityCtx = { ...baseCtx, deleteItems, deleteRefs, askAsForDelete };

  const handler = Object.hasOwn(SAVE_ENTITY_HANDLERS, type) ? SAVE_ENTITY_HANDLERS[type] : null;
  if (handler) return handler(entityCtx);

  return textResult(`Invalid save type. Use ${quotedList(SAVE_PUBLIC_TYPES)}.`, true);
}
