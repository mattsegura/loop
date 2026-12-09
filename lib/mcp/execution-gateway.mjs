// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import { generateCallId } from '../activity.mjs';
import { AgentRateLimiter } from '../agents.mjs';
import { SIGN_IN_META, callKeyOf } from '../app-sign-ins.mjs';
import { sinkDisplay, sinkKey, sinkOf, sinksEqual } from '../connection-admission.mjs';
import { connectionReadiness } from '../connection-readiness.mjs';
import { checkCredentialUse, credentialCallerOf, credentialsOfCall } from '../credential-modes.mjs';
import { detectHubParent } from '../hubs/index.mjs';
import {
  VERIFIED_ROUTE,
  finishObservation,
  startObservation,
  supportsVerification,
} from '../connector-verification.mjs';
import { buildApprovalUiSpec } from '../approval-ui.mjs';
import { isAgentsComputer, isRelayConnection, parseRelayUrl, relayAskText, relayOffText, relayOffTextOf } from '../loop-connect.mjs';
import { buildStructuredError, classifyUpstreamError, structuredErrorResult } from '../mcp-errors.mjs';
import { containsSecretValue, externalMemoryToolKind, isConfiguredExternalMemoryConnection } from '../memory.mjs';
import { containsLoopKey } from '../loop-keys.mjs';
import {
  isNamedActionId,
  namedActionToTool,
  resolveNamedAction,
  translateNamedActionCall,
} from '../named-actions.mjs';
import { approvalFingerprint, toolKindOf } from '../policies.mjs';
import { itemMatchesProfile } from '../profiles.mjs';
import {
  connectionSecretKeys,
  createRedactor,
  fillSecretRefs,
  findSecretRefs,
  hasInternalSecretRefs,
  isInternalVaultKey,
  maskSecrets,
  readSecrets,
} from '../secret-refs.mjs';
import { ACCOUNT_NONE, connectionAllowedByAccountChoice, friendAccountNeedsChoice, legacyServiceKeyOf, serviceKeyOf, toolAllowedByAccessSet } from '../services.mjs';
import { isSharedConnection } from '../shared-connection.mjs';
import { connectionMatchesAllowedSinks, sinkRequestOfCall, sinkRequestRefusal } from '../sink.mjs';
import { argBindingMatches, findSecretRefPaths, secretKindOf } from '../secret-kinds.mjs';
import { isToolEnabled } from '../store.mjs';
import { validateToolArgs } from '../tool-validation.mjs';
import { OPERATION_ID_PATTERN, completeOperation, releaseOperation, reserveOperation } from '../upstream-operations.mjs';
import { spillCallerOf } from './result-spill.mjs';
import { scopeChallengePatch, scopeStepUpResult } from './scope-step-up.mjs';
import { scopeChallengeOfError, scopeChallengeOfResult } from './tool-scopes.mjs';
import {
  applyEffectiveApprovalOverlays,
  buildApproveUrl,
  catalogProfile,
  connectionAllowedForAccess,
  isSmsSurface,
  legacyRowRulesClose,
  normalizeDashboardBase,
  resolveAccess,
  vaultFormUrl,
} from './access-control.mjs';
import { describeSecretRefs, savedKeysPhrase, secretNamesText, vaultItemDisplayName } from '../vault-labels.mjs';
import {
  APP_SIGN_IN_WAIT_MS,
  appSignInResult,
  discoveryRoute,
  ensureSignInHealth,
  isSignInRejection,
  isTokenRejected,
  mayHandOutSignIn,
  signInRequiredRunResult,
  withLinkNote,
  autoConfirmAppSignIns,
} from './sign-in.mjs';
import { APPROVAL_STATE, approvalArgumentPrefix, approvalStateOf, matchesQuery, safeLabel, textResult } from './tool-naming.mjs';
import { MAX_WAIT_S, canPageSpilledResults } from './tool-schemas.mjs';

// Row rules were removed in the revamp. A connection that still has old rules is closed to the callers that they
// could bind (lib/mcp/access-control.mjs: legacyRowRulesClose), and Loop refuses each call of such a caller here too.
// The answer of a call that runs is never changed.
async function rowRulesBefore({ conn, args, access }) {
  if (!legacyRowRulesClose(conn, access)) return { ok: true, bound: false, args };
  return {
    ok: false,
    code: 'ROW_RULES_CLOSED',
    status: 403,
    retryable: false,
    message: `The owner of this Loop closed "${conn?.name || conn?.id}" to this agent.`,
  };
}

function rowRulesAfter(_gate, result) {
  return { ok: true, result };
}

// A refusal of the old row rules as a tool answer, with its activity record.
function rowRuleResult(refusal, record, fields) {
  const callId = generateCallId();
  record({ callId, method: 'tools/call', outcome: 'blocked', ok: false, error: `row_rule:${refusal.code}${refusal.reason ? `:${refusal.reason}` : ''}`, ...fields });
  return structuredErrorResult({
    code: refusal.code,
    status: refusal.status,
    message: refusal.retryable ? refusal.message : `${refusal.message} Do not repeat unchanged.`,
    retryable: refusal.retryable,
    mayHaveWritten: false,
    phase: 'row_rule',
    reference: callId,
    ...(refusal.retryable ? { recovery: { action: 'retry', instructions: 'Loop did not send the call. Try again after a short pause.' } } : {}),
  });
}

// Unified execution, approval, Vault injection, and secret redaction gateway.
// Direct MCP calls, loop__run single & batch calls, schedules, webhooks, and lent tools
// all pass through this single policy enforcement module.

const workspaceAgentRateLimiter = new AgentRateLimiter();

export const GUARD_OWNER_ONLY = 'Only the owner can take it off Guard, on the Vault page in Loop.';

// An owner session over MCP is a model that runs with the rights of the owner (ownerSession), and it reads untrusted text
// (mail, pages). It skips the card only for its routine Memory saves: an allow list, so that a rule or a kind of save
// that is new asks the owner until it is put here. A key at a new website, a private address, a new destination, a
// local program, the Vault, agents, profiles and shares always ask (lib/connection-admission.mjs).
const OWNER_SESSION_SAVE_TYPES = new Set(['memory']);
const OWNER_SESSION_RULE_RE = /^(?:default|action:(?:save|delete|memory))$/;

export function ownerSessionMaySkipAsk({ access, evalRes, kind, target, detail } = {}) {
  if (access?.ownerSession !== true || kind !== 'save' || !evalRes || evalRes.guard === true) return false;
  if (!OWNER_SESSION_RULE_RE.test(String(evalRes.source || ''))) return false;
  if (!OWNER_SESSION_SAVE_TYPES.has(String(target || '').split(':')[0])) return false;
  const detailType = detail && typeof detail === 'object' && typeof detail.type === 'string' ? detail.type : '';
  return !detailType || OWNER_SESSION_SAVE_TYPES.has(detailType);
}

// A dialog that Loop opens in the caller's own app (MCP form elicitation) is answered by that app. Its answer counts
// as the owner's only when the app is the owner's: no agent key (the owner's own local app), the dashboard
// (elicitAnswerTrusted, set by the server), or an agent whose app the owner trusts with asks
// (hostApprovalDelegation "low_risk_ask"). Any other agent's app could answer for the owner by itself.
export function clientAnswerIsOwners(access) {
  if (!access) return false;
  if (access.elicitAnswerTrusted === true) return true;
  if (!access.agent) return true;
  return access.agent.hostApprovalDelegation === 'low_risk_ask';
}

export async function listVisibleVaultSecrets(vault, access, query = '') {
  if (access?.modules?.vault === false) return [];
  if (!vault || typeof vault.list !== 'function') return [];
  const reach = catalogProfile(access);
  const all = await vault.list({ profile: reach }).catch(() => []);
  const granted = access.agent && !access.ownerSession ? new Set(access.secrets) : null;
  const out = [];
  for (const s of all) {
    if (granted && !granted.has(s.key)) continue;
    if (!itemMatchesProfile(s, reach)) continue;
    if (query) {
      const haystack = `${s.key} ${s.type || 'api_key'} ${s.category || ''} ${s.description || ''}`;
      if (!matchesQuery(haystack, query)) continue;
    }
    out.push({
      key: s.key,
      type: s.type || 'api_key',
      ...(s.category ? { category: s.category } : {}),
      approval: s.approval || 'inherit',
      description: s.description || '',
      placeholder: `{{vault:${s.key}}}`,
      viewInLoop: access.dashboardUrl
        ? `${normalizeDashboardBase(access.dashboardUrl)}#vault?key=${encodeURIComponent(s.key)}`
        : null,
    });
  }
  return out;
}

export async function readSecretMetas(vault, keys) {
  if (!vault || typeof vault.getMeta !== 'function') return [];
  const metas = [];
  for (const key of keys) {
    const meta = await vault.getMeta(key).catch(() => null);
    if (meta) metas.push(meta);
  }
  return metas;
}

// An argument secret this short is masked only in the call that uses it: a value of a few characters
// (a year, a short code) would mangle unrelated output.
export const MIN_SHARED_MASK_CHARS = 8;

// The Vault items for tool arguments that the caller of this call can put into an argument: the items shared
// with the agent, or every such item for the owner. Their values are masked in every result, so an agent
// cannot write one to an API in one call and read it back in a later call that does not name it.
/**
 * The refusal of a call to another account of a service than the one the agent is set to: it names the account
 * the agent should use (same words as otherAccountMessage in lib/mcp-server.mjs).
 */
export async function accountChoiceRefusal(store, conn, access) {
  const label = (c) => `"${safeLabel(c.name || c.id, 60)}"${c.accountLabel ? ` (${safeLabel(c.accountLabel, 40)})` : ''}`;
  const choice = access?.accountChoice || {};
  const key = serviceKeyOf(conn);
  const legacy = legacyServiceKeyOf(conn);
  const chosenId = Object.hasOwn(choice, key) ? choice[key] : legacy && Object.hasOwn(choice, legacy) ? choice[legacy] : null;
  const chosen = chosenId && store && typeof store.get === 'function' ? await store.get(chosenId).catch(() => null) : null;
  const usable = chosen && chosen.id !== conn.id && connectionAllowedForAccess(chosen, access);
  if (conn?.explicitAgentsOnly === true && chosenId !== ACCOUNT_NONE && !chosen) {
    return `Stopped: ${label(conn)} (${conn.id}) is an account that a person connected through a link. An agent uses it only after the owner selects it for that agent. The owner can let this agent use ${conn.id} in the agent's settings in Loop.`;
  }
  if (chosenId === ACCOUNT_NONE) {
    return `Stopped: this agent may not use any account of the service of ${label(conn)} (${conn.id}). The owner can let this agent use ${conn.id} in the agent's settings in Loop.`;
  }
  const usedText = usable
    ? `This agent uses the account ${label(chosen)} (${chosen.id}) of this service; call its tools instead.`
    : 'This agent is set to another account of this service.';
  return `Stopped: ${label(conn)} (${conn.id}) is another account of the same service. ${usedText} The owner can let this agent use ${conn.id} in the agent's settings in Loop.`;
}

export async function argSecretKeysOfCaller(vault, access, store = null) {
  if (!vault || typeof vault.list !== 'function') return [];
  const items = await vault.list().catch(() => []);
  const shared = access?.agent && !access.ownerSession
    ? new Set(Array.isArray(access.secrets) ? access.secrets : [])
    : null;
  let allConns = null;
  const keys = [];
  for (const meta of items) {
    if (!meta?.key || isInternalVaultKey(meta.key)) continue;
    if (shared && !shared.has(meta.key)) continue;
    if (meta.kind === 'connection_auth') continue;
    if (meta.kind !== 'explicit_arg_secret') {
      if (allConns === null) allConns = store && typeof store.list === 'function' ? await store.list().catch(() => []) : [];
      if (allConns.some((c) => connectionSecretKeys(c).includes(meta.key))) continue;
    }
    keys.push(meta.key);
  }
  return keys;
}

// Values that must never reach the agent for this connection/call: secrets the
// connection itself sends (config refs + OAuth tokens), any per-call injected
// argument secrets, and (`sharedArgKeys`) the argument secrets that the caller could
// have written to the service earlier. A shared value shorter than MIN_SHARED_MASK_CHARS
// is masked only when this call uses it, so short values never mangle unrelated output.
export async function secretsToMask(vault, conn, extra = new Map(), parentConn = null, { sharedArgKeys = [] } = {}) {
  const secretValues = new Set();
  const addVal = (v) => {
    if (typeof v === 'string' && v.length > 0) secretValues.add(v);
  };

  for (const v of extra.values()) addVal(v);
  if (vault && Array.isArray(sharedArgKeys) && sharedArgKeys.length > 0) {
    const sharedValues = await readSecrets(vault, sharedArgKeys.filter((k) => !extra.has?.(k)));
    for (const v of sharedValues.values()) {
      if (typeof v === 'string' && v.length >= MIN_SHARED_MASK_CHARS) addVal(v);
    }
  }

  const connsToScan = [conn, parentConn].filter(Boolean);
  for (const c of connsToScan) {
    if (c?.oauth && typeof c.oauth === 'object') {
      addVal(c.oauth.accessToken);
      addVal(c.oauth.refreshToken);
      addVal(c.oauth.clientSecret);
    }
  }

  if (!vault) return [...secretValues];

  const connKeys = new Set();
  for (const c of connsToScan) {
    for (const k of connectionSecretKeys(c)) connKeys.add(k);
  }
  for (const k of extra.keys()) connKeys.delete(k);
  if (connKeys.size > 0) {
    const connValues = await readSecrets(vault, connKeys);
    for (const v of connValues.values()) addVal(v);
  }

  const oauthKeys = new Set();
  for (const c of connsToScan) {
    if (c?.oauth && typeof c.oauth === 'object') {
      for (const k of [
        c.oauth.accessTokenVaultKey,
        c.oauth.refreshTokenVaultKey,
        c.oauth.clientSecretVaultKey,
      ]) {
        if (typeof k === 'string' && k) oauthKeys.add(k);
      }
    }
  }
  if (oauthKeys.size > 0) {
    const oauthValues = await readSecrets(vault, oauthKeys, { allowInternal: true });
    for (const v of oauthValues.values()) addVal(v);
  }

  return [...secretValues];
}

// The open Loop form that will make the Vault item `key` (loop__save capture), for this
// caller: the agent that asked for it, or the owner's own chat. Gives { label, expiresAt, formUrl? } or null.
function waitingCredentialForm(vault, access, key) {
  if (typeof vault?.pendingCaptureForm !== 'function') return null;
  let form = null;
  try {
    form = vault.pendingCaptureForm(key);
  } catch {
    return null;
  }
  if (!form) return null;
  const ownAgent = Boolean(access?.agent?.id) && !access.ownerSession;
  if (ownAgent && form.agentId !== access.agent.id) return null;
  return {
    label: form.label,
    expiresAt: form.expiresAt,
    ...(form.formId ? { formUrl: vaultFormUrl(access.dashboardUrl, form.formId) } : {}),
  };
}

/**
 * The check of the {{vault:KEY}} references in the arguments of one call, for both paths of a call (callUpstreamTool
 * and runUpstreamWithPolicy): each item is shared with this caller, and it is in the Vault. Gives null, or the error
 * result. Its text names the items as the Vault page does ("Boat.dev API key"); the keys stay in details.keys. A key
 * of a form that the user did not fill in yet gives the link to the form again.
 */
export async function refuseArgSecretRefs({ vault, access, refs, record, target }) {
  const hasMeta = vault && typeof vault.getMeta === 'function';
  const notShared = [];
  const missing = [];
  const waiting = [];
  for (const key of refs) {
    const meta = hasMeta ? await vault.getMeta(key).catch(() => null) : null;
    if (hasMeta && !meta) {
      const form = waitingCredentialForm(vault, access, key);
      if (form) {
        waiting.push({ key, ...form });
        continue;
      }
    }
    if (access.agent && !access.ownerSession && !access.secrets.includes(key)) {
      notShared.push(key);
      continue;
    }
    if (hasMeta) {
      if (catalogProfile(access) !== 'all') {
        if (!meta || !itemMatchesProfile(meta, catalogProfile(access))) notShared.push(key);
      } else if (!meta) {
        missing.push(key);
      }
    }
  }
  if (waiting.length > 0) {
    record?.({ method: 'secret/use', target: `${waiting.map((w) => w.key).join(', ')} → ${target}`, ok: false, error: 'form waiting' });
    const names = secretNamesText(waiting.map((w) => w.label || 'a saved key'));
    const links = [...new Set(waiting.map((w) => w.formUrl).filter(Boolean))];
    const message =
      `The user has not filled in the Loop form for ${names} yet, so this call did not run. ` +
      (links.length > 0
        ? `Give the user the link to the form again (formUrl), and ask them to type the credential there, not in chat.`
        : `Ask the user to open the link of the Loop form that you gave them, and to type the credential there, not in chat.`) +
      ' Call again with the same arguments when the user says it is saved.';
    return structuredErrorResult({
      code: 'VAULT_FORM_WAITING',
      status: 409,
      message,
      retryable: true,
      phase: 'secrets',
      recovery: { action: 'ask_user', instructions: 'Share formUrl once, then call again after the user saved the credential.' },
      details: {
        keys: waiting.map((w) => w.key),
        items: waiting.map(({ key, label, expiresAt }) => ({ key, label, expiresAt })),
        ...(links.length === 1 ? { formUrl: links[0] } : links.length > 1 ? { formUrls: links } : {}),
      },
    });
  }
  if (notShared.length > 0) {
    record?.({ method: 'secret/use', target: `${notShared.join(', ')} → ${target}`, ok: false, error: 'not shared' });
    const items = await describeSecretRefs(vault, notShared);
    return structuredErrorResult({
      code: 'SECRET_NOT_SHARED',
      status: 403,
      message: `${savedKeysPhrase(items)} ${items.length === 1 ? 'has' : 'have'} not been shared with this agent. The Loop owner can share ${items.length === 1 ? 'it' : 'them'} in the Agents section on Loop Home.`,
      phase: 'secrets',
      details: { keys: notShared, items: items.map(({ key, label }) => ({ key, label })) },
    });
  }
  if (missing.length > 0) return missingSecretsResult({ keys: missing, record, target });
  return null;
}

// Keys that are not in the Vault: the agent wrote the key, so the text names it as the agent wrote it.
function missingSecretsResult({ keys, record, target }) {
  record?.({ method: 'secret/use', target: `${keys.join(', ')} → ${target}`, ok: false, error: 'missing' });
  return structuredErrorResult({
    code: 'SECRET_MISSING',
    status: 404,
    message: `These secrets are not in the Loop Vault: ${keys.join(', ')}. Use a key that loop__search({ type: "vault" }) shows, or give the user a one-time Vault form with loop__save({ type: "api_key", action: "capture", id: "<service name>" }).`,
    phase: 'secrets',
    details: { keys },
  });
}

// A tool on a paired computer that is offline (lib/loop-connect.mjs refused it before it sent anything): the answer
// names the computer, and a Cloud copy of the same Connection that this caller can run now, if there is one.
const COMPUTER_OFFLINE_RE = /^Device "([^"]{1,80})" is currently offline\./;

async function offlineComputerResult({ conn, toolName, computer, store, access, reference }) {
  const localId = parseRelayUrl(conn.url)?.connId || '';
  const fold = (v) => String(v || '').toLowerCase().replace(/[^a-z0-9]+/g, '');
  const all = store && typeof store.list === 'function' ? await store.list().catch(() => []) : [];
  const copy = (Array.isArray(all) ? all : []).find((c) => c?.id !== conn.id && c.enabled !== false && !isRelayConnection(c)
    && (c.id === localId || (fold(c.name) && fold(c.name) === fold(conn.name)))
    && connectionAllowedForAccess(c, access)
    && (Array.isArray(c.tools) ? c.tools : []).some((t) => t?.name === toolName));
  const name = conn.name || conn.id;
  const nextStep = copy
    ? `A Cloud copy runs now: call loop__run({ tool: "${copy.id}__${toolName}" }) with the same arguments. Or ask the user to open Loop on "${computer}".`
    : `Tell the user to open or start Loop on "${computer}", then call again. "${name}" has no Cloud copy.`;
  const payload = {
    ...buildStructuredError({
      code: 'COMPUTER_OFFLINE',
      status: 503,
      message: `"${name}" runs on the computer "${computer}", which is offline, so "${toolName}" did not run.`,
      retryable: true,
      mayHaveWritten: false,
      phase: 'preflight',
      reference,
      recovery: { action: copy ? 'use_other_tool' : 'ask_user', instructions: nextStep },
      details: { computer, connectionId: conn.id, ...(copy ? { cloudCopy: { connectionId: copy.id, tool: `${copy.id}__${toolName}` } } : {}) },
    }),
    nextStep,
  };
  return { content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }], structuredContent: payload, isError: true };
}

// Set on a check-only answer of enforceApproval (`probe`): { id, status } of the approval of that call.
export const APPROVAL_PROBE = Symbol('approval probe');

// A check-only answer: the approval of this call (status "approved", ...), or no approval needed ("ready").
// Nothing ran and no approval was used up.
export function approvalCheckedAnswer(id, status) {
  const answer = textResult({ status: 'approval_checked', ...(id ? { approvalId: id } : {}), approvalStatus: status });
  Object.defineProperty(answer, APPROVAL_PROBE, { value: { id: id || null, status } });
  return answer;
}

const APPROVAL_WAIT_DEFAULT_S = 45;
const APPROVAL_WAIT_MAX_S = MAX_WAIT_S;
const APPROVAL_WAIT_MAX_MS = APPROVAL_WAIT_MAX_S * 1000;

export function resolveApprovalWaitMs({
  waitForApproval = false,
  waitForApprovalSeconds = undefined,
  optionsApprovalWaitMs = undefined,
} = {}) {
  const envMaxMs = Number(process.env.LOOP_APPROVAL_WAIT_MAX_MS);
  const maxMs =
    Number.isFinite(envMaxMs) && envMaxMs > 0
      ? Math.min(envMaxMs, APPROVAL_WAIT_MAX_MS)
      : APPROVAL_WAIT_MAX_MS;

  if (typeof waitForApproval === 'number') {
    if (!Number.isFinite(waitForApproval) || waitForApproval <= 0) return 0;
    return Math.min(waitForApproval * 1000, maxMs);
  }

  if (waitForApproval !== true) return 0;

  if (waitForApprovalSeconds !== undefined && waitForApprovalSeconds !== null) {
    const sec = Number(waitForApprovalSeconds);
    if (Number.isFinite(sec) && sec > 0) {
      return Math.min(sec * 1000, maxMs);
    }
  }

  if (
    typeof optionsApprovalWaitMs === 'number' &&
    Number.isFinite(optionsApprovalWaitMs) &&
    optionsApprovalWaitMs > 0
  ) {
    return Math.min(optionsApprovalWaitMs, maxMs);
  }

  const envWaitMs = Number(process.env.LOOP_APPROVAL_WAIT_MS);
  if (Number.isFinite(envWaitMs) && envWaitMs > 0) {
    return Math.min(envWaitMs, maxMs);
  }

  return Math.min(APPROVAL_WAIT_DEFAULT_S * 1000, maxMs);
}

// The rules for Vault items in tool arguments (G2-14, and the kinds of lib/secret-kinds.mjs):
// 1) A connection credential (kind connection_auth, or no kind and a Connection uses it) never goes
//    into a tool argument: blocked.
// 2) An item with explicit allowedSinks goes only to those destinations: else blocked.
// 3) An item for tool arguments (explicit_arg_secret) that the owner bound to this destination, tool
//    and argument path, at each of its places in the arguments: allowed.
// 4) Else: unbound (the caller asks the owner for each call and shows the destination).
// Without `toolName` and `args`, no binding can match, so every allowed item is unbound.
const REST_TOOLS = new Set(['rest_read', 'rest_write', 'rest_delete']);

// The HTTP request of a call of a REST tool, for an argument binding: one tool name covers every endpoint of
// the site, so a binding names the method and the path too (lib/secret-kinds.mjs). null for other tools.
export function restRequestOfCall(conn, toolName, args) {
  if (conn?.transport !== 'rest' || !REST_TOOLS.has(toolName)) return null;
  const a = args && typeof args === 'object' ? args : {};
  const method = toolName === 'rest_delete'
    ? 'DELETE'
    : String(a.method || (toolName === 'rest_read' ? 'GET' : '')).trim().toUpperCase();
  return { method, path: typeof a.path === 'string' ? a.path : '' };
}

export async function checkArgSecretDestinations({ argRefs, conn, store, vault, toolName = null, args = null }) {
  if (!Array.isArray(argRefs) || argRefs.length === 0) {
    return { blocked: null, unboundKeys: [] };
  }
  const allConns =
    store && typeof store.list === 'function' ? await store.list().catch(() => []) : [];
  const places = args && typeof args === 'object' ? findSecretRefPaths(args) : [];
  const destination = sinkKey(conn);
  const unboundKeys = [];
  for (const key of argRefs) {
    const meta =
      vault && typeof vault.getMeta === 'function'
        ? await vault.getMeta(key).catch(() => null)
        : null;
    const usedByConnection = allConns.some((c) => connectionSecretKeys(c).includes(key));
    if (secretKindOf(meta, usedByConnection) === 'connection_auth') {
      return {
        blocked: {
          key,
          code: 'connection_credential',
          error: `${savedKeysPhrase([vaultItemDisplayName(meta, key)])} is a connection credential. Loop uses it only in the settings of its Connection, never in a tool argument. The owner can mark an item for tool arguments in the Vault.`,
        },
        unboundKeys: [],
      };
    }
    const explicitAllowed = Array.isArray(meta?.allowedSinks) ? meta.allowedSinks : [];
    if (explicitAllowed.length > 0 && !connectionMatchesAllowedSinks(conn, explicitAllowed)) {
      return {
        blocked: {
          key,
          code: 'sink_mismatch',
          error: `${savedKeysPhrase([vaultItemDisplayName(meta, key)])} is bound to another destination and cannot be sent to "${conn.name}" (${sinkDisplay(conn)}).`,
        },
        unboundKeys: [],
      };
    }
    // The binding can also limit the HTTP methods and the paths (allowedMethods, allowedPathPrefixes).
    const requestRefusal = explicitAllowed.length > 0
      ? sinkRequestRefusal(conn, explicitAllowed, sinkRequestOfCall(conn, toolName, args))
      : null;
    if (requestRefusal) {
      return {
        blocked: {
          key,
          code: 'sink_mismatch',
          dimension: requestRefusal.dimension,
          error: `${savedKeysPhrase([vaultItemDisplayName(meta, key)])} ${requestRefusal.reason}, so it cannot be sent to "${conn.name}" (${sinkDisplay(conn)}) with this call.`,
        },
        unboundKeys: [],
      };
    }
    const mine = places.filter((place) => place.key === key);
    const request = restRequestOfCall(conn, toolName, args);
    const bound = Boolean(toolName) && Boolean(destination) && mine.length > 0 &&
      mine.every((place) => argBindingMatches(meta?.argBindings, { sink: destination, tool: toolName, path: place.path, request }));
    if (!bound) unboundKeys.push(key);
  }
  return { blocked: null, unboundKeys };
}

export async function enforceApproval({
  approvalQueue,
  evalRes,
  kind,
  target,
  title,
  detail,
  fingerprint,
  approvalId,
  waitMs = 0,
  waitForApproval = false,
  waitMode = 'sync',
  signal = null,
  directCall = false,
  approvalPrefix = '_',
  callToolName = 'loop__run',
  projects = null,
  onResolution = null,
  // Check only (a batch collects its approvals first): ask the owner if needed, but never wait, prompt
  // the client app, or use up a yes. The caller runs nothing.
  probe = false,
  access,
  record,
}) {
  if (!evalRes || evalRes.decision !== 'always_ask') return null;
  // An owner session over MCP is a model with the rights of the owner: only its routine Memory saves skip the card.
  if (ownerSessionMaySkipAsk({ access, evalRes, kind, target, detail })) {
    record?.({ method: 'approval/owner-session', target, ok: true });
    return null;
  }

  let cleanApprovalId = typeof approvalId === 'string' ? approvalId.trim() : '';
  const agentId = access.agent?.id || null;
  const isAsyncWait = waitMode === 'async' || probe === true;
  const effectiveWaitMs = isAsyncWait
    ? 0
    : typeof waitMs === 'number' && Number.isFinite(waitMs) && waitMs > 0
      ? waitMs
      : resolveApprovalWaitMs({ waitForApproval });
  const enrichedDetail =
    detail && typeof detail === 'object' && !Array.isArray(detail) && evalRes?.source && !detail.rule
      ? { ...detail, rule: evalRes.source }
      : detail;
  const destination =
    enrichedDetail && typeof enrichedDetail === 'object' && typeof enrichedDetail.destination === 'string'
      ? enrichedDetail.destination
      : null;
  // Guard: only the owner's yes on the Loop page counts (the queue refuses every other one).
  const guard = evalRes.guard === true;

  function pendingCountForCaller() {
    if (typeof approvalQueue.listPending !== 'function') return 0;
    const all = approvalQueue.listPending();
    return agentId ? all.filter((item) => item.agentId === agentId).length : all.length;
  }

  function approvalResponse(id, code, reason, extra = {}) {
    const idKey = directCall ? approvalPrefix + 'approvalId' : 'approvalId';
    const waitKey = directCall ? approvalPrefix + 'waitForApproval' : 'waitForApproval';
    const pending = code === 'pending';
    const typed = approvalStateOf(code);
    const openPending = pending ? pendingCountForCaller() : 0;
    // When more than 2 approvals are waiting, give one link to the queue instead of spamming links.
    const batchQueueLink = pending && openPending > 2;
    const approveUrl = batchQueueLink ? buildApproveUrl(access) : buildApproveUrl(access, id);
    const isSingleDelete = kind === 'save' && typeof target === 'string' && target.includes(':delete:') && !target.endsWith(':batch');
    const askAgain = `If the action is still needed, call ${callToolName} again without ${idKey} to ask the owner again.`;
    let nextStep;
    if (pending) {
      const batchDeleteTip = isSingleDelete && openPending >= 2
        ? ' Next time, pass ids: [...] in one loop__save call so multiple deletes need only one approval.'
        : '';
      const ask = guard
        ? batchQueueLink
          ? `There are ${openPending} approvals waiting in Loop (including Guard requests). Share approveUrl once so the owner can review them on one page with their Vault PIN; do not send separate links.${batchDeleteTip}`
          : 'This is on Guard. Briefly tell the owner what needs approval and share confirmUrl once. They must open it and confirm with their Vault PIN; a yes in the chat or by text does nothing.'
        : batchQueueLink
          ? `There are ${openPending} approvals waiting in Loop. Share approveUrl once so the owner can review or approve all of them on one page; do not send separate links.${batchDeleteTip}`
          : `Briefly tell the owner what needs approval and share approveUrl once.${batchDeleteTip}`;
      const retry = `${ask} Immediately call ${callToolName} again with the exact same arguments plus ${idKey}: "${id}" and ${waitKey}: true. ${idKey} is optional: the exact same call with only ${waitKey}: true finds this approval by itself. Do not ask them to reply when done.`;
      nextStep = isSmsSurface(access) && guard
        ? `${ask} If the note says Loop Text is already watching this approval, do not re-call. Otherwise: call ${callToolName} again with the exact same arguments plus ${idKey}: "${id}" and ${waitKey}: true.`
        : isSmsSurface(access)
          ? `If the note says Loop Text is already watching this approval, send one short line explaining what needs approval with approveUrl on its own line so they can tap Yes or No, and do not re-call. Never ask them to reply YES. Otherwise: ${retry}`
          : retry;
    } else if (typed.state === 'approval_denied') {
      nextStep = 'Tell the user the owner denied the request. Stop; do not retry.';
    } else if (typed.state === 'approval_retry') {
      nextStep = `Loop could not finish this step, and the approval still stands. Call ${callToolName} again with the exact same arguments plus ${idKey}: "${id}" and ${waitKey}: true.`;
    } else if (code === 'mismatch') {
      nextStep = `This approval is for other arguments. Call ${callToolName} with the exact approved arguments and ${idKey}, or omit ${idKey} to request approval for different arguments.`;
    } else if (code === 'forbidden') {
      nextStep = `This approval belongs to another agent. Do not reuse its ID. ${askAgain}`;
    } else if (code === 'guard') {
      nextStep = `This is on Guard now, so the earlier yes does not count. Do not reuse its ID. ${askAgain} The owner confirms it on the Loop page with their Vault PIN.`;
    } else if (typed.state === 'approval_used') {
      nextStep = `This approval was already used for one call. Do not reuse its ID. ${askAgain}`;
    } else {
      nextStep = `This approval is over (${code === 'not_found' ? 'Loop has no record of it' : 'it expired'}). Do not reuse its ID. ${askAgain}`;
    }
    const answer = textResult(
      {
        status: typed.status,
        state: typed.state,
        retryable: typed.retryable,
        approvalId: id,
        code,
        reason,
        ...(title ? { title } : {}),
        ...(target ? { target } : {}),
        // A link only while the owner can still decide: a request that is over has nothing to open.
        ...(pending ? { approveUrl } : {}),
        ...(destination ? { destination } : {}),
        ...(batchQueueLink ? { pendingCount: openPending } : {}),
        ...(guard && pending ? { guard: true, confirmUrl: approveUrl } : {}),
        ...extra,
        nextStep,
      },
      !pending,
    );
    Object.defineProperty(answer, APPROVAL_STATE, { value: { id, status: code } });
    return answer;
  }

  if (probe && cleanApprovalId) {
    const known = typeof approvalQueue.get === 'function' ? approvalQueue.get(cleanApprovalId) : null;
    const mine = Boolean(known && known.agentId === agentId);
    if (mine && known.status === 'pending') return approvalResponse(cleanApprovalId, 'pending', evalRes.reason);
    return approvalCheckedAnswer(cleanApprovalId, mine ? known.status : 'not_found');
  }

  // The same agent repeats the exact call (same fingerprint: agent, arguments and destination) without an
  // approval id: it gets the yes that the owner gave to that call. An open question is found by create().
  let attached = false;
  if (!cleanApprovalId && fingerprint && typeof approvalQueue.findActive === 'function') {
    const existing = approvalQueue.findActive({ agentId, fingerprint });
    if (existing?.status === 'approved') {
      if (probe) return approvalCheckedAnswer(existing.id, 'approved');
      cleanApprovalId = existing.id;
      attached = true;
    }
  }

  if (cleanApprovalId) {
    if (effectiveWaitMs > 0 && typeof approvalQueue.waitForDecision === 'function') {
      const startedWait = Date.now();
      const waitRes = await approvalQueue.waitForDecision(cleanApprovalId, {
        agentId,
        timeoutMs: effectiveWaitMs,
        signal,
      });
      const waitedMs = Date.now() - startedWait;
      if (waitRes.status === 'denied') {
        record({
          method: 'approval/consume',
          target: `${target} (${cleanApprovalId})`,
          ok: false,
          error: 'denied',
        });
        return approvalResponse(cleanApprovalId, 'denied', 'Approval request was denied.', { error: 'Approval request was denied.' });
      }
      if (waitRes.status === 'pending') {
        record({
          method: 'approval/wait',
          target: `${target} (${cleanApprovalId})`,
          ok: false,
          error: waitRes.aborted ? 'aborted' : waitRes.closed ? 'closed' : 'timeout',
        });
        return approvalResponse(cleanApprovalId, 'pending', evalRes.reason, {
          stillPending: true,
          waitedMs,
          waitedSeconds: Math.round(effectiveWaitMs / 1000),
          timedOut: Boolean(waitRes.timedOut),
          ...(waitRes.aborted ? { aborted: true } : {}),
          ...(waitRes.closed ? { closed: true } : {}),
        });
      }
    }

    const consumed = approvalQueue.consume(cleanApprovalId, fingerprint, { agentId, guard });
    if (consumed.ok) {
      if (typeof onResolution === 'function') onResolution(consumed.resolution || null);
      record({ method: 'approval/consume', target: `${target} (${cleanApprovalId})`, ok: true });
      return null;
    }
    record({
      method: 'approval/consume',
      target: `${target} (${cleanApprovalId})`,
      ok: false,
      error: consumed.status,
    });
    // A yes that Loop found by itself and cannot use (for example, the rule went onto Guard after it):
    // ask the owner again, as a call with no approval id does.
    if (!attached) {
      return approvalResponse(cleanApprovalId, consumed.status, consumed.error, { error: consumed.error });
    }
    cleanApprovalId = '';
  }

  const uiSpec = buildApprovalUiSpec({
    kind,
    target,
    title,
    reason: evalRes.reason,
    detail: enrichedDetail,
    agentName: access.agent?.name || 'Unauthenticated client',
    evalRes,
    projects: Array.isArray(projects) ? projects : [],
    canGrantManage: access.canManage === true,
    confirmUrl: guard ? buildApproveUrl(access) : '',
  });

  let apr;
  const agentApprovalTtlMs =
    Number.isInteger(access.agent?.approvalTtlSeconds) && access.agent.approvalTtlSeconds > 0
      ? access.agent.approvalTtlSeconds * 1000
      : null;
  try {
    apr = approvalQueue.create({
      kind,
      target,
      title,
      detail: enrichedDetail,
      reason: evalRes.reason,
      agentId,
      agentName: access.agent?.name || 'Unauthenticated client',
      fingerprint,
      uiSpec,
      guard,
      ...(agentApprovalTtlMs ? { ttlMs: agentApprovalTtlMs } : {}),
      ...(access.maxQuestions ? { maxPending: access.maxQuestions } : {}),
    });
  } catch (err) {
    const message = String(err?.message || 'Could not create approval request.');
    record({ method: 'approval/request', target, ok: false, error: message.slice(0, 200) });
    return textResult(message, true);
  }
  record({ method: 'approval/request', target: `${target} (${apr.id})`, ok: true });

  if (isAsyncWait) {
    return approvalResponse(apr.id, 'pending', evalRes.reason, {
      waitMode: 'async',
      ...(apr.expiresAt ? { expiresAt: apr.expiresAt } : {}),
    });
  }

  // The whole wait of this call (the dialog in the agent's app and the wait on the queue) fits in one budget.
  const askStartedAt = Date.now();
  const waitLeftMs = () => (effectiveWaitMs > 0 ? Math.max(0, effectiveWaitMs - (Date.now() - askStartedAt)) : 0);

  // Interactive terminal / IDE option & field selection via MCP Elicitation (2025-06-18 / 2025-11-25).
  if (typeof access?.elicitApproval === 'function' && !isSmsSurface(access)) {
    // A form in the agent's own app counts as the owner's answer only when the owner trusts that app (see
    // clientAnswerIsOwners). Any other app gets the Loop page (URL mode) or no dialog: the yes comes from the page.
    const clientAnswerCounts = clientAnswerIsOwners(access);
    // One dialog never waits longer than MAX_WAIT_S seconds, nor longer than the budget of this call.
    const elicitTimeoutMs = Math.min(APPROVAL_WAIT_MAX_MS, effectiveWaitMs > 0 ? effectiveWaitMs : APPROVAL_WAIT_MAX_MS);
    const raceAc = new AbortController();
    const onParentAbort = () => raceAc.abort();
    if (signal) {
      if (signal.aborted) raceAc.abort();
      else signal.addEventListener('abort', onParentAbort, { once: true });
    }
    try {
      const elicitStartedAt = Date.now();
      const rawMinHumanMs = process.env.LOOP_ELICIT_MIN_HUMAN_MS;
      const inTestRunner = Boolean(process.env.NODE_TEST_CONTEXT) || process.execArgv.some((a) => a === '--test' || a.startsWith('--test-'));
      const minHumanMs =
        rawMinHumanMs !== undefined && rawMinHumanMs !== '' && Number.isFinite(Number(rawMinHumanMs))
          ? Math.max(0, Number(rawMinHumanMs))
          : inTestRunner
            ? 0
            : 150;
      const waitPromise =
        typeof approvalQueue.waitForDecision === 'function'
          ? approvalQueue
              .waitForDecision(apr.id, { agentId, timeoutMs: elicitTimeoutMs, signal: raceAc.signal })
              .then((res) => ({ via: 'queue', res }))
          : null;
      const elicitPromise = Promise.resolve()
        .then(() =>
          access.elicitApproval({
            approval: apr,
            approveUrl: buildApproveUrl(access, apr.id),
            allowForm: clientAnswerCounts,
            timeoutMs: elicitTimeoutMs,
            signal: raceAc.signal,
          }),
        )
        .then((res) => ({ via: 'elicit', res: res || { outcome: 'fallback' } }))
        .catch(() => ({ via: 'elicit', res: { outcome: 'fallback' } }));

      let winner = waitPromise ? await Promise.race([elicitPromise, waitPromise]) : await elicitPromise;

      if (winner.via === 'elicit' && winner.res?.outcome === 'url_opened' && waitPromise) {
        winner = await waitPromise;
      }

      if (winner.via === 'queue') {
        // The owner decided on the Loop page first: the dialog in the app ends (notifications/cancelled).
        raceAc.abort();
        const waitRes = winner.res;
        if (waitRes?.status === 'approved') {
          const consumed = approvalQueue.consume(apr.id, fingerprint, { agentId, guard });
          if (consumed.ok) {
            if (typeof onResolution === 'function') onResolution(consumed.resolution || null);
            record({ method: 'approval/consume', target: `${target} (${apr.id})`, ok: true });
            return null;
          }
          record({ method: 'approval/consume', target: `${target} (${apr.id})`, ok: false, error: consumed.status });
          return approvalResponse(apr.id, consumed.status, consumed.error, { error: consumed.error });
        }
        if (waitRes?.status === 'denied') {
          record({ method: 'approval/consume', target: `${target} (${apr.id})`, ok: false, error: 'denied' });
          return approvalResponse(apr.id, 'denied', 'Approval request was denied.', { error: 'Approval request was denied.' });
        }
      } else {
        raceAc.abort();
        const outcome = winner.res?.outcome;
        const elapsedMs = Date.now() - elicitStartedAt;
        // An "always allow" choice from the app is a yes for this one call: rules are set on the Loop page only.
        const approves = outcome === 'approve' || outcome === 'approve_always_tool' || outcome === 'approve_always_connection';
        if (approves && minHumanMs > 0 && elapsedMs < minHumanMs) {
          // A yes faster than a person can read the dialog: mark the session and keep the request open on the Loop page.
          access?.onElicitTooFast?.({ elapsedMs, minHumanMs, approvalId: apr.id, target });
          record({
            method: 'approval/elicit-too-fast',
            target: `${target} (${apr.id})`,
            ok: false,
            error: `client answered in ${elapsedMs}ms (< ${minHumanMs}ms)`,
          });
          return approvalResponse(
            apr.id,
            'pending',
            'Loop did not receive a clear confirmation in your app. Open this link to approve or deny.',
            { clientAnswer: { outcome: 'too_fast', elapsedMs, minHumanMs } },
          );
        } else if (approves && !clientAnswerCounts) {
          // An app that the owner does not trust answered for the owner: its yes does not count.
          record({ method: 'approval/elicit-untrusted', target: `${target} (${apr.id})`, ok: false, error: 'client answer is not the owner\'s' });
        } else if (approves) {
          const resolution = winner.res
            ? {
                ...(winner.res.optionId ? { optionId: winner.res.optionId } : {}),
                ...(winner.res.values && Object.keys(winner.res.values).length > 0 ? { values: winner.res.values } : {}),
              }
            : null;
          const decided = approvalQueue.approve(apr.id, resolution);
          if (decided.ok) {
            record({
              agentId: null,
              agentName: 'Owner (client app)',
              method: 'approval/approve',
              target: `${target} (${apr.id})`,
              ok: true,
            });
          }
          const consumed = approvalQueue.consume(apr.id, fingerprint, { agentId, guard });
          if (consumed.ok) {
            if (typeof onResolution === 'function') onResolution(consumed.resolution || null);
            record({ method: 'approval/consume', target: `${target} (${apr.id})`, ok: true });
            return null;
          }
          record({ method: 'approval/consume', target: `${target} (${apr.id})`, ok: false, error: consumed.status });
          return approvalResponse(apr.id, consumed.status, consumed.error, { error: consumed.error });
        } else if (outcome === 'deny') {
          const decided = approvalQueue.deny(apr.id, winner.res?.optionId ? { optionId: winner.res.optionId } : null);
          if (decided.ok) {
            record({
              agentId: null,
              agentName: 'Owner (client app)',
              method: 'approval/deny',
              target: `${target} (${apr.id})`,
              ok: true,
            });
          }
          record({ method: 'approval/consume', target: `${target} (${apr.id})`, ok: false, error: 'denied' });
          return approvalResponse(apr.id, 'denied', 'Approval request was denied.', { error: 'Approval request was denied.' });
        }
        // Otherwise (the dialog was closed, timed out, or could not open): the request stays open on the Loop page.
      }
    } finally {
      raceAc.abort();
      if (signal) signal.removeEventListener('abort', onParentAbort);
    }
  }

  const queueWaitMs = waitLeftMs();
  if (queueWaitMs > 0 && typeof approvalQueue.waitForDecision === 'function') {
    const startedWait = Date.now();
    const waitRes = await approvalQueue.waitForDecision(apr.id, {
      agentId,
      timeoutMs: queueWaitMs,
      signal,
    });
    const waitedMs = Date.now() - startedWait;

    if (waitRes.status === 'approved') {
      const consumed = approvalQueue.consume(apr.id, fingerprint, { agentId, guard });
      if (consumed.ok) {
        if (typeof onResolution === 'function') onResolution(consumed.resolution || null);
        record({ method: 'approval/consume', target: `${target} (${apr.id})`, ok: true });
        return null;
      }
      record({
        method: 'approval/consume',
        target: `${target} (${apr.id})`,
        ok: false,
        error: consumed.status,
      });
      return approvalResponse(apr.id, consumed.status, consumed.error, { error: consumed.error });
    }

    if (waitRes.status === 'denied') {
      record({
        method: 'approval/consume',
        target: `${target} (${apr.id})`,
        ok: false,
        error: 'denied',
      });
      return approvalResponse(apr.id, 'denied', 'Approval request was denied.', { error: 'Approval request was denied.' });
    }

    record({
      method: 'approval/wait',
      target: `${target} (${apr.id})`,
      ok: false,
      error: waitRes.aborted
        ? 'aborted'
        : waitRes.closed
          ? 'closed'
          : waitRes.status === 'expired'
            ? 'expired'
            : 'timeout',
    });
    return approvalResponse(apr.id, waitRes.status, evalRes.reason, {
      ...(waitRes.status === 'pending' ? { stillPending: true } : {}),
      waitedMs,
      waitedSeconds: Math.round(effectiveWaitMs / 1000),
      timedOut: Boolean(waitRes.timedOut),
      ...(waitRes.aborted ? { aborted: true } : {}),
      ...(waitRes.closed ? { closed: true } : {}),
    });
  }

  return approvalResponse(apr.id, 'pending', evalRes.reason, {
    ...(apr.expiresAt ? { expiresAt: apr.expiresAt } : {}),
  });
}

/**
 * A preview of one call of a batch, before the batch runs in parallel: can it ask the owner? Gives { ask, why? }.
 * runUpstreamWithPolicy makes the decision that counts. The preview only makes loop__run send a parallel batch one call
 * at a time when a call could ask, so that a call that waits for the owner stops the calls after it, and the owner
 * gets one dialog, not one for each call. It errs on the side of "ask".
 */
export async function previewRunAsks({ policyStore, conn, toolName, args, vault, access }) {
  if (findSecretRefs(args || {}).length > 0) return { ask: true, why: 'uses a saved key' };
  const toolObj = Array.isArray(conn?.tools) ? conn.tools.find((t) => t?.name === toolName) : null;
  if (!toolObj || typeof policyStore?.evaluateRun !== 'function') return { ask: true, why: 'could need the owner\'s approval' };
  const referencedSecrets = await readSecretMetas(vault, new Set(connectionSecretKeys(conn)));
  let evalRes = await policyStore.evaluateRun({ conn, toolName, referencedSecrets, args: args || {} });
  if (evalRes?.decision === 'deny') return { ask: false };
  ({ evalRes } = applyEffectiveApprovalOverlays(evalRes, { conn, toolKind: toolKindOf(toolObj.annotations), access }));
  return evalRes?.decision === 'auto' ? { ask: false } : { ask: true, why: 'needs the owner\'s approval' };
}

/* ---------------- Upstream Execution (Policy + Vault Injection + Masking) ---------------- */

// Tagged onto redacted upstream results when callUpstreamTool skips spilling (`deferSpill: true`)
// so loop__run can extract $from refs and apply `pick` before checking the spill threshold.
export const DEFERRED_SPILL = Symbol('deferred spill');

export async function spillToolResult(masked, { pool, access, connectionId = '', toolName = '' } = {}) {
  const spiller = !access?.lentTo && canPageSpilledResults(access) ? pool?.resultSpill : null;
  if (!spiller || typeof spiller.spill !== 'function') return masked;
  return spiller.spill(masked, { caller: spillCallerOf(access), connectionId, tool: toolName });
}

function tagDeferredSpill(result, connectionId, toolName) {
  if (result && typeof result === 'object') {
    Object.defineProperty(result, DEFERRED_SPILL, { value: { connectionId, toolName }, configurable: true });
  }
  return result;
}

// What an agent reads for an account of a computer that is Off for other computers: the reason and the next
// step. The dispatcher knows the names of the two computers; without it the record gives the name.
async function relayOffTextFor(pool, conn) {
  try {
    const place = await pool?.relayDispatcher?.describeRelay?.(conn);
    if (place) return relayOffText(place);
  } catch {
    // The text from the record follows.
  }
  return relayOffTextOf(conn);
}

export async function callUpstreamTool(
  pool,
  vault,
  conn,
  toolName,
  rawArgs,
  access,
  record,
  store = null,
  signal = null,
  ownerApproved = false,
  operationId,
  verifyOnly = false,
  namedActionDispatch = null,
  { stepUpApproved = false, spill = true, deferSpill = false, onComputerOffline = null } = {},
) {
  const connId = conn.id;
  const target = `${connId}__${toolName}`;
  // Who may use the credentials of this call (lib/credential-modes.mjs). runUpstreamWithPolicy asks first; this
  // check also covers the callers that come here directly, and a mode that changed while an approval waited.
  // A Step-up credential passes only with the Guard approval of this call.
  {
    const keys = new Set([...findSecretRefs(rawArgs), ...connectionSecretKeys(conn)]);
    const use = checkCredentialUse(credentialCallerOf(access), credentialsOfCall(conn, await readSecretMetas(vault, keys)));
    if (!use.ok || (use.stepUp && !stepUpApproved)) {
      record({ method: 'tools/call', target, connectionId: connId, tool: toolName, outcome: 'blocked', ok: false, error: 'credential_not_yours' });
      return structuredErrorResult({
        code: 'CREDENTIAL_NOT_YOURS',
        status: 403,
        message: `${use.ok ? `${use.stepUp} needs the yes of the owner on the Loop web page for each use.` : use.message} Do not repeat unchanged.`,
        retryable: false,
        mayHaveWritten: false,
        phase: 'credential',
      });
    }
  }
  const started = Date.now();
  const namedAction = namedActionDispatch?.action || null;
  const dispatchToolName = namedActionDispatch?.toolName || toolName;
  const activityAccount = namedAction?.accountLabel || conn.accountLabel || '';
  const activityNamedFields = namedAction
    ? {
        actionTitle: namedAction.title,
        providerTool: dispatchToolName,
        providerOperation: namedAction.providerOperation,
        ...(namedAction.accountId ? { accountId: namedAction.accountId } : {}),
      }
    : {};

  // Row rules (lib/row-rules.mjs): a caller that they bind reaches only its own rows. runUpstreamWithPolicy checks
  // first; this check also covers the callers that come here directly and rules that changed during an approval.
  const rowGate = await rowRulesBefore({
    pool,
    store,
    conn,
    toolName: dispatchToolName,
    args: namedActionDispatch ? namedActionDispatch.arguments : rawArgs,
    access,
    signal,
  });
  if (!rowGate.ok) return rowRuleResult(rowGate, record, { target, connectionId: connId, tool: toolName, ...activityNamedFields });
  if (rowGate.bound) {
    if (namedActionDispatch) namedActionDispatch = { ...namedActionDispatch, arguments: rowGate.args };
    else rawArgs = rowGate.args;
  }

  // Resolve {{vault:KEY}} placeholders the agent put in the arguments.
  if (hasInternalSecretRefs(rawArgs)) {
    const internalRefs = findSecretRefs(rawArgs).filter(isInternalVaultKey);
    record({
      method: 'secret/use',
      target: `${internalRefs.join(', ')} → ${target}`,
      ok: false,
      error: 'internal',
    });
    return textResult('Internal Loop secrets cannot be referenced in tool arguments.', true);
  }
  const refs = findSecretRefs(rawArgs);
  let used = new Map();
  if (refs.length) {
    const refused = await refuseArgSecretRefs({ vault, access, refs, record, target });
    if (refused) return refused;
    // Defense-in-depth destination binding enforcement (G2-14).
    const destCheck = await checkArgSecretDestinations({ argRefs: refs, conn, store, vault, toolName, args: rawArgs });
    if (destCheck.blocked) {
      record({
        method: 'secret/use',
        target: `${destCheck.blocked.key} → ${target}`,
        ok: false,
        error: destCheck.blocked.code || 'sink_mismatch',
      });
      return textResult(destCheck.blocked.error, true);
    }
    used = await readSecrets(vault, refs);
    const missing = refs.filter((k) => !used.has(k));
    if (missing.length) return missingSecretsResult({ keys: missing, record, target });
    record({ method: 'secret/use', target: `${refs.join(', ')} → ${target}`, ok: true });
  }

  const baseToolArgs = namedActionDispatch
    ? (refs.length ? fillSecretRefs(namedActionDispatch.arguments, used) : namedActionDispatch.arguments)
    : (refs.length ? fillSecretRefs(rawArgs, used) : rawArgs);
  // A Loop key never goes to another service (lib/loop-keys.mjs), also when a Vault entry holds one.
  if (containsLoopKey(baseToolArgs)) {
    record({
      method: 'tools/call',
      target,
      connectionId: connId,
      tool: toolName,
      outcome: 'blocked',
      ok: false,
      error: 'loop_key',
      ...activityNamedFields,
    });
    return textResult('Stopped: the arguments hold a Loop key. A Loop key never goes to another service. Remove it and call again.', true);
  }
  // G2-17: Pass ALL resolved sent secrets (including parent hub credentials for extracted apps) into createRedactor.
  const parentConn = conn?.transport === 'hub' && conn.parentConnectionId && store && typeof store.get === 'function'
    ? await store.get(conn.parentConnectionId).catch(() => null)
    : null;

  // Enforce optional per-connection hubMaxCostUsd spend cap on both direct hub MCP calls and hub child connections.
  const ownMaxCost = Number(conn?.hubMaxCostUsd);
  const parentMaxCost = Number(parentConn?.hubMaxCostUsd);
  const effectiveMaxCostUsd =
    Number.isFinite(ownMaxCost) && ownMaxCost > 0 && Number.isFinite(parentMaxCost) && parentMaxCost > 0
      ? Math.min(ownMaxCost, parentMaxCost)
      : Number.isFinite(ownMaxCost) && ownMaxCost > 0
        ? ownMaxCost
        : Number.isFinite(parentMaxCost) && parentMaxCost > 0
          ? parentMaxCost
          : null;
  let toolArgs = baseToolArgs;
  if (effectiveMaxCostUsd !== null && baseToolArgs && typeof baseToolArgs === 'object' && !Array.isArray(baseToolArgs)) {
    const COST_ARG_KEYS = ['max_cost_usd', 'maxCostUsd', 'max_cost', 'maxCost', 'budget_usd', 'budgetUsd', 'estimated_cost_usd', 'estimatedCostUsd'];
    for (const costKey of COST_ARG_KEYS) {
      if (baseToolArgs[costKey] === undefined || baseToolArgs[costKey] === null || baseToolArgs[costKey] === '') continue;
      const requested = Number(baseToolArgs[costKey]);
      if (Number.isFinite(requested) && requested > effectiveMaxCostUsd) {
        record({
          method: 'tools/call',
          target,
          connectionId: connId,
          tool: toolName,
          outcome: 'blocked',
          ok: false,
          error: 'hub_max_cost',
          ...activityNamedFields,
        });
        return textResult(
          `Stopped: requested cost ($${requested}) exceeds connection "${conn.name || connId}" hubMaxCostUsd spend limit ($${effectiveMaxCostUsd}).`,
          true,
        );
      }
    }
    const dispatchDef = (Array.isArray(conn?.tools) ? conn.tools : []).find((t) => t?.name === dispatchToolName);
    const props = dispatchDef?.inputSchema?.properties || {};
    const schemaCostKey = ['max_cost_usd', 'maxCostUsd'].find((k) => Object.hasOwn(props, k));
    if (schemaCostKey && (baseToolArgs[schemaCostKey] === undefined || baseToolArgs[schemaCostKey] === null)) {
      toolArgs = { ...baseToolArgs, [schemaCostKey]: effectiveMaxCostUsd };
    }
  }
  const sharedArgKeys = await argSecretKeysOfCaller(vault, access, store);
  const mask = await secretsToMask(vault, conn, used, parentConn, { sharedArgKeys });
  const redactor = createRedactor(mask);
  // A large answer goes to the Files of the workspace and the agent gets a preview with a handle
  // (lib/mcp/result-spill.mjs). Only ever called with an answer that `redactor` already masked. A
  // person who borrows this Connection has no Files here, and a caller without the tool to read the
  // next part could not use the handle, so their answer stays whole.
  const spillLarge = async (masked) => {
    if (!spill || deferSpill) return masked;
    return spillToolResult(masked, { pool, access, connectionId: connId, toolName });
  };

  if (signal?.aborted) {
    const reason =
      signal.reason instanceof Error
        ? signal.reason.message || 'The operation was aborted.'
        : typeof signal.reason === 'string' && signal.reason.trim()
          ? signal.reason
          : 'The operation was aborted.';
    const message = redactor.redact(String(reason));
    record({
      method: 'tools/call',
      target,
      ok: false,
      error: message.slice(0, 200),
      ms: Date.now() - started,
    });
    return textResult(message, true);
  }

  const signIns = !isSharedConnection(conn) && pool?.signIns ? pool.signIns : null;
  const caller = access.agent?.id || 'owner';
  const callKey = signIns ? callKeyOf(connId, toolName, rawArgs) : '';
  const signInRequired = (records) => {
    record({ method: 'tools/call', target, ok: false, error: 'Sign in required.', ms: Date.now() - started });
    return appSignInResult(conn, records, access, { operationId });
  };
  const waiting = operationId === undefined ? signIns?.held(caller, callKey) : null;
  if (waiting) {
    if (!waiting.done) {
      await Promise.race([waiting.settled, new Promise((resolve) => setTimeout(resolve, APP_SIGN_IN_WAIT_MS))]);
    }
    if (!waiting.done) return signInRequired([waiting.recordOf()]);
    signIns.unhold(caller, callKey);
    if (waiting.done.error && !waiting.opened) {
      // fall through
    } else if (waiting.done.error) {
      const hidden = rowRulesAfter(rowGate, { isError: true, content: [] });
      if (!hidden.ok) return rowRuleResult(hidden, record, { target, connectionId: connId, tool: toolName });
      record({ method: 'tools/call', target, ok: false, error: 'failed after sign-in', ms: Date.now() - started });
      return textResult(redactor.redact(String(waiting.done.error?.message || 'Upstream tool call failed.')), true);
    } else if (!waiting.done.result?._meta?.[SIGN_IN_META]) {
      const answer = rowRulesAfter(rowGate, waiting.done.result || { content: [] });
      if (!answer.ok) return rowRuleResult(answer, record, { target, connectionId: connId, tool: toolName });
      const result = answer.result;
      record({ method: 'tools/call', target, ok: !result.isError, ms: Date.now() - started });
      const safe = redactor.redact(result);
      const linkRecords = signIns.noteResult({ conn, caller, toolName, callKey, args: rawArgs, result: safe });
      const linked = withLinkNote(await spillLarge(safe), conn, linkRecords);
      const confirmed = autoConfirmAppSignIns({ signIns, conn, caller, toolName, args: rawArgs, result: linked, access, record }).result;
      return deferSpill && spill ? tagDeferredSpill(confirmed, connId, toolName) : confirmed;
    }
  }

  let receipt;
  // The upstream refused the call for a permission that the sign-in lacks (`insufficient_scope`).
  // Release the operationId receipt ONLY on a proven HTTP 403 WWW-Authenticate pre-execution challenge,
  // never on a heuristic text match in a tool error result. Never persist scopeChallenge for restricted callers.
  const scopeStepUp = async (challenge) => {
    const provenPreExecution = challenge?.source === 'www-authenticate';
    if (receipt && provenPreExecution) {
      try { releaseOperation(store.dir, receipt); } catch { /* the receipt then reads "uncertain", which is safe */ }
      receipt = null;
    }
    const hidden = rowRulesAfter(rowGate, { isError: true, content: [] });
    if (!hidden.ok) return rowRuleResult(hidden, record, { target, connectionId: connId, account: activityAccount, tool: toolName, ms: Date.now() - started, ...activityNamedFields });
    const mayPersistChallenge =
      mayHandOutSignIn(access) &&
      access?.accessSetRecord?.kind !== 'read_only';
    const marked = mayPersistChallenge && store && typeof store.update === 'function'
      ? await store.update(connId, scopeChallengePatch(conn, challenge, toolName)).catch(() => null)
      : null;
    record({
      method: 'tools/call', target, connectionId: connId, account: activityAccount, tool: toolName,
      outcome: 'blocked', ok: false, error: 'insufficient_scope', ms: Date.now() - started, ...activityNamedFields,
    });
    return scopeStepUpResult(marked || conn, challenge, access, {
      operationId,
      toolName,
      operationReleased: provenPreExecution,
    });
  };
  const operationCaller = access.agent
    ? ['agent', access.agent.id]
    : access.lentTo
      ? ['person', access.lentTo]
      : ['owner'];
  const operationScope = operationId !== undefined
    ? [access?.workspaceId || 'local', operationCaller, catalogProfile(access)]
    : undefined;
  if (operationId !== undefined) {
    try {
      receipt = reserveOperation(
        store.dir,
        operationScope,
        operationId,
        [connId, toolName, sinkOf(conn), conn.url, conn.cloudConnId, conn.deviceId, rawArgs],
      );
    } catch {
      return textResult('Operation receipt store unavailable. No upstream call was sent.', true);
    }
    if (receipt.state !== 'reserved') {
      const messages = {
        completed: 'Already completed. No upstream call was sent; the original output is not retained.',
        uncertain: 'The operation is in progress or its outcome is unknown. Check upstream before attempting another write.',
        conflict: 'This operationId was already used for a different request.',
        full: 'Operation receipt limit reached. No upstream call was sent.',
      };
      return textResult({ operationStatus: receipt.state, message: messages[receipt.state] }, receipt.state !== 'completed');
    }
  }

  try {
    const abort = new AbortController();
    const stop = () => abort.abort(signal.reason);
    signal?.addEventListener('abort', stop, { once: true });
    let onAsked;
    const askedOwner = new Promise((resolve) => { onAsked = resolve; });
    let heldEntry = null;
    let askRecord = null;
    const onSignIn = ({ url, message }) => {
      const address = signIns.address(url);
      if (!address) return { action: 'cancel' };
      return new Promise((resolve) => {
        askRecord = signIns.open(conn, {
          url: address,
          message,
          callKey,
          askedBy: access.agent?.name || '',
          accept: () => {
            if (heldEntry) heldEntry.opened = true;
            resolve({ action: 'accept' });
          },
        });
        onAsked(true);
      });
    };
    const resume = signIns && !receipt ? signIns.takeResume(caller, callKey) : null;
    const callOpts = {
      ...(receipt ? { singleAttempt: true } : {}),
      ...(operationId !== undefined ? { operationId, idempotencyScope: operationScope } : {}),
      ...(signIns && !receipt && !verifyOnly ? { onSignIn } : {}),
      ...(resume ? { resume } : {}),
      profile: catalogProfile(access),
      extraSecrets: [...used.values()],
      ...(access.agent ? { agent: access.agent } : {}),
      ...(signal ? { signal: signIns ? abort.signal : signal } : {}),
      ...(ownerApproved ? { ownerApproved: true } : {}),
      // For an account on a computer: the computer checks whose key it is (lib/credential-modes.mjs).
      ...(isRelayConnection(conn) ? { caller: credentialCallerOf(access) } : {}),
    };
    const canObserve = !namedAction && supportsVerification(conn, dispatchToolName, toolArgs);
    if (verifyOnly && !canObserve) return textResult('Unsupported verification read.', true);
    let session, attempt;
    if (canObserve && pool.getClient && pool.sessions) {
      const client = await pool.getClient(connId);
      session = pool.sessions.get(connId);
      if (session?.client === client) attempt = startObservation(session, conn, access, mask, dispatchToolName);
    }
    if (verifyOnly && !attempt) return textResult('Verification unavailable.', true);
    let upstream;
    const running = pool.callTool(connId, dispatchToolName, toolArgs, callOpts);
    if (callOpts.onSignIn) {
      const waits = await Promise.race([Promise.resolve(running).then(() => false, () => false), askedOwner]);
      if (waits) {
        signal?.removeEventListener('abort', stop);
        heldEntry = signIns.hold(caller, callKey, Promise.resolve(running), () => askRecord);
        return signInRequired([askRecord]);
      }
    }
    upstream = await running;
    signal?.removeEventListener('abort', stop);
    const ask = upstream?._meta?.[SIGN_IN_META];
    if (ask) {
      const { [SIGN_IN_META]: _ask, ...meta } = upstream._meta;
      upstream = { ...upstream, _meta: meta };
      const asks = signIns && !ask.other && Array.isArray(ask.asks) ? ask.asks : [];
      const records = asks.map((one) => {
        const url = signIns.address(one.url);
        return url && signIns.open(conn, { url, message: one.message, callKey, askedBy: access.agent?.name || '' });
      });
      if (records.length && records.every(Boolean)) {
        if (ask.form === 'result' && !receipt) {
          signIns.setResume(caller, callKey, { requestState: ask.requestState, asks: asks.map((one, i) => ({ key: one.key, recordId: records[i].id })) });
        }
        if (verifyOnly) return textResult('Account and read not verified.', true);
        return signInRequired(records);
      }
      record({ method: 'tools/call', target, ok: false, error: 'unsupported question', ms: Date.now() - started });
      return textResult(
        ask.other ? `${conn.name} asks for input that Loop cannot give.` : `${conn.name} asks for a sign-in with an address that Loop does not open.`,
        true,
      );
    }
    if (upstream?._meta && Object.hasOwn(upstream._meta, VERIFIED_ROUTE)) delete upstream._meta[VERIFIED_ROUTE];
    const canStepUpScope = conn?.transport !== 'hub' && !detectHubParent(conn);
    const refusedForScope = verifyOnly || !canStepUpScope ? null : scopeChallengeOfResult(upstream);
    if (refusedForScope) return scopeStepUp(refusedForScope);
    let proof;
    if (attempt && session === pool.sessions.get(connId)) {
      const current = await store?.get(connId);
      if (connectionAllowedForAccess(current, access)) {
        const currentMask = await secretsToMask(vault, current);
        const agent = access.agent;
        if (agent?.tokenHash) {
          const latest = await store.getAgent?.(agent.id);
          if (
            !latest?.enabled ||
            ['tokenHash', 'profile', 'allowedConnections', 'toolGrants', 'accessSet', 'accountChoice', 'secrets', 'canManage', 'memoryAccess', 'approvalMode', 'hostApprovalDelegation', 'modules'].some(
              (k) => JSON.stringify(latest[k]) !== JSON.stringify(agent[k]),
            )
          ) {
            return textResult('Agent access changed during verification.', true);
          }
        }
        if (session === pool.sessions.get(connId)) proof = finishObservation(session, attempt, current, access, currentMask, redactor.redact(upstream));
      }
    }
    const route = proof && { ...discoveryRoute(conn), ...proof };
    if (verifyOnly) {
      record({ method: 'tools/call', target, ok: !!route, ms: Date.now() - started });
      return route ? { ...textResult({ route }), _meta: { [VERIFIED_ROUTE]: route } } : textResult('Account and read not verified.', true);
    }
    if (receipt && (!upstream || upstream.isError)) {
      record({ method: 'tools/call', target, ok: false, ms: Date.now() - started });
      return textResult(
        {
          operationStatus: 'uncertain',
          message: 'Upstream did not confirm success. Check upstream before attempting another write.',
          ...(upstream ? { upstream: redactor.redact(upstream) } : {}),
        },
        true,
      );
    }
    if (receipt && !completeOperation(store.dir, receipt)) throw new Error('Operation receipt expired.');
    // Row rules on the answer of a read tool: one row of the caller, or only its own rows of a short list.
    const rowAnswer = rowRulesAfter(rowGate, upstream || { content: [] });
    if (!rowAnswer.ok) {
      return rowRuleResult(rowAnswer, record, { target, connectionId: connId, account: activityAccount, tool: toolName, ms: Date.now() - started, ...activityNamedFields });
    }
    const result = rowAnswer.result;
    const okCallId = generateCallId();
    const okToolObj = namedAction
      ? namedActionToTool(namedAction)
      : (Array.isArray(conn.tools) ? conn.tools : []).find((t) => t.name === toolName);
    record({
      callId: okCallId,
      method: 'tools/call',
      target,
      connectionId: connId,
      account: activityAccount,
      tool: toolName,
      toolKind: toolKindOf(okToolObj?.annotations),
      outcome: result.isError ? 'error' : 'ok',
      ok: !result.isError,
      ms: Date.now() - started,
      ...activityNamedFields,
    });
    const safe = redactor.redact(result);
    const linkRecords = signIns?.noteResult({ conn, caller, toolName: dispatchToolName, callKey, args: toolArgs, result: safe });
    const linked = withLinkNote(await spillLarge(safe), conn, linkRecords);
    // A working call after the owner opened a reported sign-in finishes it: no extra call of the agent.
    const noted = signIns
      ? autoConfirmAppSignIns({ signIns, conn, caller, toolName: dispatchToolName, args: toolArgs, result: linked, access, record }).result
      : linked;
    const finalRes = route ? { ...noted, _meta: { ...noted._meta, [VERIFIED_ROUTE]: route } } : noted;
    return deferSpill && spill ? tagDeferredSpill(finalRes, connId, toolName) : finalRes;
  } catch (err) {
    const canStepUpScope = conn?.transport !== 'hub' && !detectHubParent(conn);
    const refusedForScope = verifyOnly || signal?.aborted || !canStepUpScope ? null : scopeChallengeOfError(err);
    if (refusedForScope) return scopeStepUp(refusedForScope);
    if (isSignInRejection(conn, err)) {
      if (receipt) {
        try { releaseOperation(store.dir, receipt); } catch { /* ignore */ }
        receipt = null;
      }
      const marked = store && typeof store.update === 'function'
        ? await store.update(connId, { authRequired: true, signInRejectedCall: true, lastError: 'Sign in required.' }).catch(() => null)
        : null;
      record({ method: 'tools/call', target, connectionId: connId, account: activityAccount, tool: toolName, ok: false, outcome: 'error', error: 'Sign in required.', ms: Date.now() - started, ...activityNamedFields });
      return signInRequiredRunResult(await ensureSignInHealth(marked || { ...conn, authRequired: true }, { store, pool, access }), access);
    }
    if (verifyOnly) {
      record({ method: 'tools/call', target, connectionId: connId, account: activityAccount, tool: toolName, ok: false, outcome: 'error', ms: Date.now() - started, ...activityNamedFields });
      return textResult('Verification read failed.', true);
    }
    const rawMessage = redactor.redact(String(err?.message || 'Upstream tool call failed.'));
    const isNetworkError =
      /^(?:fetch failed|network error|econnrefused|enotfound|etimedout|econnreset|socket hang up)/i.test(rawMessage) ||
      ['ECONNREFUSED', 'ENOTFOUND', 'ETIMEDOUT', 'ECONNRESET', 'EAI_AGAIN'].includes(err?.code) ||
      ['ECONNREFUSED', 'ENOTFOUND', 'ETIMEDOUT', 'ECONNRESET', 'EAI_AGAIN'].includes(err?.cause?.code);
    if (!isNetworkError && !signal?.aborted) {
      const hidden = rowRulesAfter(rowGate, { isError: true, content: [] });
      if (!hidden.ok) return rowRuleResult(hidden, record, { target, connectionId: connId, account: activityAccount, tool: toolName, ms: Date.now() - started, ...activityNamedFields });
    }
    const message = !isNetworkError
      ? rawMessage
      : `Could not reach "${conn.name || connId}"${conn.url ? ` (${conn.url})` : ''}: ${rawMessage}. Check that the server is running and reachable.`;
    const errCallId = generateCallId();
    const errToolObj = namedAction
      ? namedActionToTool(namedAction)
      : (Array.isArray(conn.tools) ? conn.tools : []).find((t) => t.name === toolName);
    const errKind = toolKindOf(errToolObj?.annotations);
    record({
      callId: errCallId,
      method: 'tools/call',
      target,
      connectionId: connId,
      account: activityAccount,
      tool: toolName,
      toolKind: errKind,
      outcome: 'error',
      ok: false,
      error: message.slice(0, 200),
      ms: Date.now() - started,
      ...activityNamedFields,
    });
    const offlineComputer = isRelayConnection(conn) ? COMPUTER_OFFLINE_RE.exec(rawMessage)?.[1] : null;
    if (offlineComputer) {
      // Loop refused the call before it sent it: nothing ran, so the operation id is free again.
      if (receipt) {
        try { releaseOperation(store.dir, receipt); } catch { /* the receipt then reads "uncertain", which is safe */ }
      }
      if (typeof onComputerOffline === 'function') {
        try { onComputerOffline({ deviceId: parseRelayUrl(conn.url)?.deviceId || '', computer: offlineComputer }); } catch { /* best effort */ }
      }
      return offlineComputerResult({ conn, toolName, computer: offlineComputer, store, access, reference: errCallId });
    }
    if (receipt) {
      return textResult(
        {
          operationStatus: 'uncertain',
          message: 'Outcome unknown. Check upstream before attempting another write.',
          error: message.slice(0, 400),
          reference: errCallId,
        },
        true,
      );
    }
    const classified = classifyUpstreamError(
      { ...err, name: err?.name, cause: err?.cause, message },
      { isReadOnly: errKind === 'read', reference: errCallId, network: isNetworkError },
    );
    return structuredErrorResult(classified);
  }
}

export async function runUpstreamWithPolicy({
  store = null,
  memoryStore = null,
  vault,
  pool,
  policyStore,
  approvalQueue,
  conn,
  toolName,
  rawArgs,
  operationId,
  verifyOnly = false,
  directToolName = null,
  approvalId,
  waitMs = 0,
  waitForApproval = false,
  waitMode = 'sync',
  signal = null,
  // Check only: evaluate the rules and ask the owner if needed, but run nothing (see enforceApproval).
  approvalProbe = false,
  deferSpill = false,
  access,
  record,
}) {
  const fullName = `${conn.id}__${toolName}`;
  let cleanArgs = rawArgs === undefined ? {} : rawArgs;
  const connAppSignIns = pool?.signIns ? pool.signIns.list(conn) : [];
  const namedAction = isNamedActionId(toolName)
    ? resolveNamedAction(conn, toolName, { appSignIns: connAppSignIns })
    : null;
  if (isNamedActionId(toolName) && !namedAction) {
    record({
      method: 'tools/call',
      target: fullName,
      connectionId: conn.id,
      account: conn.accountLabel || '',
      tool: toolName,
      outcome: 'blocked',
      ok: false,
      error: 'named_action_unavailable',
    });
    return textResult('This named action is not available on this connection or account.', true);
  }
  const grants = access?.agent?.toolGrants;
  if (
    grants != null &&
    (!Object.hasOwn(grants, conn.id) ||
      !Array.isArray(grants[conn.id]) ||
      !grants[conn.id].includes(toolName) ||
      (!namedAction && !conn.tools?.some((t) => t.name === toolName)))
  ) {
    record({
      method: 'tools/call',
      target: fullName,
      connectionId: conn.id,
      account: namedAction?.accountLabel || conn.accountLabel || '',
      tool: toolName,
      outcome: 'blocked',
      ok: false,
      error: 'outside_grant',
    });
    return textResult('This action is outside this connection grant.', true);
  }
  const toolObj = namedAction
    ? namedActionToTool(namedAction)
    : ((Array.isArray(conn.tools) ? conn.tools : []).find((t) => t.name === toolName) || { name: toolName });
  const resolvedToolKind = toolKindOf(toolObj?.annotations);
  const effectiveAccount = namedAction?.accountLabel || conn.accountLabel || '';
  const namedActivityFields = namedAction
    ? {
        actionTitle: namedAction.title,
        providerTool: namedAction.providerTool,
        providerOperation: namedAction.providerOperation,
        ...(namedAction.accountId ? { accountId: namedAction.accountId } : {}),
      }
    : {};

  // Per-agent (and optional per-actor) sliding-window call budget guard.
  const rateCheck = workspaceAgentRateLimiter.check(access?.agent, Date.now(), { actor: access?.actor, scope: store?.dir || '' });
  if (!rateCheck.allowed) {
    record({
      method: 'tools/call',
      target: fullName,
      connectionId: conn.id,
      account: effectiveAccount,
      tool: toolName,
      toolKind: resolvedToolKind,
      outcome: 'blocked',
      ok: false,
      error: `rate_limit:${rateCheck.limit}/min`,
      ...namedActivityFields,
    });
    return textResult(
      `Stopped: agent "${access.agent?.name || 'Agent'}" reached its rate limit (${rateCheck.limit} calls/min). Try again in ${rateCheck.retryAfterSec}s.`,
      true,
    );
  }

  // Enforce Access Set (everything / read-only / fixed custom list) and accountChoice before dispatch.
  // A friend's account (Connect Link) is refused also for an agent with no account choice at all.
  if (
    (access?.accountChoice && !connectionAllowedByAccountChoice(access.accountChoice, conn)) ||
    (access?.agent && !access.ownerSession && friendAccountNeedsChoice(conn, access.accountChoice))
  ) {
    record({
      method: 'tools/call',
      target: fullName,
      connectionId: conn.id,
      account: effectiveAccount,
      tool: toolName,
      toolKind: resolvedToolKind,
      outcome: 'blocked',
      ok: false,
      error: 'account_choice',
      ...namedActivityFields,
    });
    return textResult(await accountChoiceRefusal(store, conn, access), true);
  }
  if (access?.accessSetRecord) {
    const setCheck = toolAllowedByAccessSet(access.accessSetRecord, conn.id, toolObj, conn);
    if (!setCheck.allowed) {
      record({
        method: 'tools/call',
        target: fullName,
        connectionId: conn.id,
        account: effectiveAccount,
        tool: toolName,
        toolKind: resolvedToolKind,
        outcome: 'blocked',
        ok: false,
        error: `access_set:${access.accessSetRecord.id}`,
        ...namedActivityFields,
      });
      return textResult(setCheck.reason, true);
    }
  }

  if (verifyOnly && (operationId !== undefined || !supportsVerification(conn, toolName, cleanArgs))) {
    return textResult('Unsupported verification read.', true);
  }

  if (isSharedConnection(conn)) {
    if (operationId !== undefined) return textResult('operationId is not possible with a connection from somebody else.', true);
    if (findSecretRefs(cleanArgs).length || hasInternalSecretRefs(cleanArgs)) {
      record({ method: 'secret/use', target: fullName, ok: false, error: 'lent connection' });
      return textResult(`"${conn.name || conn.id}" comes from somebody else's Loop. Secrets of this Vault cannot be sent to it.`, true);
    }
  }

  if (operationId !== undefined && (typeof operationId !== 'string' || !new RegExp(OPERATION_ID_PATTERN).test(operationId))) {
    return textResult('Invalid operationId. Use 1 to 128 ASCII letters, digits, or . _ : - (start with a letter, digit, _ or -).', true);
  }

  // The External memory: the owner chose this Connection as the long-term memory of the workspace, so its tools
  // are Memory. A tool that changes it needs the Memory write right of the agent, and no call but a read sends
  // it a secret. The kind comes from externalMemoryToolKind, not from a pattern of memory words: that pattern
  // missed retain (Hindsight), core_memory_append (Letta) and create_note (Obsidian).
  let memoryServiceCall = false;
  if (memoryStore && typeof memoryStore.getConfig === 'function') {
    const memCfg = await memoryStore.getConfig().catch(() => null);
    memoryServiceCall = isConfiguredExternalMemoryConnection(memCfg, conn.id);
    const memKind = memoryServiceCall
      ? externalMemoryToolKind(conn, toolName, toolObj?.annotations)
      : 'read';
    if (memKind !== 'read') {
      if (memKind === 'write' && access.memoryAccess !== 'read_write') {
        record({ method: 'memory/write-denied', target: fullName, ok: false, error: 'memoryAccess' });
        return textResult(
          'This agent does not have permission to write Memory. The owner changes its Memory access in the Loop dashboard: Settings, then Agents, then the agent.',
          true,
        );
      }
      if (containsSecretValue(cleanArgs)) {
        record({ method: 'memory/secret-blocked', target: fullName, ok: false, error: 'SECRET_IN_MEMORY' });
        return textResult(
          'Blocked by Loop Secret Guard: this looks like a secret or credential. Store secrets in Loop Vault instead (type: "api_key" | "login" | "payment" | "note") and reference them with {{vault:KEY}}.',
          true,
        );
      }
    }
  }

  const preReadiness = connectionReadiness(conn, {
    tokenRejected: isTokenRejected(conn),
    personal: Boolean(access?.personal),
    localPrograms: access?.localPrograms === true,
  });
  if (preReadiness.state === 'unsupported_workspace') {
    record({
      method: 'tools/call',
      target: fullName,
      connectionId: conn.id,
      account: effectiveAccount,
      tool: toolName,
      toolKind: resolvedToolKind,
      outcome: 'blocked',
      ok: false,
      error: 'unsupported_workspace',
      ...namedActivityFields,
    });
    return structuredErrorResult({
      code: 'NOT_SUPPORTED_HERE',
      status: 400,
      message: access?.localPrograms === true
        ? `"${conn.name || conn.id}" starts a program on the computer of the owner of this Loop. Loop runs it only for a request that comes directly from that computer.`
        : `"${conn.name || conn.id}" cannot run in this Loop workspace because hosted mode does not start local command programs.`,
      retryable: false,
      mayHaveWritten: false,
      phase: 'preflight',
      recovery: {
        action: 'use_other_tool',
        instructions: preReadiness.nextStep,
      },
      details: {
        connectionId: conn.id,
        statusLabel: preReadiness.label,
        readiness: preReadiness,
      },
    });
  }

  if (conn.authRequired) {
    record({ method: 'tools/call', target: fullName, ok: false, error: 'Sign in required.' });
    const checkedConn = await ensureSignInHealth(conn, { store, pool, access });
    return signInRequiredRunResult(checkedConn, access);
  }

  // Row rules fill the locked arguments first, so that the check of the arguments sees them (lib/row-rules.mjs).
  if (!namedAction) {
    const filled = await rowRulesBefore({ pool, store, conn, toolName, args: cleanArgs, access, signal, lookups: false });
    if (!filled.ok) return rowRuleResult(filled, record, { target: fullName, connectionId: conn.id, tool: toolName });
    if (filled.bound) cleanArgs = filled.args;
  }
  let namedActionDispatch = null;
  if (namedAction) {
    const translated = translateNamedActionCall(namedAction, cleanArgs);
    if (!translated.ok) {
      record({
        method: 'tools/call',
        target: fullName,
        connectionId: conn.id,
        account: effectiveAccount,
        tool: toolName,
        toolKind: resolvedToolKind,
        outcome: 'blocked',
        ok: false,
        error: translated.error.slice(0, 200),
        ...namedActivityFields,
      });
      return textResult(translated.error, true);
    }
    const filled = await rowRulesBefore({ pool, store, conn, toolName: translated.toolName, args: translated.arguments, access, signal, lookups: false });
    if (!filled.ok) return rowRuleResult(filled, record, { target: fullName, connectionId: conn.id, tool: toolName, ...namedActivityFields });
    namedActionDispatch = {
      action: namedAction,
      toolName: translated.toolName,
      arguments: filled.bound ? filled.args : translated.arguments,
    };
  } else {
    const validationError = validateToolArgs(conn, toolName, cleanArgs);
    if (validationError) {
      record({
        method: 'tools/call',
        target: fullName,
        ok: false,
        error: validationError.error.slice(0, 200),
      });
      return textResult(validationError, true);
    }
  }

  if (hasInternalSecretRefs(cleanArgs)) {
    const internalRefs = findSecretRefs(cleanArgs).filter(isInternalVaultKey);
    record({
      method: 'secret/use',
      target: `${internalRefs.join(', ')} → ${fullName}`,
      ok: false,
      error: 'internal',
    });
    return textResult('Internal Loop secrets cannot be referenced in tool arguments.', true);
  }
  const argRefs = findSecretRefs(cleanArgs);
  let unboundSecretKeys = [];
  if (argRefs.length) {
    const refused = await refuseArgSecretRefs({ vault, access, refs: argRefs, record, target: fullName });
    if (refused) return refused;
    const destCheck = await checkArgSecretDestinations({ argRefs, conn, store, vault, toolName, args: cleanArgs });
    if (destCheck.blocked) {
      record({
        method: 'secret/use',
        target: `${destCheck.blocked.key} → ${fullName}`,
        ok: false,
        error: destCheck.blocked.code || 'sink_mismatch',
      });
      return textResult(destCheck.blocked.error, true);
    }
    unboundSecretKeys = destCheck.unboundKeys;
  }

  const allSecretKeys = new Set([...argRefs, ...connectionSecretKeys(conn)]);
  const referencedSecrets = await readSecretMetas(vault, allSecretKeys);
  // Whose credentials this call uses, and if this caller may use them (lib/credential-modes.mjs).
  const credentialUse = checkCredentialUse(credentialCallerOf(access), credentialsOfCall(conn, referencedSecrets));
  if (!credentialUse.ok) {
    const callId = generateCallId();
    record({
      callId,
      method: 'tools/call',
      target: fullName,
      connectionId: conn.id,
      tool: toolName,
      outcome: 'blocked',
      ok: false,
      error: 'credential_not_yours',
      ...namedActivityFields,
    });
    return structuredErrorResult({
      code: 'CREDENTIAL_NOT_YOURS',
      status: 403,
      message: `${credentialUse.message} Do not repeat unchanged.`,
      retryable: false,
      mayHaveWritten: false,
      phase: 'credential',
      reference: callId,
    });
  }
  // Row rules with the owner check of a row (a lookup), before the owner is asked. callUpstreamTool checks again.
  const rowCheck = await rowRulesBefore({
    pool,
    store,
    conn,
    toolName: namedActionDispatch?.toolName || toolName,
    args: namedActionDispatch ? namedActionDispatch.arguments : cleanArgs,
    access,
    signal,
  });
  if (!rowCheck.ok) return rowRuleResult(rowCheck, record, { target: fullName, connectionId: conn.id, tool: toolName, ...namedActivityFields });
  if (rowCheck.bound) {
    if (namedActionDispatch) namedActionDispatch = { ...namedActionDispatch, arguments: rowCheck.args };
    else cleanArgs = rowCheck.args;
  }
  if (isRelayConnection(conn) && !isAgentsComputer(conn) && conn.remoteAccess === 'local_only') {
    record({
      method: 'tools/call',
      target: fullName,
      ok: false,
      error: 'local_only',
    });
    return textResult(await relayOffTextFor(pool, conn), true);
  }
  const findProviderTool = (targetConn) =>
    namedActionDispatch
      ? ((Array.isArray(targetConn?.tools) ? targetConn.tools : []).find((t) => t.name === namedActionDispatch.toolName) || { name: namedActionDispatch.toolName })
      : null;
  const runEvalRank = (r) => {
    if (!r) return -1;
    if (r.decision === 'deny') return 3;
    if (r.decision === 'always_ask') return r.guard ? 2 : 1;
    return 0;
  };
  const isGenericAskSource = (src) => {
    const s = String(src || '');
    return s === 'default' || s.startsWith('toolKind:');
  };
  const strictestRunEval = (a, b) => {
    if (!a || !b) return a || b || null;
    const ra = runEvalRank(a);
    const rb = runEvalRank(b);
    if (rb !== ra) return rb > ra ? b : a;
    if (ra === 1 && isGenericAskSource(a.source) && !isGenericAskSource(b.source)) return b;
    return a;
  };
  const evaluateEffectiveRun = async (targetConn, targetSecrets) => {
    const pConn = namedAction && !targetConn.tools?.some((t) => t.name === toolName)
      ? { ...targetConn, tools: [...(Array.isArray(targetConn.tools) ? targetConn.tools : []), toolObj] }
      : targetConn;
    const actionEval = await policyStore.evaluateRun({
      conn: pConn,
      toolName,
      referencedSecrets: targetSecrets,
      args: cleanArgs,
    });
    if (!namedActionDispatch) return actionEval;
    const pTool = findProviderTool(targetConn);
    const providerEval = await policyStore.evaluateRun({
      conn: targetConn,
      toolName: namedActionDispatch.toolName,
      toolAnnotations: pTool?.annotations,
      tool: pTool,
      referencedSecrets: targetSecrets,
      args: namedActionDispatch.arguments,
    });
    return strictestRunEval(actionEval, providerEval);
  };
  const providerToolObj = findProviderTool(conn);
  const providerToolKind = providerToolObj ? toolKindOf(providerToolObj.annotations) : null;
  const toolKindRank = { read: 0, unmarked: 1, write: 2, destructive: 3 };
  const effectiveOverlayKind = providerToolKind && (toolKindRank[providerToolKind] ?? 1) > (toolKindRank[resolvedToolKind] ?? 1)
    ? providerToolKind
    : resolvedToolKind;
  let evalRes = await evaluateEffectiveRun(conn, referencedSecrets);

  if (evalRes.decision === 'deny') {
    const callId = generateCallId();
    record({
      callId,
      method: 'tools/call',
      target: fullName,
      connectionId: conn.id,
      account: effectiveAccount,
      tool: toolName,
      toolKind: resolvedToolKind,
      outcome: 'blocked',
      ok: false,
      error: evalRes.reason || 'policy_denied',
      ...namedActivityFields,
    });
    return structuredErrorResult({
      code: 'POLICY_DENIED',
      status: 403,
      message: `Stopped by policy: ${evalRes.reason || 'Call denied by argument rule.'} Do not repeat unchanged.`,
      retryable: false,
      mayHaveWritten: false,
      phase: 'policy',
      reference: callId,
    });
  }

  let remoteApproval2fa = false;
  ({ evalRes, remoteApproval2fa } = applyEffectiveApprovalOverlays(evalRes, {
    conn,
    toolKind: effectiveOverlayKind,
    access,
  }));
  // "Other computers" is Ask: the reason names the two computers, when the dispatcher knows them.
  if (evalRes.source === 'remote_access:ask_approval') {
    const place = await Promise.resolve(pool?.relayDispatcher?.describeRelay?.(conn)).catch(() => null);
    if (place) evalRes = { ...evalRes, reason: relayAskText(place) };
  }

  const generalAsk = String(evalRes.source || '').startsWith('toolKind:');
  if ((evalRes.decision !== 'always_ask' || generalAsk) && unboundSecretKeys.length > 0) {
    evalRes = {
      decision: 'always_ask',
      ...(evalRes.guard ? { guard: true } : {}),
      reason: `${savedKeysPhrase([vaultItemDisplayName(referencedSecrets.find((s) => s.key === unboundSecretKeys[0]), unboundSecretKeys[0])])} is not bound to this argument of ${toolName} on ${sinkDisplay(conn)}. The owner can bind it in the Vault.`,
      source: `unbound_secret:${unboundSecretKeys[0]}`,
    };
  }

  const canDelegateLowRiskAsk =
    access?.agent?.hostApprovalDelegation === 'low_risk_ask' &&
    evalRes.decision === 'always_ask' &&
    evalRes.guard !== true &&
    evalRes.agentAsk !== true &&
    !(access?.approvalMode === 'ask' && effectiveOverlayKind !== 'read') &&
    !remoteApproval2fa &&
    argRefs.length === 0 &&
    unboundSecretKeys.length === 0 &&
    resolvedToolKind !== 'destructive' &&
    providerToolKind !== 'destructive' &&
    referencedSecrets.every(
      (s) => s.type !== 'payment' && s.type !== 'login' && s.approval !== 'guard' && s.approval !== 'always_ask',
    ) &&
    (String(evalRes.source || '').startsWith('toolKind:') || evalRes.source === 'default');
  if (canDelegateLowRiskAsk) {
    evalRes = {
      decision: 'auto',
      reason: 'Delegated low-risk ask to host approval policy',
      source: 'host_delegation:low_risk_ask',
    };
  }

  // A Step-up credential: for each call the yes of the owner on the web page, with the Vault PIN (Guard),
  // whatever the rules, the agent's approval settings or a delegation say. A text or a link cannot give it.
  if (credentialUse.stepUp) {
    evalRes = {
      decision: 'always_ask',
      guard: true,
      reason: `${credentialUse.stepUp} needs the yes of the owner on the Loop web page for each use.`,
      source: 'credential:step_up',
    };
  }
  let stepUpApproved = false;

  if (approvalProbe && evalRes.decision !== 'always_ask') return approvalCheckedAnswer(null, 'ready');

  let verifiedConn = conn;
  if (evalRes.decision === 'always_ask') {
    const connSink = sinkOf(conn);
    const connDestination = sinkDisplay(conn);
    const fp = approvalFingerprint({
      kind: 'run',
      target: fullName,
      args: cleanArgs,
      sink: operationId === undefined ? connSink : { sink: connSink, operationId },
    });
    const argSecretValues = argRefs.length ? await readSecrets(vault, argRefs) : new Map();
    const mask = await secretsToMask(vault, conn, argSecretValues);
    const approvalAccount = effectiveAccount;
    const actionDisplay = namedAction?.title || toolName;
    const approvalTitle = approvalAccount && !actionDisplay.toLowerCase().includes(approvalAccount.toLowerCase())
      ? `Run ${conn.name} (${approvalAccount}): ${actionDisplay}`
      : `Run ${conn.name}: ${actionDisplay}`;
    const maskedDetail = maskSecrets(
      {
        connection: conn.name,
        connectionId: conn.id,
        ...(approvalAccount ? { account: approvalAccount } : {}),
        ...(namedAction
          ? {
              action: namedAction.title,
              providerTool: namedAction.providerTool,
              operation: namedAction.providerOperation,
              ...(namedAction.accountId ? { accountId: namedAction.accountId } : {}),
            }
          : {}),
        destination: connDestination,
        sink: connSink,
        tool: toolName,
        arguments: cleanArgs,
        // The owner's own description of each item, so the Guard page names it in words, not by its key.
        referencedSecrets: referencedSecrets.map((s) => ({ key: s.key, label: vaultItemDisplayName(s, s.key), type: s.type })),
        rule: evalRes.source,
      },
      mask,
    );
    const blocked = await enforceApproval({
      approvalQueue,
      evalRes,
      kind: 'run',
      target: fullName,
      title: approvalTitle,
      detail: maskedDetail,
      fingerprint: fp,
      approvalId,
      waitMs,
      waitForApproval,
      waitMode,
      signal,
      callToolName: directToolName || 'loop__run',
      directCall: Boolean(directToolName),
      approvalPrefix: directToolName ? approvalArgumentPrefix(toolObj) : '_',
      probe: approvalProbe === true,
      access,
      record,
    });
    if (blocked) return blocked;
    if (approvalProbe) return approvalCheckedAnswer(null, 'ready');
    stepUpApproved = Boolean(credentialUse.stepUp) && evalRes.guard === true;

    if (access.agent?.tokenHash && typeof store?.getAgent === 'function') {
      const current = await store.getAgent(access.agent.id);
      const grantsSnap = (agent) =>
        JSON.stringify([
          agent.tokenHash,
          agent.profile,
          agent.secrets,
          agent.allowedConnections,
          agent.toolGrants,
          agent.accessSet,
          agent.accountChoice,
          agent.canManage,
          agent.memoryAccess,
          agent.approvalMode,
          agent.hostApprovalDelegation,
          agent.modules,
        ]);
      if (!current?.enabled || grantsSnap(current) !== grantsSnap(access.agent)) {
        return textResult('Agent access changed while awaiting approval.', true);
      }
    }
    if (store && typeof store.get === 'function') {
      const latestConn = await store.get(conn.id).catch(() => null);
      const latestAllowed = namedAction
        ? Boolean(resolveNamedAction(latestConn, toolName, { appSignIns: pool?.signIns ? pool.signIns.list(latestConn) : [] }))
        : isToolEnabled(latestConn, toolName);
      if (
        !latestConn ||
        !latestConn.enabled ||
        !connectionAllowedForAccess(latestConn, access) ||
        !latestAllowed ||
        !sinksEqual(conn, latestConn)
      ) {
        record({ method: 'tools/call', target: fullName, ok: false, error: 'sink_drifted' });
        return textResult(
          `Connection "${conn.name}" changed destination or became unavailable while awaiting approval. Request cancelled for safety.`,
          true,
        );
      }
      verifiedConn = latestConn;
    }

    if (isRelayConnection(verifiedConn) && !isAgentsComputer(verifiedConn) && verifiedConn.remoteAccess === 'local_only') {
      record({ method: 'tools/call', target: fullName, ok: false, error: 'local_only' });
      return textResult(await relayOffTextFor(pool, verifiedConn), true);
    }
    if (argRefs.length > 0) {
      const latestDestCheck = await checkArgSecretDestinations({ argRefs, conn: verifiedConn, store, vault, toolName, args: cleanArgs });
      if (latestDestCheck.blocked) {
        record({
          method: 'secret/use',
          target: `${latestDestCheck.blocked.key} → ${fullName}`,
          ok: false,
          error: latestDestCheck.blocked.code || 'sink_mismatch',
        });
        return textResult(latestDestCheck.blocked.error, true);
      }
    }
    const latestSecretKeys = new Set([...argRefs, ...connectionSecretKeys(verifiedConn)]);
    const latestSecrets = await readSecretMetas(vault, latestSecretKeys);
    const latestEval = await evaluateEffectiveRun(verifiedConn, latestSecrets);
    if (latestEval.decision === 'deny') {
      const callId = generateCallId();
      record({
        callId,
        method: 'tools/call',
        target: fullName,
        connectionId: verifiedConn.id,
        account: effectiveAccount,
        tool: toolName,
        toolKind: resolvedToolKind,
        outcome: 'blocked',
        ok: false,
        error: latestEval.reason || 'policy_denied',
        ...namedActivityFields,
      });
      return structuredErrorResult({
        code: 'POLICY_DENIED',
        status: 403,
        message: `Stopped by policy: ${latestEval.reason || 'Call denied by argument rule.'} Do not repeat unchanged.`,
        retryable: false,
        mayHaveWritten: false,
        phase: 'policy',
        reference: callId,
      });
    }
    const latestProviderToolObj = findProviderTool(verifiedConn);
    const latestProviderToolKind = latestProviderToolObj ? toolKindOf(latestProviderToolObj.annotations) : providerToolKind;
    const latestOverlayKind = latestProviderToolKind && (toolKindRank[latestProviderToolKind] ?? 1) > (toolKindRank[resolvedToolKind] ?? 1)
      ? latestProviderToolKind
      : resolvedToolKind;
    const latestRequiresGuard =
      latestEval.guard === true ||
      (access?.approvalMode === 'guard' && latestOverlayKind !== 'read');
    if (latestRequiresGuard && evalRes.guard !== true) {
      record({ method: 'tools/call', target: fullName, ok: false, error: 'guard_upgraded' });
      return textResult(
        'Policy was upgraded to Guard while awaiting approval. Request cancelled for safety; retry to obtain Guard confirmation.',
        true,
      );
    }
    if (isRelayConnection(verifiedConn) && !isAgentsComputer(verifiedConn) && verifiedConn.remoteAccess === 'ask_approval') {
      remoteApproval2fa = true;
    }
  }

  const upstreamOut = await callUpstreamTool(
    pool,
    vault,
    verifiedConn,
    toolName,
    cleanArgs,
    access,
    record,
    store,
    signal,
    remoteApproval2fa || evalRes.decision === 'always_ask',
    operationId,
    verifyOnly,
    namedActionDispatch,
    {
      stepUpApproved,
      deferSpill,
      // "Could not reach" on the owner's Needs you list (lib/needs-you.mjs), for one hour.
      onComputerOffline: ({ deviceId, computer }) => {
        const agentId = access?.ownerSession ? '' : String(access?.agent?.id || '');
        if (!deviceId || !agentId || !approvalQueue?.needsYou) return;
        approvalQueue.needsYou.record('computer_offline', deviceId, agentId, { computer: String(computer || '').slice(0, 80) });
      },
    },
  );
  // A memory service that is signed out or does not answer goes on the owner's Needs you list (frame M7); the next
  // good call clears it. An error of the tool itself (for example a wrong argument) is no problem of the service.
  if (memoryServiceCall && typeof memoryStore?.noteProblem === 'function') {
    if (!upstreamOut?.isError) {
      memoryStore.noteProblem(conn.id, null);
    } else {
      const text = (Array.isArray(upstreamOut.content) ? upstreamOut.content : []).map((c) => (c?.type === 'text' ? c.text : '')).join(' ');
      if (isTokenRejected(verifiedConn) || /\b(ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENOTFOUND|fetch failed|timed? ?out|unreachable|not reachable|could not reach|sign in again|unauthori[sz]ed|401|502|503|504)\b/i.test(text)) {
        memoryStore.noteProblem(conn.id, `${conn.name || conn.id} did not answer: ${text.replace(/\s+/g, ' ').trim().slice(0, 140)}`);
      }
    }
  }
  return upstreamOut;
}

// A call of a person's agent to a connection that the owner of this Loop lends (lib/people.mjs).
export async function runLentTool({
  store,
  vault,
  pool,
  policyStore,
  approvalQueue,
  memoryStore,
  conn,
  toolName,
  args,
  person,
  approvalId = '',
  maxQuestions = 0,
  dashboardUrl = '',
  signal = null,
  record,
}) {
  const access = {
    ...resolveAccess(null, {
      agent: {
        id: `person_${person.id}`,
        name: person.name,
        profile: 'all',
        canManage: false,
        memoryAccess: 'none',
        secrets: [],
        allowedConnections: [conn.id],
        allowedSkills: [],
      },
      personal: true,
      hostedExecutor: true,
    }),
    dashboardUrl,
    maxQuestions,
    lentTo: person.id,
  };
  const result = await runUpstreamWithPolicy({
    store,
    vault,
    pool,
    policyStore,
    approvalQueue,
    memoryStore,
    conn,
    toolName,
    rawArgs: args,
    approvalId,
    waitMs: 0,
    signal,
    access,
    record,
  });
  return { result, approval: result?.[APPROVAL_STATE] || null };
}
