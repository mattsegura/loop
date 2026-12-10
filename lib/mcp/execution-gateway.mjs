// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import { factsOf, foundIn } from '../activity-facts.mjs';
import { generateCallId } from '../activity.mjs';
import { AgentRateLimiter } from '../agents.mjs';
import { SIGN_IN_META, callKeyOf, detectUpstreamAuthLinks } from '../app-sign-ins.mjs';
import { centsOf, limitedCards, overLimit, payWith } from '../card-limit.mjs';
import { sinkDisplay, sinkKey, sinkOf, sinksEqual } from '../connection-admission.mjs';
import { connectionReadiness } from '../connection-readiness.mjs';
import { isNamePending } from '../context-names.mjs';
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
import { API_HTTP_STATUS } from '../api-common.mjs';
import {
  connectionSecretKeys,
  createRedactor,
  fillSecretRefs,
  findCodeRefs,
  findMalformedSecretRefs,
  findSecretRefs,
  hasInternalSecretRefs,
  isInternalVaultKey,
  maskSecrets,
  readSecrets,
} from '../secret-refs.mjs';
import { getVaultFloorRedactor } from './redaction-boundary.mjs';
import { joinPolicyRequirements, resolveBaseRuleWithHostDelegation } from './policy-lattice.mjs';
import { buildRetryContract } from './pause-envelope.mjs';
import { ACCOUNT_NONE, connectionAllowedByAccountChoice, friendAccountNeedsChoice, legacyServiceKeyOf, serviceKeyOf, toolAllowedByAccessSet } from '../services.mjs';
import { isSharedConnection } from '../shared-connection.mjs';
import { connectionMatchesAllowedSinks, sinkRequestOfCall, sinkRequestRefusal } from '../sink.mjs';
import { argBindingMatches, argBindingsOfCall, findSecretRefPaths, secretKindOf } from '../secret-kinds.mjs';
import { isToolEnabled } from '../store.mjs';
import { validateToolArgs } from '../tool-validation.mjs';
import { OPERATION_ID_PATTERN, completeOperation, peekOperation, releaseOperation, reserveOperation } from '../upstream-operations.mjs';
import { isApiTransport } from '../transports.mjs';
import { APPROVAL_DENIED_NEXT_STEP } from './continuations.mjs';
import { spillCallerOf } from './result-spill.mjs';
import { scopeChallengePatch, scopeStepUpResult } from './scope-step-up.mjs';
import { scopeChallengeOfError, scopeChallengeOfResult } from './tool-scopes.mjs';
import {
  applyEffectiveApprovalOverlays,
  buildApproveUrl,
  catalogProfile,
  collectApprovalOverlayRequirements,
  connectionAllowedForAccess,
  isSmsSurface,
  legacyRowRulesClose,
  normalizeDashboardBase,
  resolveAccess,
  ruledAgentId,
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
import { APPROVAL_STATE, approvalArgumentPrefix, approvalStateOf, dispatchResult, matchesQuery, safeLabel, textResult } from './tool-naming.mjs';
import { MAX_WAIT_S, canPageSpilledResults } from './tool-schemas.mjs';

// Row rules were removed in the revamp. A connection that still has old rules is closed to the callers that they
// could bind (lib/mcp/access-control.mjs: legacyRowRulesClose), and Loop refuses each call of such a caller here too.
// The arguments and the answer of a call that runs are never changed.
function rowRulesBefore({ conn, access }) {
  if (!legacyRowRulesClose(conn, access)) return { ok: true };
  return {
    ok: false,
    code: 'ROW_RULES_CLOSED',
    status: 403,
    retryable: false,
    message: `The owner of this Loop closed "${conn?.name || conn?.id}" to this agent.`,
  };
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
      ...(s.hasCode ? { code: `{{vault:${s.key}:code}}` } : {}),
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
// Splits secrets to mask into call-active secrets (used directly by this connection/call, where short
// tokens like CVV/PIN must be masked) and workspace-wide ambient secrets (where only high-entropy >=8 char
// values/fields are masked so short fields never corrupt unrelated JSON outputs).
export async function secretsToMaskSplit(vault, conn, extra = new Map(), parentConn = null, { sharedArgKeys = [] } = {}) {
  const activeValues = new Set();
  const ambientValues = new Set();
  const addActive = (v) => {
    if (typeof v === 'string' && v.length > 0) activeValues.add(v);
  };
  const addAmbient = (v) => {
    if (typeof v === 'string' && v.length >= MIN_SHARED_MASK_CHARS) ambientValues.add(v);
  };

  for (const v of extra.values()) addActive(v);
  if (vault && Array.isArray(sharedArgKeys) && sharedArgKeys.length > 0) {
    const sharedValues = await readSecrets(vault, sharedArgKeys.filter((k) => !extra.has?.(k)), { known: true });
    for (const v of sharedValues.values()) addAmbient(v);
  }

  const connsToScan = [conn, parentConn].filter(Boolean);
  for (const c of connsToScan) {
    if (c?.oauth && typeof c.oauth === 'object') {
      addActive(c.oauth.accessToken);
      addActive(c.oauth.refreshToken);
      addActive(c.oauth.clientSecret);
    }
  }

  if (!vault) return { active: [...activeValues], ambient: [...ambientValues] };

  const connKeys = new Set();
  for (const c of connsToScan) {
    for (const k of connectionSecretKeys(c)) connKeys.add(k);
  }
  for (const k of extra.keys()) connKeys.delete(k);
  if (connKeys.size > 0) {
    const connValues = await readSecrets(vault, connKeys).catch((err) => {
      if (err?.code === 'VAULT_SOURCE') return new Map(); // the call itself says why
      throw err;
    });
    for (const v of connValues.values()) addActive(v);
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
    for (const v of oauthValues.values()) addActive(v);
  }

  return { active: [...activeValues], ambient: [...ambientValues] };
}

export async function secretsToMask(vault, conn, extra = new Map(), parentConn = null, { sharedArgKeys = [] } = {}) {
  const { active, ambient } = await secretsToMaskSplit(vault, conn, extra, parentConn, { sharedArgKeys });
  return [...new Set([...active, ...ambient])];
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
      message: `${savedKeysPhrase(items)} ${items.length === 1 ? 'has' : 'have'} not been shared with this agent. The Loop owner can share ${items.length === 1 ? 'it' : 'them'} in the Vault of Loop.`,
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
    message: `These secrets are not in the Loop Vault: ${keys.join(', ')}. Use a key that loop__search({ type: "vault" }) shows, or give the user a one-time Vault form with loop__handoff({ action: "capture_secret", secretType: "api_key", label: "<service name>" }).`,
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
  // Never send Vault secrets to an agent-added connection that the owner has not approved yet.
  if (isNamePending(conn)) {
    return {
      blocked: {
        key: argRefs[0],
        code: 'unapproved_connection',
        error: `"${conn?.name || conn?.id || 'This app'}" was added by an agent and has not been approved by the owner yet, so Loop will not send Vault items to it. Ask the owner to approve the app in Loop first.`,
      },
      unboundKeys: [],
    };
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
          error: `${savedKeysPhrase([vaultItemDisplayName(meta, key)])} is a connection credential. Loop uses it only in the settings of its Connection, never in a tool argument.`,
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
        ? ` Next time, pass ids: [...] in one ${callToolName} call so multiple deletes need only one approval.`
        : '';
      const ask = guard
        ? batchQueueLink
          ? `There are ${openPending} approvals waiting in Loop (including Guard requests). Share approveUrl once so the owner can review them on one page with their Vault PIN; do not send separate links.${batchDeleteTip}`
          : 'This is on Guard. Briefly tell the owner what needs approval and share confirmUrl once. They must open it and confirm with their Vault PIN; a yes in the chat or by text does nothing.'
        : batchQueueLink
          ? `There are ${openPending} approvals waiting in Loop. Share approveUrl once so the owner can review or approve all of them on one page; do not send separate links.${batchDeleteTip}`
          : `Briefly tell the owner what needs approval and share approveUrl once.${batchDeleteTip}`;
      // The ask exists only because another agent added this app and the owner has not approved its name
      // (lib/mcp/access-control.mjs: namePendingGate): one approval of the app in Loop ends it for every agent.
      const appPending = String(evalRes?.source || '').startsWith('name_pending:')
        ? ' To stop these asks for every agent, the owner can approve this app in Loop (Connections, or the "Added by your agents" list on Home).'
        : '';
      const askWithApp = `${ask}${appPending}`;
      // Only the layer that stores a continuation may name loop__resume (withResumeHint adds it).
      const retry = isAsyncWait
        ? `${askWithApp} End your turn. Once they confirm, call ${callToolName} again with the same arguments plus ${idKey}: "${id}".`
        : `${askWithApp} Once they confirm, call ${callToolName} again with the same arguments plus ${idKey}: "${id}" and ${waitKey}: true.`;
      nextStep = isSmsSurface(access) && guard
        ? `${ask} If the note says Loop Text is already watching this approval, do not re-call. Otherwise: call ${callToolName} again with the exact same arguments plus ${idKey}: "${id}" and ${waitKey}: true.`
        : isSmsSurface(access)
          ? `If the note says Loop Text is already watching this approval, send one short line explaining what needs approval with approveUrl on its own line so they can tap Yes or No, and do not re-call. Never ask them to reply YES. Otherwise: ${retry}`
          : retry;
    } else if (typed.state === 'approval_denied') {
      nextStep = APPROVAL_DENIED_NEXT_STEP;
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
    const retryContract = buildRetryContract({
      approvalId: id,
      callToolName,
      idKey,
      waitKey,
      isAsyncWait,
      retryable: typed.retryable,
    });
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
        ...(retryContract ? { retry: retryContract } : {}),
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
  // approval id, or with the id of a question that is over (the owner can let the call through after all): it gets
  // the yes that the owner gave to that call. An open question is found by create().
  let attached = false;
  const isOver = (id) => ['denied', 'expired'].includes(approvalQueue.get?.(id)?.status);
  if ((!cleanApprovalId || isOver(cleanApprovalId)) && fingerprint && typeof approvalQueue.findActive === 'function') {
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
            onForm: () => approvalQueue.setInWindow?.(apr.id, true),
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
      approvalQueue.setInWindow?.(apr.id, false);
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
  let evalRes = await policyStore.evaluateRun({ conn, toolName, referencedSecrets, args: args || {}, agentId: ruledAgentId(access) });
  if (evalRes?.decision === 'deny') return { ask: false };
  ({ evalRes } = applyEffectiveApprovalOverlays(evalRes, { conn, toolKind: toolKindOf(toolObj.annotations), access }));
  return evalRes?.decision === 'auto' ? { ask: false } : { ask: true, why: 'needs the owner\'s approval' };
}

/* ---------------- Upstream Execution (Policy + Vault Injection + Masking) ---------------- */

/**
 * What Loop knows about one call from its own steps: the trusted outcome of the dispatch. callUpstreamTool fills
 * it at each step, before it masks, shortens or stores the answer (lib/mcp/result-spill.mjs takes
 * `structuredContent` off a large answer). So the form and the size of an answer never change it, and no service
 * can write it.
 *  - dispatched: Loop gave the call to the service. false: Loop knows that it sent nothing.
 *  - mayHaveWritten: the service did the work, or possibly did it. true from the moment the call goes. false only
 *    after the service said no: an error answer that does not say "possibly done", a sign-in or a permission that
 *    the service refused before it ran the call, a computer that is offline, an error that classifyUpstreamError
 *    reads as "not done". An error of Loop after the answer of the service does not change it.
 *  - heldForSignIn: the call waits at the service for a sign-in of the owner, and it can still finish. `settled`
 *    is then a promise of the outcome that the call has when it ends.
 */
const newDispatchOutcome = () => ({ dispatched: false, mayHaveWritten: false, heldForSignIn: false, settled: null });

// Set only by Loop itself on a tool answer that provably did not execute upstream. Raw upstream
// JSON (`structuredContent.mayHaveWritten: false`) is untrusted and NEVER releases a card debit.
export const PROVEN_NO_WRITE = Symbol('proven no write');

/** Did the service do the work, or possibly do it? Untrusted upstream answers always count as possibly written. */
const answerMayHaveWritten = (answer) =>
  answer?.[PROVEN_NO_WRITE] !== true && !answer?._meta?.[SIGN_IN_META];

/**
 * Does Loop take the amount of this call back from its cards (lib/card-limit.mjs)? One amount stays counted for
 * each call that Loop sent. Loop takes it back only when the trusted outcome of the dispatch says that nothing was
 * paid:
 *  - Loop did not send the call: a refusal of Loop, a second call with the operationId of a call that is done,
 *    that runs, that was another request, or with no place for a receipt.
 *  - Loop sent the call and the service said no (`mayHaveWritten: false`, see newDispatchOutcome).
 * A timeout, a stop by the caller after the call went, a lost connection and a 5xx keep the amount, with and
 * without an operationId. So does a call that waits for a sign-in, and an outcome that Loop does not have.
 */
export function cardDebitReleased(outcome) {
  if (!outcome || typeof outcome.dispatched !== 'boolean') return false;
  if (!outcome.dispatched) return true;
  return outcome.heldForSignIn !== true && outcome.mayHaveWritten === false;
}

/**
 * Settles the amount that payWith counted for one call, from the trusted outcome of its dispatch. A call that
 * waits for a sign-in keeps its amount while it runs at the service; when it ends, its own outcome decides. An
 * amount that Loop cannot take back stays counted: the limit is never passed.
 */
function settleCardDebit(takeBack, outcome) {
  const release = () => {
    try { takeBack(); } catch { /* the amount stays counted */ }
  };
  if (cardDebitReleased(outcome)) return release();
  if (outcome?.heldForSignIn === true && typeof outcome.settled?.then === 'function') {
    outcome.settled.then((final) => { if (cardDebitReleased(final)) release(); }, () => {});
  }
}

// The receipt of an operationId (lib/upstream-operations.mjs): whose it is, and which request it is for.
const operationScopeOf = (access) => [
  access?.workspaceId || 'local',
  access?.agent ? ['agent', access.agent.id] : access?.lentTo ? ['person', access.lentTo] : ['owner'],
  catalogProfile(access),
];
const operationRequestOf = (conn, toolName, args) => [conn.id, toolName, sinkOf(conn), conn.url, conn.cloudConnId, conn.deviceId, args];

/**
 * Does this operationId have a receipt for this same request (the call is done, or it runs, or nobody knows)?
 * Read-only via peekOperation: writes nothing and sends nothing.
 */
function hasReceiptOfSameRequest({ store, access, conn, toolName, args, operationId }) {
  try {
    const peek = peekOperation(store.dir, operationScopeOf(access), operationId, operationRequestOf(conn, toolName, args));
    return peek.state === 'completed' || peek.state === 'uncertain';
  } catch {
    return false;
  }
}

/** The call of this caller with these arguments that waits at the service for a sign-in of the owner, or null. */
function heldCallOf({ pool, access, conn, toolName, args }) {
  const signIns = !isSharedConnection(conn) && pool?.signIns ? pool.signIns : null;
  return typeof signIns?.held === 'function' ? signIns.held(access?.agent?.id || 'owner', callKeyOf(conn.id, toolName, args)) : null;
}

const NETWORK_FAULT_CODES = ['ECONNREFUSED', 'ENOTFOUND', 'ETIMEDOUT', 'ECONNRESET', 'EAI_AGAIN'];
/** The words of a thrown error of a call for the agent (`message`), and if the server could not be reached. */
function upstreamFailureText(err, conn, redactor) {
  const rawMessage = redactor.redact(String(err?.message || 'Upstream tool call failed.'));
  const isNetworkError =
    /^(?:fetch failed|network error|econnrefused|enotfound|etimedout|econnreset|socket hang up)/i.test(rawMessage) ||
    NETWORK_FAULT_CODES.includes(err?.code) ||
    NETWORK_FAULT_CODES.includes(err?.cause?.code);
  const message = !isNetworkError
    ? rawMessage
    : `Could not reach "${conn.name || conn.id}"${conn.url ? ` (${conn.url})` : ''}: ${rawMessage}. Check that the server is running and reachable.`;
  return { rawMessage, isNetworkError, message };
}

// Tagged onto redacted upstream results when callUpstreamTool skips spilling (`deferSpill: true`)
// so loop__run can extract $from refs and apply `pick` before checking the spill threshold.
export const DEFERRED_SPILL = Symbol('deferred spill');
export const DRY_RUN_VERDICT = Symbol('loopDryRunVerdict');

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

// The calls of this process that hold an operationId receipt and run now: flight key -> a promise that settles when
// the call ends. A second call with the same operationId waits for it (single flight), then reads the receipt again:
// "completed" when the first call wrote, its own reservation when the first call gave the receipt back (it provably
// did not run), and "uncertain" only when nobody knows (a timeout or a lost connection), or after OPERATION_FLIGHT_WAIT_MS.
const operationFlights = new Map();
const OPERATION_FLIGHT_WAIT_MS = 30_000;
const operationFlightKey = (dir, scope, operationId) => JSON.stringify([dir, scope, operationId]);

/** Gives the flight of a reserved operationId to its call; the flight ends when callUpstreamTool returns. */
function startOperationFlight(flight, key) {
  let end;
  const settled = new Promise((resolve) => { end = resolve; });
  operationFlights.set(key, settled);
  flight.end = () => {
    if (operationFlights.get(key) === settled) operationFlights.delete(key);
    end();
  };
}

/** Waits for the call of this process that holds the same operationId, at most OPERATION_FLIGHT_WAIT_MS. */
async function waitForOperationFlight(key, signal) {
  const settled = operationFlights.get(key);
  if (!settled) return false;
  let timer;
  let onAbort;
  await Promise.race([
    settled,
    new Promise((resolve) => { timer = setTimeout(resolve, OPERATION_FLIGHT_WAIT_MS); }),
    new Promise((resolve) => {
      if (!signal) return;
      onAbort = resolve;
      if (signal.aborted) resolve();
      else signal.addEventListener('abort', onAbort, { once: true });
    }),
  ]);
  clearTimeout(timer);
  if (onAbort) signal.removeEventListener('abort', onAbort);
  return true;
}

export async function callUpstreamTool(...args) {
  const flight = { end: null };
  try {
    return await callUpstreamToolOnce(flight, ...args);
  } finally {
    flight.end?.();
  }
}

async function callUpstreamToolOnce(
  flight,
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
  // `outcome`: the trusted outcome of the dispatch (newDispatchOutcome). The caller that counts money gives its own.
  // `beforeDispatch`: the last check of the caller, when Loop knows that it sends this call. An answer stops the call.
  { stepUpApproved = false, spill = true, deferSpill = false, onComputerOffline = null, outcome = newDispatchOutcome(), beforeDispatch = null } = {},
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

  // A connection with old row rules is closed to the callers that they could bind. runUpstreamWithPolicy checks
  // first; this check also covers the callers that come here directly and an approval that waited.
  const rowGate = rowRulesBefore({ conn, access });
  if (!rowGate.ok) return rowRuleResult(rowGate, record, { target, connectionId: connId, tool: toolName, ...activityNamedFields });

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
    const codes = new Map();
    try {
      used = await readSecrets(vault, refs);
      for (const key of findCodeRefs(rawArgs)) codes.set(key, await vault.code(key));
    } catch (err) {
      if (err?.code !== 'VAULT_SOURCE') throw err;
      record({ method: 'secret/use', target: `${refs.join(', ')} → ${target}`, ok: false, error: err.reason });
      return structuredErrorResult({
        code: 'SECRET_LOCKED',
        status: 503,
        message: err.message,
        retryable: ['locked', 'failed'].includes(err.reason),
        mayHaveWritten: false,
        phase: 'secrets',
        recovery: { action: 'ask_user', instructions: 'Tell the user what is wrong. Nothing was sent.' },
      });
    }
    const missing = refs.filter((k) => !used.has(k));
    if (missing.length) return missingSecretsResult({ keys: missing, record, target });
    for (const [key, now] of codes) {
      if (!now) return textResult(`${key} has no one-time code in the Vault. Only the owner can add it, on the Vault page of Loop.`, true);
      used.set(`${key}:code`, now.code);
    }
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
  let activeMask = [];
  let ambientMask = [];
  try {
    const split = await secretsToMaskSplit(vault, conn, used, parentConn, { sharedArgKeys });
    activeMask = split.active;
    ambientMask = split.ambient;
  } catch (err) {
    const errCallId = generateCallId();
    record({ method: 'tools/call', target, connectionId: connId, tool: toolName, ok: false, outcome: 'error', error: String(err?.code || 'vault_read_error'), ms: Date.now() - started });
    return structuredErrorResult({
      code: String(err?.code || 'VAULT_READ_ERROR'),
      status: 403,
      message: String(err?.message || 'Vault secret could not be read for this call.'),
      retryable: false,
      mayHaveWritten: false,
      phase: 'credential',
      reference: errCallId,
    });
  }
  const mask = [...new Set([...activeMask, ...ambientMask])];
  const callRedactor = createRedactor(activeMask, { ambientValues: ambientMask });
  const floorRedactor = await getVaultFloorRedactor(vault);
  const redactor = floorRedactor
    ? {
        hasSecrets: callRedactor.hasSecrets || floorRedactor.hasSecrets,
        redact(val) {
          const step1 = callRedactor.hasSecrets ? callRedactor.redact(val) : val;
          return floorRedactor.redact(step1);
        },
      }
    : callRedactor;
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
      record({ method: 'tools/call', target, ok: false, error: 'failed after sign-in', ms: Date.now() - started });
      return textResult(redactor.redact(String(waiting.done.error?.message || 'Upstream tool call failed.')), true);
    } else if (!waiting.done.result?._meta?.[SIGN_IN_META]) {
      const result = waiting.done.result || { content: [] };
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
    if (provenPreExecution) outcome.mayHaveWritten = false;
    if (receipt && provenPreExecution) {
      try { releaseOperation(store.dir, receipt); } catch { /* the receipt then reads "uncertain", which is safe */ }
      receipt = null;
    }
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
  const operationScope = operationId !== undefined ? operationScopeOf(access) : undefined;
  if (operationId !== undefined) {
    const flightKey = operationFlightKey(store.dir, operationScope, operationId);
    const reserve = () => reserveOperation(store.dir, operationScope, operationId, operationRequestOf(conn, toolName, rawArgs));
    try {
      receipt = reserve();
      // The same operationId runs now in this process: wait for its outcome instead of answering "uncertain".
      if (receipt.state === 'uncertain' && await waitForOperationFlight(flightKey, signal)) receipt = reserve();
    } catch {
      return textResult('Operation receipt store unavailable. No upstream call was sent.', true);
    }
    if (receipt.state === 'reserved') startOperationFlight(flight, flightKey);
    if (receipt.state !== 'reserved') {
      const messages = {
        completed: 'Already completed. No upstream call was sent; the original output is not retained.',
        uncertain: 'The operation is in progress or its outcome is unknown. Check upstream before attempting another write.',
        conflict: 'This operationId was already used for a different request.',
        full: 'Operation receipt limit reached. No upstream call was sent.',
      };
      // Loop sent nothing for this call: the call that got the receipt was counted on its own.
      return dispatchResult(
        { operationStatus: receipt.state, message: messages[receipt.state] },
        { isError: receipt.state !== 'completed', dispatched: false, mayHaveWritten: false },
      );
    }
  }

  // Can the service have done the work of a call that ended with a thrown error? The same answer for a call that
  // ends here and for a call that ended while it waited for a sign-in.
  const thrownMayHaveWritten = (err) => {
    // The service refused the sign-in or the permission before it ran the call (a proven challenge, not words in a
    // text), or the computer of the account is offline: nothing ran.
    if (isSignInRejection(conn, err) || scopeChallengeOfError(err)?.source === 'www-authenticate') return false;
    const { rawMessage, isNetworkError, message } = upstreamFailureText(err, conn, redactor);
    if (isRelayConnection(conn) && COMPUTER_OFFLINE_RE.test(rawMessage)) return false;
    const toolObj = namedAction
      ? namedActionToTool(namedAction)
      : (Array.isArray(conn.tools) ? conn.tools : []).find((t) => t.name === toolName);
    return classifyUpstreamError(
      { ...err, name: err?.name, cause: err?.cause, message },
      { isReadOnly: toolKindOf(toolObj?.annotations) === 'read', network: isNetworkError, signalAborted: Boolean(signal?.aborted) },
    ).mayHaveWritten;
  };
  let answered = false; // the service gave its answer; an error after this is an error of Loop

  // Loop sends this call: it is no second call with the operationId of an earlier one, and it does not get the
  // answer of a call that waited for a sign-in. The caller counts the money of the call now (lib/card-limit.mjs),
  // so there is one amount for each call that goes, and a card that is full never hides the answer of a call that
  // went before. A refusal here sent nothing: the operationId is free again.
  if (typeof beforeDispatch === 'function') {
    const notSent = () => {
      if (!receipt) return;
      try { releaseOperation(store.dir, receipt); } catch { /* the receipt then reads "uncertain", which is safe */ }
    };
    let refusedNow;
    try {
      refusedNow = beforeDispatch();
    } catch (err) {
      notSent();
      throw err;
    }
    if (refusedNow) {
      notSent();
      return refusedNow;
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
    // From here the call is at the service. Until the service says no, Loop takes it that the work was done.
    outcome.dispatched = true;
    outcome.mayHaveWritten = true;
    const running = pool.callTool(connId, dispatchToolName, toolArgs, callOpts);
    if (callOpts.onSignIn) {
      const waits = await Promise.race([Promise.resolve(running).then(() => false, () => false), askedOwner]);
      if (waits) {
        signal?.removeEventListener('abort', stop);
        heldEntry = signIns.hold(caller, callKey, Promise.resolve(running), () => askRecord);
        // The agent gets "sign in first", but the call still runs at the service and can finish after the
        // sign-in: it is not a call that Loop did not send. Its outcome comes when it ends.
        outcome.heldForSignIn = true;
        outcome.settled = Promise.resolve(running).then(
          (answer) => ({ dispatched: true, heldForSignIn: false, mayHaveWritten: answerMayHaveWritten(answer) }),
          (err) => ({ dispatched: true, heldForSignIn: false, mayHaveWritten: thrownMayHaveWritten(err) }),
        );
        return signInRequired([askRecord]);
      }
    }
    upstream = await running;
    // The answer as the service gave it, before Loop masks it, puts a large one in Files, or fails at a later step.
    answered = true;
    outcome.mayHaveWritten = answerMayHaveWritten(upstream);
    signal?.removeEventListener('abort', stop);
    const ask = upstream?._meta?.[SIGN_IN_META];
    if (ask) {
      outcome.mayHaveWritten = false;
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
    if (refusedForScope) {
      if (refusedForScope.source === 'www-authenticate') outcome.mayHaveWritten = false;
      return scopeStepUp(refusedForScope);
    }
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
      const apiHttpStatus = Number(upstream?.[API_HTTP_STATUS]);
      if (apiHttpStatus === 401 && isApiTransport(conn.transport)) {
        outcome.mayHaveWritten = false;
        try { releaseOperation(store.dir, receipt); } catch { /* ignore */ }
        receipt = null;
        const refusedMsg = `${conn.name || conn.id} refused the saved key (HTTP 401).`;
        const marked = store && typeof store.update === 'function'
          ? await store.update(connId, { authRequired: true, signInRejectedCall: true, lastError: refusedMsg }).catch(() => null)
          : null;
        record({ method: 'tools/call', target, connectionId: connId, account: activityAccount, tool: toolName, ok: false, outcome: 'error', error: refusedMsg, ms: Date.now() - started, ...activityNamedFields });
        return signInRequiredRunResult(marked || { ...conn, authRequired: true, lastError: refusedMsg }, access);
      }
      record({ method: 'tools/call', target, ok: false, ms: Date.now() - started });
      // An error answer from an untrusted upstream cannot prove nothing was written unless Loop itself proved it.
      return dispatchResult(
        {
          operationStatus: 'uncertain',
          message: 'Upstream did not confirm success. Check upstream before attempting another write.',
          ...(upstream ? { upstream: redactor.redact(upstream) } : {}),
        },
        { isError: true, dispatched: true, mayHaveWritten: outcome.mayHaveWritten },
      );
    }
    if (!receipt && upstream?.isError && Number(upstream?.[API_HTTP_STATUS]) === 401 && isApiTransport(conn.transport)) {
      outcome.mayHaveWritten = false;
      const refusedMsg = `${conn.name || conn.id} refused the saved key (HTTP 401).`;
      const marked = store && typeof store.update === 'function'
        ? await store.update(connId, { authRequired: true, signInRejectedCall: true, lastError: refusedMsg }).catch(() => null)
        : null;
      record({ method: 'tools/call', target, connectionId: connId, account: activityAccount, tool: toolName, ok: false, outcome: 'error', error: refusedMsg, ms: Date.now() - started, ...activityNamedFields });
      return signInRequiredRunResult(marked || { ...conn, authRequired: true, lastError: refusedMsg }, access);
    }
    if (receipt && !completeOperation(store.dir, receipt)) throw new Error('Operation receipt expired.');
    // The answer goes to the caller as the service gave it; only the secrets are masked (redactor).
    const result = upstream || { content: [] };
    const okCallId = generateCallId();
    const okToolObj = namedAction
      ? namedActionToTool(namedAction)
      : (Array.isArray(conn.tools) ? conn.tools : []).find((t) => t.name === toolName);
    const found = toolKindOf(okToolObj?.annotations) === 'read' && !result.isError ? foundIn(result) : undefined;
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
      ...(found === undefined ? {} : { facts: { found } }),
      ...activityNamedFields,
    });
    const safe = redactor.redact(result);
    const linkRecords = signIns?.noteResult({ conn, caller, toolName: dispatchToolName, callKey, args: toolArgs, result: safe });
    // Deterministic server-side hub OAuth URL interception: if a hub tool returns a raw OAuth/connect URL
    // (e.g. Composio/Pipedream), wrap it into Loop's hosted signInUrl automatically before the LLM sees it.
    if (
      signIns &&
      typeof signIns.address === 'function' &&
      typeof signIns.checkFirst === 'function' &&
      mayHandOutSignIn(access) &&
      !isSharedConnection(conn) &&
      (detectHubParent(conn) || conn.transport === 'hub') &&
      (!linkRecords || linkRecords.length === 0)
    ) {
      const detectedAuthLinks = detectUpstreamAuthLinks(safe, conn);
      const validDetected = detectedAuthLinks
        .map((item) => ({ ...item, address: signIns.address(item.url) }))
        .filter((item) => Boolean(item.address));
      if (validDetected.length > 0) {
        const openedRecords = [];
        for (const item of validDetected) {
          const alreadyOpened = signIns.checkFirst({
            conn,
            app: item.app,
            accountLabel: item.accountLabel,
            accountId: item.accountId,
            url: item.address,
          });
          if (alreadyOpened) continue;
          const rec = signIns.open(conn, {
            url: item.address,
            app: item.app,
            accountLabel: item.accountLabel,
            accountId: item.accountId,
            callKey,
            askedBy: access.agent?.name || '',
            reported: true,
          });
          if (rec) openedRecords.push(rec);
        }
        if (openedRecords.length > 0) {
          if (receipt) {
            try { releaseOperation(store.dir, receipt); } catch { /* ignore */ }
            receipt = null;
          }
          record({ method: 'connections/app-sign-in', target, connectionId: connId, account: activityAccount, ok: true });
          return appSignInResult(conn, openedRecords, access, { operationId });
        }
      }
    }
    const linked = withLinkNote(await spillLarge(safe), conn, linkRecords);
    // A working call after the owner opened a reported sign-in finishes it: no extra call of the agent.
    const noted = signIns
      ? autoConfirmAppSignIns({ signIns, conn, caller, toolName: dispatchToolName, args: toolArgs, result: linked, access, record }).result
      : linked;
    const finalRes = route ? { ...noted, _meta: { ...noted._meta, [VERIFIED_ROUTE]: route } } : noted;
    return deferSpill && spill ? tagDeferredSpill(finalRes, connId, toolName) : finalRes;
  } catch (err) {
    // An error of the call says if the service can have done the work. An error after the answer of the service is
    // an error of Loop: the outcome stays as the answer gave it, and the receipt is not given back.
    if (outcome.dispatched && !answered) outcome.mayHaveWritten = thrownMayHaveWritten(err);
    const canStepUpScope = conn?.transport !== 'hub' && !detectHubParent(conn);
    const refusedForScope = answered || verifyOnly || signal?.aborted || !canStepUpScope ? null : scopeChallengeOfError(err);
    if (refusedForScope) return scopeStepUp(refusedForScope);
    if (!answered && isSignInRejection(conn, err)) {
      if (receipt) {
        try { releaseOperation(store.dir, receipt); } catch { /* ignore */ }
        receipt = null;
      }
      // For a hub child connection (e.g. extracted Composio/treg app), a 401 from the hub means the
      // parent hub connection's credentials failed — mark and point to parentConn, not the child.
      const authTargetConn = conn?.transport === 'hub' && parentConn ? parentConn : conn;
      const marked = store && typeof store.update === 'function'
        ? await store.update(authTargetConn.id, { authRequired: true, signInRejectedCall: true, lastError: 'Sign in required.' }).catch(() => null)
        : null;
      record({ method: 'tools/call', target, connectionId: connId, account: activityAccount, tool: toolName, ok: false, outcome: 'error', error: 'Sign in required.', ms: Date.now() - started, ...activityNamedFields });
      return signInRequiredRunResult(await ensureSignInHealth(marked || { ...authTargetConn, authRequired: true }, { store, pool, access }), access);
    }
    if (verifyOnly) {
      record({ method: 'tools/call', target, connectionId: connId, account: activityAccount, tool: toolName, ok: false, outcome: 'error', ms: Date.now() - started, ...activityNamedFields });
      return textResult('Verification read failed.', true);
    }
    const { rawMessage, isNetworkError, message } = upstreamFailureText(err, conn, redactor);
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
    const offlineComputer = !answered && isRelayConnection(conn) ? COMPUTER_OFFLINE_RE.exec(rawMessage)?.[1] : null;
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
    const PRE_DISPATCH_CODES = new Set([
      'UPSTREAM_PAUSED', 'UPSTREAM_BUSY', 'INVALID_INPUT', 'NOT_SUPPORTED_HERE', 'ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN',
    ]);
    const provenPreDispatch =
      PRE_DISPATCH_CODES.has(err?.code) ||
      PRE_DISPATCH_CODES.has(err?.cause?.code);
    if (receipt && !answered && provenPreDispatch) {
      try { releaseOperation(store.dir, receipt); } catch { /* ignore */ }
      receipt = null;
    }
    const classified = classifyUpstreamError(
      { ...err, name: err?.name, cause: err?.cause, message },
      { isReadOnly: errKind === 'read', reference: errCallId, network: isNetworkError, signalAborted: Boolean(signal?.aborted) },
    );
    if (receipt) {
      // Loop sent the call. If the service can have done the work is the same question with and without an
      // operationId: a timeout, a stop by the caller, a lost connection and a 5xx can have (classifyUpstreamError).
      return dispatchResult(
        {
          operationStatus: 'uncertain',
          message: 'Outcome unknown. Check upstream before attempting another write.',
          error: message.slice(0, 400),
          reference: errCallId,
        },
        { isError: true, dispatched: true, mayHaveWritten: outcome.dispatched ? outcome.mayHaveWritten : classified.mayHaveWritten },
      );
    }
    // The service answered and Loop failed after it: the agent reads what the answer of the service said, so that
    // it does not repeat a payment that was made.
    if (answered && outcome.mayHaveWritten && !classified.mayHaveWritten) {
      return structuredErrorResult({ code: 'UPSTREAM_ERROR', status: 500, message, retryable: false, mayHaveWritten: true, phase: 'upstream', reference: errCallId });
    }
    return structuredErrorResult(classified);
  }
}

const SAME_CALLS = 200; // in one minute
const MAX_SAME_CALL_KEYS = 50_000;
const sameCalls = new Map(); // one exact call of one agent → when it made it; the last one that it made comes last

/**
 * Does this agent make the same call over and over? 'now': Loop stops it here, and it waits for the owner ("Needs
 * you"). 'before': it waits already. '': it goes on. A call of a person is never counted.
 */
function stuckNow({ approvalQueue, store, access, fullName, args }, now = Date.now()) {
  const agentId = ruledAgentId(access);
  const needsYou = approvalQueue?.needsYou;
  if (!agentId || !needsYou) return '';
  if (needsYou.has('agent_stuck', agentId, agentId)) return 'before';
  for (const [call, times] of sameCalls) {
    if (times.at(-1) > now - 60_000) break;
    sameCalls.delete(call);
  }
  const key = `${store?.dir || ''}\0${agentId}\0${approvalFingerprint({ target: fullName, args })}`;
  const times = [...(sameCalls.get(key) || []).filter((at) => at > now - 60_000), now];
  sameCalls.delete(key);
  if (times.length < SAME_CALLS) {
    sameCalls.set(key, times);
    while (sameCalls.size > MAX_SAME_CALL_KEYS) {
      const oldestKey = sameCalls.keys().next().value;
      if (oldestKey === undefined) break;
      sameCalls.delete(oldestKey);
    }
    return '';
  }
  needsYou.record('agent_stuck', agentId, agentId);
  return 'now';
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
  // Preflight dry-run: evaluate readiness, vault/card limits, and policy without executing, debiting,
  // creating approvals, burning rate limits, or writing Activity rows.
  dryRun = false,
  dryRunDynamicArgs = false,
  listPlaces = null,
  deferSpill = false,
  access,
  record: recordEntry,
}) {
  const fullName = `${conn.id}__${toolName}`;
  const cleanArgs = rawArgs === undefined ? {} : rawArgs;
  // Who, what and how much, for Activity (which drops it while the owner has that off). Never of a person's agent.
  const facts = access?.lentTo || dryRun ? null : factsOf(toolName, cleanArgs);
  const record = dryRun
    ? () => {}
    : (entry) => {
        const { facts: more, ...rest } = entry;
        const all = facts && /^(tools\/call|approval\/request)$/.test(entry.method) ? { ...facts, ...more } : {};
        recordEntry(Object.keys(all).length ? { ...rest, facts: all } : rest);
      };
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
  if (access?.scopeRecoveryError && resolvedToolKind !== 'read') return textResult(access.scopeRecoveryError, true);
  const effectiveAccount = namedAction?.accountLabel || conn.accountLabel || '';
  const namedActivityFields = namedAction
    ? {
        actionTitle: namedAction.title,
        providerTool: namedAction.providerTool,
        providerOperation: namedAction.providerOperation,
        ...(namedAction.accountId ? { accountId: namedAction.accountId } : {}),
      }
    : {};

  // Per-agent (and optional per-actor) sliding-window call budget guard (never consume budget during dryRun).
  if (!dryRun) {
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
  }

  const stuck = approvalProbe || dryRun ? '' : stuckNow({ approvalQueue, store, access, fullName, args: cleanArgs });
  if (stuck) {
    if (stuck === 'now') {
      record({
        method: 'tools/call',
        target: fullName,
        connectionId: conn.id,
        account: effectiveAccount,
        tool: toolName,
        toolKind: resolvedToolKind,
        outcome: 'blocked',
        ok: false,
        error: `The same call ${SAME_CALLS} times in one minute`,
        ...namedActivityFields,
      });
    }
    return textResult(
      `Loop stopped you: you made the same call ${SAME_CALLS} times in one minute. Do not call again. Tell the user to open Loop, where they let you go on or turn you off: ${normalizeDashboardBase(access.dashboardUrl)}#home`,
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
          'This agent does not have permission to write Memory. The owner changes its Memory access in Loop: Agents, then the agent.',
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

  // A Connection saved with a name of Loop's own namespace (lib/reserved-names.mjs) does not run until it is
  // renamed: its tools could be taken for the builtins of Loop. Fail closed, with the step for the user.
  if (preReadiness.state === 'reserved_name') {
    record({
      method: 'tools/call',
      target: fullName,
      connectionId: conn.id,
      tool: toolName,
      outcome: 'blocked',
      ok: false,
      error: 'reserved_name',
      ...namedActivityFields,
    });
    return structuredErrorResult({
      code: 'RESERVED_NAME',
      status: 409,
      message: `"${conn.name || conn.id}" has a name that is reserved for Loop's own tools, so Loop does not run its tools.`,
      retryable: false,
      mayHaveWritten: false,
      phase: 'preflight',
      recovery: {
        action: 'ask_user',
        instructions: `Ask the user to ${preReadiness.nextStep.charAt(0).toLowerCase()}${preReadiness.nextStep.slice(1)}`,
      },
      details: { connectionId: conn.id, statusLabel: preReadiness.label },
    });
  }

  // A "needs sign-in" mark with no evidence behind it is checked once without credentials before a sign-in
  // link goes out (lib/mcp-client.mjs: recheckSignIn): a server that answers clears it, and the call goes on.
  if (!dryRun && conn.authRequired && typeof pool?.recheckSignIn === 'function') {
    conn = (await pool.recheckSignIn(conn)) || conn;
  }
  if (conn.authRequired) {
    record({ method: 'tools/call', target: fullName, ok: false, error: 'Sign in required.' });
    const checkedConn = dryRun ? conn : await ensureSignInHealth(conn, { store, pool, access });
    return signInRequiredRunResult(checkedConn, access);
  }
  if (dryRun && preReadiness.state !== 'ready' && preReadiness.state !== 'connecting') {
    const signInNeeded = preReadiness.state === 'needs_sign_in' || preReadiness.state === 'needs_key';
    return {
      [DRY_RUN_VERDICT]: true,
      status: signInNeeded ? 'needs_sign_in' : 'error',
      tool: fullName,
      connectionId: conn.id,
      ...(effectiveAccount ? { account: effectiveAccount } : {}),
      toolKind: resolvedToolKind,
      reason: preReadiness.label || preReadiness.state,
      ...(preReadiness.nextStep ? { nextStep: preReadiness.nextStep } : {}),
    };
  }
  if (dryRun && isRelayConnection(conn) && typeof listPlaces === 'function') {
    const parsedRelay = parseRelayUrl(conn.url);
    if (parsedRelay) {
      const places = await Promise.resolve().then(() => listPlaces()).catch(() => null);
      const dev = (Array.isArray(places?.devices) ? places.devices : [])
        .find((d) => String(d.id || '').toLowerCase() === parsedRelay.deviceId);
      if (dev && dev.online !== true) {
        const devName = safeLabel(dev.name || dev.id, 60);
        return {
          [DRY_RUN_VERDICT]: true,
          status: 'computer_offline',
          tool: fullName,
          connectionId: conn.id,
          ...(effectiveAccount ? { account: effectiveAccount } : {}),
          toolKind: resolvedToolKind,
          computerId: dev.id,
          computerName: devName,
          reason: `Computer "${devName}" is offline.`,
          nextStep: `Reconnect "${devName}" with \`loop start\` or inspect it with loop__inspect({ type: "computer", id: "${dev.id}" }).`,
        };
      }
    }
  }

  // A connection with old row rules is closed to the callers that they could bind (rowRulesBefore).
  if (!namedAction) {
    const closed = rowRulesBefore({ conn, access });
    if (!closed.ok) return rowRuleResult(closed, record, { target: fullName, connectionId: conn.id, tool: toolName });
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
    const closed = rowRulesBefore({ conn, access });
    if (!closed.ok) return rowRuleResult(closed, record, { target: fullName, connectionId: conn.id, tool: toolName, ...namedActivityFields });
    namedActionDispatch = {
      action: namedAction,
      toolName: translated.toolName,
      arguments: translated.arguments,
    };
  } else if (!(dryRun && dryRunDynamicArgs)) {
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

  const malformedRefs = findMalformedSecretRefs(cleanArgs);
  if (malformedRefs.length > 0) {
    const errCallId = generateCallId();
    record({
      callId: errCallId,
      method: 'secret/use',
      target: `${malformedRefs.join(', ')} → ${fullName}`,
      ok: false,
      error: 'malformed_vault_ref',
    });
    return structuredErrorResult({
      code: 'MALFORMED_VAULT_REF',
      status: 400,
      message: `Malformed Vault placeholder ${malformedRefs.map((r) => `"${r}"`).join(', ')}. Use exact lowercase syntax "{{vault:KEY}}" with no spaces (or "{{vault:KEY:code}}" for the one-time code of a login).`,
      retryable: false,
      mayHaveWritten: false,
      phase: 'validate',
      reference: errCallId,
    });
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
  // A card with a limit for each day (lib/card-limit.mjs).
  // `let`: the owner can change a limit while the call waits for a yes, and Loop reads the cards again after it.
  let cards = limitedCards(referencedSecrets.filter((s) => argRefs.includes(s.key)));
  let cents = cards.length ? centsOf(toolName, cleanArgs) : null; // null: the call does not say how much it pays
  const cardLimitResult = (message) => {
    record({ method: 'secret/use', target: `${cards.map((c) => c.key).join(', ')} → ${fullName}`, ok: false, error: 'card_limit' });
    return structuredErrorResult({
      code: 'CARD_LIMIT',
      status: 403,
      // No sentence: the day changed between the count and this line. The count decides.
      message: message || 'A card of this call is at its limit for the day. Only the owner can change the limit, in the Vault of Loop.',
      retryable: false,
      mayHaveWritten: false,
      phase: 'policy',
    });
  };
  // An early stop, before Loop asks the owner about a payment that cannot go. The count that decides is the one
  // that Loop makes when it sends the call (beforeDispatch below).
  const overCardLimit = () => {
    const message = cents === null ? '' : overLimit(vault.dir, cards, cents);
    if (!message) return null;
    // A card that is full must not hide a call that Loop sent before. An agent that lost the answer of a payment
    // sends it again with the same operationId, and an agent that got "sign in first" repeats its call: these are
    // no new payments. The call goes on as it does below the limit, and gets the answer of the first call. If Loop
    // must send it after all, the count at that moment stops it.
    const sentBefore = operationId === undefined
      ? Boolean(heldCallOf({ pool, access, conn, toolName, args: cleanArgs }))
      : hasReceiptOfSameRequest({ store, access, conn, toolName, args: cleanArgs, operationId });
    return sentBefore ? null : cardLimitResult(message);
  };
  const tooMuch = overCardLimit();
  if (tooMuch) return tooMuch;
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
  // The old row rules again, before the owner is asked. callUpstreamTool checks once more.
  const rowCheck = rowRulesBefore({ conn, access });
  if (!rowCheck.ok) return rowRuleResult(rowCheck, record, { target: fullName, connectionId: conn.id, tool: toolName, ...namedActivityFields });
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
      agentId: ruledAgentId(access),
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
      agentId: ruledAgentId(access),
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

  // Gate 3 — Safety Board (Monotonic Policy Lattice):
  // Host delegation is evaluated inside the base rule producer, then all independent authorities
  // (agent approvalMode, remoteAccess, pending app, unbound secrets, card limits, step-up) are
  // joined monotonically so no layer can ever silently weaken a stricter decision or drop flags.
  const baseWithDelegation = resolveBaseRuleWithHostDelegation(evalRes, {
    access,
    resolvedToolKind,
    providerToolKind,
    argRefs,
    referencedSecrets,
  });
  const policyReqs = [
    baseWithDelegation,
    ...collectApprovalOverlayRequirements({ conn, toolKind: effectiveOverlayKind, access }),
  ];

  // "Other computers" is Ask: enrich the remote_access requirement with the computer names when known.
  const remoteReq = policyReqs.find((r) => r.source === 'remote_access:ask_approval');
  if (remoteReq) {
    const place = await Promise.resolve(pool?.relayDispatcher?.describeRelay?.(conn)).catch(() => null);
    if (place) remoteReq.reason = relayAskText(place);
  }

  if (unboundSecretKeys.length > 0) {
    policyReqs.push({
      decision: 'always_ask',
      reason: `${savedKeysPhrase([vaultItemDisplayName(referencedSecrets.find((s) => s.key === unboundSecretKeys[0]), unboundSecretKeys[0])])} is not bound to this argument of ${toolName} on ${sinkDisplay(conn)}. The owner can say yes one time, or "Always".`,
      source: `unbound_secret:${unboundSecretKeys[0]}`,
    });
  }

  if (cards.length && cents === null) {
    const [{ key, description, dayLimit }] = cards;
    policyReqs.push({
      decision: 'always_ask',
      source: `card_limit:${key}`,
      reason: `Loop does not know how much this costs. ${description || key} pays up to $${dayLimit.toLocaleString('en-US')} each day.`,
    });
  }

  // A Step-up credential: for each call the yes of the owner on the web page, with the Vault PIN (Guard),
  // whatever the rules, the agent's approval settings or a delegation say. A text or a link cannot give it.
  if (credentialUse.stepUp) {
    policyReqs.push({
      decision: 'always_ask',
      guard: true,
      preferReasonOnTie: true,
      reason: `${credentialUse.stepUp} needs the yes of the owner on the Loop web page for each use.`,
      source: 'credential:step_up',
    });
  }

  let remoteApproval2fa = false;
  ({ evalRes, remoteApproval2fa } = joinPolicyRequirements(policyReqs));
  let stepUpApproved = false;

  if (dryRun) {
    const status = evalRes.decision === 'always_ask'
      ? (evalRes.guard ? 'needs_guard' : 'needs_approval')
      : 'ready';
    return {
      [DRY_RUN_VERDICT]: true,
      status,
      tool: fullName,
      connectionId: conn.id,
      ...(effectiveAccount ? { account: effectiveAccount } : {}),
      toolKind: resolvedToolKind,
      policy: {
        decision: evalRes.decision,
        ...(evalRes.guard ? { guard: true } : {}),
        ...(evalRes.source ? { source: evalRes.source } : {}),
        ...(evalRes.reason ? { reason: evalRes.reason } : {}),
        ...(Array.isArray(evalRes.matched) && evalRes.matched.length > 0 ? { matched: evalRes.matched } : {}),
      },
      ...(dryRunDynamicArgs ? { dynamicArgs: true } : {}),
      ...(cards.length > 0 && cents !== null ? { estimatedCents: cents } : {}),
      ...(status === 'needs_guard'
        ? { nextStep: 'This step requires owner Guard PIN approval in Loop when run.' }
        : status === 'needs_approval'
          ? { nextStep: 'This step requires owner approval in Loop when run.' }
          : {}),
    };
  }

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
    const argSecretValues = argRefs.length ? await readSecrets(vault, argRefs, { known: true }) : new Map();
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
        // Where the secrets go that Loop asks about: after an "Always" of the owner, they go there without a question.
        ...(String(evalRes.source || '').startsWith('unbound_secret:')
          ? { secretPlaces: argBindingsOfCall({ keys: unboundSecretKeys, sink: sinkKey(conn), connectionId: conn.id, tool: toolName, args: cleanArgs, request: restRequestOfCall(conn, toolName, cleanArgs) }) }
          : {}),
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
    if (blocked) {
      // If a retry supplied a consumed approvalId alongside an operationId, check the operation receipt
      // before telling the agent to re-prompt the owner for an already-completed write.
      if (operationId !== undefined && store?.dir && approvalStateOf(blocked?.[APPROVAL_STATE]?.status)?.state === 'approval_used') {
        const opCaller = access.agent
          ? ['agent', access.agent.id]
          : access.lentTo
            ? ['person', access.lentTo]
            : ['owner'];
        const opScope = [access?.workspaceId || 'local', opCaller, catalogProfile(access)];
        const opReq = [conn.id, toolName, sinkOf(conn), conn.url, conn.cloudConnId, conn.deviceId, cleanArgs];
        try {
          const peek = peekOperation(store.dir, opScope, operationId, opReq);
          if (peek.state === 'completed') {
            return textResult(
              {
                operationStatus: 'completed',
                operationId,
                message: 'Already completed. No upstream call was sent; the original output is not retained.',
              },
              false,
            );
          }
          if (peek.state === 'uncertain') {
            return textResult(
              {
                operationStatus: 'uncertain',
                operationId,
                message: 'The operation is in progress or its outcome is unknown. Check upstream before attempting another write.',
              },
              true,
            );
          }
          if (peek.state === 'conflict') {
            return textResult(
              {
                operationStatus: 'conflict',
                operationId,
                message: 'This operationId was already used for a different request.',
              },
              true,
            );
          }
        } catch {
          // Fall through to normal approval_used refusal if receipt store cannot be read.
        }
      }
      return blocked;
    }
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
    // The limits of the cards as the Vault has them now, not as they were before the wait. A card that got its
    // first limit meanwhile, on a call with no known amount, never had the question "Loop does not know how
    // much this costs": the call stops, and the next try asks it.
    const hadLimitedKeys = new Set(cards.map((c) => c.key));
    cards = limitedCards(latestSecrets.filter((s) => argRefs.includes(s.key)));
    if (cards.some((c) => !hadLimitedKeys.has(c.key))) {
      cents = centsOf(toolName, cleanArgs);
      if (cents === null) {
        record({ method: 'secret/use', target: `${cards.map((c) => c.key).join(', ')} → ${fullName}`, ok: false, error: 'card_limit_changed' });
        return textResult('A card of this call got a limit for each day while awaiting approval. Request cancelled for safety; retry to ask the owner again.', true);
      }
    }
  }

  // Loop counts the amount when it sends the call (beforeDispatch), and settles it from what it saw of the
  // dispatch, never from the answer that the agent gets: that answer can be an error in its form only (a sign-in
  // that waits) or have lost its fields (a large answer).
  let takeBack = null;
  const dispatchOutcome = newDispatchOutcome();
  let upstreamOut;
  try {
    upstreamOut = await callUpstreamTool(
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
        outcome: dispatchOutcome,
        beforeDispatch: () => {
          if (!cards.length || cents === null) return null;
          takeBack = payWith(vault.dir, cards, cents);
          return takeBack ? null : cardLimitResult(overLimit(vault.dir, cards, cents));
        },
        // "Could not reach" on the owner's Needs you list (lib/needs-you.mjs), for one hour.
        onComputerOffline: ({ deviceId, computer }) => {
          const agentId = access?.ownerSession ? '' : String(access?.agent?.id || '');
          if (!deviceId || !agentId || !approvalQueue?.needsYou) return;
          approvalQueue.needsYou.record('computer_offline', deviceId, agentId, { computer: String(computer || '').slice(0, 80) });
        },
      },
    );
  } finally {
    // Also when the call ended with a thrown error: the outcome says if Loop sent it before that.
    if (takeBack) settleCardDebit(takeBack, dispatchOutcome);
  }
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
