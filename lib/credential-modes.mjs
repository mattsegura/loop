// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Whose credential a Vault item or the sign-in of a Connection is, and who may use it.
//   org_shared          a Workspace credential (the default, also for each item and Connection from before)
//   person_own          a Personal credential: only the Owner, the Owner's session and the Owner's Agents
//   bot_dedicated       an Agent credential: only that one Agent
//   delegated_step_up   a Step-up credential: each use waits for the owner's confirmation on the Loop web page
// A Vault item has a mode; a Connection has one for its own sign-in (its OAuth tokens are internal Vault items
// that the Owner does not see, and their keys change at each sign-in). A call uses the sign-in of its Connection,
// the items in the settings of the Connection and the items in its arguments; the strictest of them decides.

import { connectionSecretKeys, findSecretRefs } from './secret-refs.mjs';

export const CREDENTIAL_MODES = Object.freeze(['org_shared', 'person_own', 'bot_dedicated', 'delegated_step_up']);

const AGENT_HOLDER_RE = /^agent:[a-z0-9_]{1,80}$/;

function badCredential(message) {
  return Object.assign(new Error(message), { status: 400, code: 'BAD_CREDENTIAL_MODE', publicMessage: message });
}

/**
 * The stored form of a mode: null for a Workspace credential (the default is not stored), else { mode, holder }.
 * `holder` is "owner" for a Personal or Step-up credential and "agent:<id>" for an Agent credential.
 */
export function normalizeCredential(input) {
  if (input === undefined || input === null || input === '') return null;
  const raw = typeof input === 'string' ? { mode: input } : input;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw badCredential('credential must be an object: { mode, holder }.');
  }
  const mode = typeof raw.mode === 'string' ? raw.mode.trim() : '';
  if (!CREDENTIAL_MODES.includes(mode)) {
    throw badCredential(`credential.mode must be one of: ${CREDENTIAL_MODES.join(', ')}.`);
  }
  if (mode === 'org_shared') return null;
  const holder = typeof raw.holder === 'string' ? raw.holder.trim() : '';
  if (mode === 'bot_dedicated') {
    if (!AGENT_HOLDER_RE.test(holder)) throw badCredential('An Agent credential needs credential.holder "agent:<agent id>".');
    return { mode, holder };
  }
  if (holder && holder !== 'owner') {
    throw badCredential('A Personal or Step-up credential belongs to the owner of this Loop (credential.holder "owner").');
  }
  return { mode, holder: 'owner' };
}

/** The Agent id of an Agent credential, else null. */
export function credentialAgentId(credential) {
  return credential?.mode === 'bot_dedicated' && typeof credential.holder === 'string' ? credential.holder.slice('agent:'.length) : null;
}

/**
 * Who uses a credential in a call that goes through the gateway, from its Access (lib/mcp/access-control.mjs):
 *   owner_session   the Owner's session or a local call without a key
 *   owners_agent    an Agent of the Owner
 *   other_person    the Agent of a person who borrows a connection from their own Loop (lib/people.mjs)
 */
export function credentialCallerOf(access) {
  if (!access || typeof access !== 'object') return { kind: 'unknown', agentId: null };
  if (access.lentTo) return { kind: 'other_person', agentId: null };
  const limited = access.agent?.noPersonalCredentials === true ? { noPersonal: true } : {};
  if (access.ownerSession === true || !access.agent) return { kind: 'owner_session', agentId: null };
  return { kind: 'owners_agent', agentId: access.agent.id || null, ...limited };
}

function useOf(caller, credential) {
  const mode = credential?.mode || 'org_shared';
  const kind = caller?.kind;
  if (mode === 'org_shared') return 'allow';
  if (mode === 'person_own') {
    if (caller?.noPersonal === true) return 'deny';
    if (credential?.holder !== undefined && credential.holder !== 'owner') return 'deny';
    return kind === 'owner_click' || kind === 'owner_session' || kind === 'owners_agent' || kind === 'loop' ? 'allow' : 'deny';
  }
  if (mode === 'bot_dedicated') {
    const agentId = credentialAgentId(credential);
    return kind === 'owners_agent' && agentId && caller.agentId === agentId ? 'allow' : 'deny';
  }
  if (mode === 'delegated_step_up') {
    if (kind === 'owner_click') return 'allow';
    return kind === 'owner_session' || kind === 'owners_agent' || kind === 'other_person' ? 'step_up' : 'deny';
  }
  return 'deny';
}

function refusal(c) {
  const mode = c.credential?.mode;
  if (mode === 'person_own') return `${c.label} is a personal credential of the owner of this Loop. Only the owner and the owner's own agents can use it.`;
  if (mode === 'bot_dedicated') return `${c.label} is the credential of one agent. Only that agent can use it.`;
  if (mode === 'delegated_step_up') return `${c.label} needs confirmation from the owner on the Loop web page for each use, and nobody can give it to this call.`;
  return `${c.label} cannot be used by this caller.`;
}

export function credentialsOfCall(conn, itemMetas = []) {
  const out = [];
  if (conn?.credential?.mode) out.push({ label: `The account of the connection "${conn.name || conn.id}"`, credential: conn.credential });
  for (const meta of itemMetas) {
    if (meta?.credential?.mode) out.push({ label: `The Vault item "${meta.key}"`, credential: meta.credential });
  }
  return out;
}

export async function credentialsOfConnectionCall(vault, conn, args = null) {
  const keys = new Set([...connectionSecretKeys(conn), ...(args ? findSecretRefs(args) : [])]);
  const metas = [];
  if (vault && typeof vault.getMeta === 'function') {
    for (const key of keys) {
      const meta = await vault.getMeta(key).catch(() => null);
      if (meta) metas.push(meta);
    }
  }
  return credentialsOfCall(conn, metas);
}

export function checkCredentialUse(caller, credentials) {
  let stepUp = null;
  for (const c of credentials) {
    const verdict = useOf(caller, c.credential);
    if (verdict === 'deny') {
      const message = caller?.noPersonal === true && c.credential?.mode === 'person_own'
        ? `${c.label} is a personal credential. This agent cannot use personal credentials. The owner can make the credential a Workspace credential, or use another agent for this job.`
        : refusal(c);
      return { ok: false, label: c.label, message };
    }
    if (verdict === 'step_up' && !stepUp) stepUp = c.label;
  }
  return stepUp ? { ok: true, stepUp } : { ok: true };
}

/**
 * What a change of the mode (to `input`, from the stored `before`) needs from the owner:
 *   'guard'     it makes a Step-up credential: a Vault PIN must exist (each use then asks for it)
 *   'password'  taking a Step-up away, or leaving an unreadable legacy mode: the Vault PIN, typed
 *   null        nothing more
 * Throws as normalizeCredential does for a mode that is not valid.
 */
export function credentialChangeNeeds(before, input) {
  const next = normalizeCredential(input);
  const beforeMode = before?.mode || 'org_shared';
  if (next?.mode === 'delegated_step_up') return beforeMode === 'delegated_step_up' ? null : 'guard';
  return beforeMode === 'delegated_step_up' || !CREDENTIAL_MODES.includes(beforeMode) ? 'password' : null;
}

export function credentialRefusedError(verdict) {
  return Object.assign(new Error(verdict.message), { status: 403, code: 'CREDENTIAL_NOT_YOURS', publicMessage: verdict.message });
}
