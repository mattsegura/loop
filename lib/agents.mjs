// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Agent identities: every MCP client that connects to Loop gets its own token,
// profile, gateway mode, management permission and secret grants.

import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { extractExplicitBearerToken } from './security.mjs';

const TOKEN_PREFIX = 'loop_';
const TOKEN_PATTERN = /^loop_[A-Za-z0-9_-]{43}$/;

export const DEFAULT_OAUTH_ACCESS_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 days (opaque & immediately revocable)
const MIN_OAUTH_ACCESS_TTL_SECONDS = 60;
const MAX_OAUTH_ACCESS_TTL_SECONDS = 365 * 24 * 60 * 60;

export function resolveOAuthAccessTtlSeconds(env = process.env) {
  const raw = Number.parseInt(String(env?.LOOP_OAUTH_ACCESS_TTL_SECONDS || ''), 10);
  if (Number.isInteger(raw) && raw >= MIN_OAUTH_ACCESS_TTL_SECONDS) {
    return Math.min(raw, MAX_OAUTH_ACCESS_TTL_SECONDS);
  }
  return DEFAULT_OAUTH_ACCESS_TTL_SECONDS;
}

export function agentTokenVaultKey(agentId) {
  return `__agent_token_${agentId}`;
}

export function generateAgentToken() {
  return TOKEN_PREFIX + randomBytes(32).toString('base64url');
}

export function isAgentTokenFormat(token) {
  return typeof token === 'string' && TOKEN_PATTERN.test(token);
}

/** Single canonical check for a Loop agent bearer token (`loop_<43 base64url chars>`). */
export const isLoopToken = isAgentTokenFormat;

/** The name of a computer, as the `loop` command on it says it (scripts/connect-agents.mjs). '' when it says none. */
export function computerNameOf(said) {
  const name = String(said ?? '').replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 40);
  return name === 'this machine' ? '' : name;
}

export function hashAgentToken(token) {
  return createHash('sha256').update(String(token), 'utf8').digest('hex');
}

export function tokenHint(token) {
  return `${TOKEN_PREFIX}…${String(token).slice(-4)}`;
}

// Gives the agent a fresh token: stores its hash for lookup and an encrypted copy
// in the vault so the dashboard can show connect snippets again later.
// Pass keepExisting: true (e.g. sibling OAuth sign-ins) so earlier instances stay signed in.
// `computer`: the name of the computer that the key goes to, when it said one.
export async function issueAgentToken(store, vault, agentId, { keepExisting = false, computer = '' } = {}) {
  const token = generateAgentToken();
  const nextHash = hashAgentToken(token);
  await vault.set(agentTokenVaultKey(agentId), token, 'Loop agent token');
  let tokenHashes = [];
  if (keepExisting && typeof store.getAgent === 'function') {
    const existing = await store.getAgent(agentId).catch(() => null);
    const prior = [];
    if (Array.isArray(existing?.tokenHashes)) prior.push(...existing.tokenHashes);
    if (existing?.tokenHash && !prior.includes(existing.tokenHash)) prior.push(existing.tokenHash);
    if (!prior.includes(nextHash)) prior.push(nextHash);
    tokenHashes = prior.slice(-20);
  }
  const agent = await store.updateAgent(agentId, {
    tokenHash: nextHash,
    tokenHashes,
    tokenHint: tokenHint(token),
    ...(computer ? { tokenPlaces: { [nextHash]: computer } } : {}),
  });
  return { agent, token };
}

export async function readAgentToken(vault, agentId) {
  try {
    return await vault.get(agentTokenVaultKey(agentId));
  } catch {
    return null;
  }
}

export function extractBearerToken(req) {
  return extractExplicitBearerToken(req);
}

// The key in an app's settings entry for Loop: in a header, an argument or a variable.
export function agentTokenIn({ headers = {}, args = [], env = {} }) {
  const texts = [...Object.values(headers), ...args, ...Object.values(env)];
  return texts.map((text) => String(text).split(/[\s=]/).pop()).find((word) => TOKEN_PATTERN.test(word)) ?? null;
}

export async function findAgentByToken(store, token, { now = Date.now() } = {}) {
  if (!isAgentTokenFormat(token)) return null;
  const wantedHex = hashAgentToken(token);
  const wanted = Buffer.from(wantedHex, 'hex');

  // O(1) indexed lookup via `workspace.db` (`ws_agent_tokens`) when the store supports it.
  if (typeof store?.findAgentByTokenHash === 'function') {
    const indexed = await store.findAgentByTokenHash(wantedHex, { now, includeDisabled: true }).catch(() => null);
    if (indexed) {
      const candidates = [];
      if (indexed.tokenHash) candidates.push(indexed.tokenHash);
      if (Array.isArray(indexed.tokenHashes)) {
        for (const h of indexed.tokenHashes) {
          if (h && h !== indexed.tokenHash) candidates.push(h);
        }
      }
      const expiries = indexed.tokenExpiries && typeof indexed.tokenExpiries === 'object' ? indexed.tokenExpiries : null;
      const agentExp = indexed.ephemeral && indexed.expiresAt ? Date.parse(indexed.expiresAt) : NaN;
      for (const hex of candidates) {
        const have = Buffer.from(hex, 'hex');
        if (have.length === wanted.length && timingSafeEqual(have, wanted)) {
          const exp = expiries ? Number(expiries[hex]) : NaN;
          if ((!Number.isFinite(exp) || exp > now) && (!Number.isFinite(agentExp) || agentExp > now)) {
            return indexed;
          }
        }
      }
    }
    // If the indexed ledger synced and has no valid row, return null in O(1) without scanning all agents.
    if (store._ledgerSynced === true) return null;
  }

  const shared = typeof store.listAgentsShared === 'function';
  const agents = shared ? await store.listAgentsShared() : await store.listAgents();
  let found = null;
  for (const agent of agents) {
    const expiries = agent.tokenExpiries && typeof agent.tokenExpiries === 'object' ? agent.tokenExpiries : null;
    const candidates = [];
    if (agent.tokenHash) candidates.push(agent.tokenHash);
    if (Array.isArray(agent.tokenHashes)) {
      for (const h of agent.tokenHashes) {
        if (h && h !== agent.tokenHash) candidates.push(h);
      }
    }
    for (const hex of candidates) {
      const have = Buffer.from(hex, 'hex');
      // Compare every candidate so timing does not reveal which agent matched.
      const matched = have.length === wanted.length && timingSafeEqual(have, wanted);
      if (matched) {
        const exp = expiries ? Number(expiries[hex]) : NaN;
        const agentExp = agent.ephemeral && agent.expiresAt ? Date.parse(agent.expiresAt) : NaN;
        if ((!Number.isFinite(exp) || exp > now) && (!Number.isFinite(agentExp) || agentExp > now)) {
          found = agent;
        }
      }
    }
  }
  return found && shared ? structuredClone(found) : found;
}

export function publicAgent(agent, extra = {}) {
  if (!agent) return null;
  const now = Date.now();
  const expiries = agent.tokenExpiries && typeof agent.tokenExpiries === 'object' ? agent.tokenExpiries : null;
  const isUnexpired = (h) => {
    if (!h) return false;
    const exp = expiries ? Number(expiries[h]) : NaN;
    return !Number.isFinite(exp) || exp > now;
  };
  const agentExpired = Boolean(agent.ephemeral && agent.expiresAt && Date.parse(agent.expiresAt) <= now);
  const hasLiveHash = !agentExpired && (isUnexpired(agent.tokenHash) ||
    (Array.isArray(agent.tokenHashes) && agent.tokenHashes.some((h) => isUnexpired(h))));
  const { tokenHash: _hash, tokenHashes: _hashes, tokenExpiries: _expiries, tokenIssuedAt: _issued, tokenPlaces: places, recallTokenHash: _recallHash, retiredKeys: _retired, ...rest } = agent;
  const computer = places?.[agent.tokenHash]; // where its newest key is in use
  // pending: the agent never called Loop (its connect link or key is not used yet). Only a caller that passes
  // lastSeenAt (the activity log) can say so; without it the flag is left out, not guessed.
  const pending = Object.hasOwn(extra, 'lastSeenAt') && !extra.lastSeenAt && !agent.lastSeenAt && !computer;
  return { ...rest, hasToken: Boolean(hasLiveHash), ...(computer ? { computer } : {}), ...extra, ...(pending ? { pending: true } : {}) };
}

// An agent may keep a separate budget for each actor (for example each person or bot that shares
// its token), but only up to this many at the same time. New actors after that share one budget.
const MAX_ACTOR_BUCKETS_PER_AGENT = 8;

// Per-agent (and optional per-actor) sliding-window call rate limiter to stop runaway autonomous loops.
//
// One limiter serves every workspace of the process. An agent id is unique only inside its workspace
// (it comes from the agent's name), so each bucket also has the workspace as its scope: same-named
// agents of two workspaces never share a budget. The state stays in memory on purpose (arch-v2
// step 1.8): a window is one minute, a restart only starts it again, and a write on each call would
// cost more than it gives. Buckets with no call in the window go at the next sweep, and at most
// `maxKeys` buckets stay (the least recently used go first).
export class AgentRateLimiter {
  constructor({ windowMs = 60_000, maxKeys = 100_000 } = {}) {
    this.windowMs = Math.max(1000, Number(windowMs) || 60_000);
    this.maxKeys = Number.isInteger(maxKeys) && maxKeys > 0 ? maxKeys : 100_000;
    this.buckets = new Map(); // bucketKey -> number[], least recently used first
    this.actorLabels = new Map(); // agentKey -> Set of actor labels with their own bucket
    this.bucketAgents = new Map(); // actor bucketKey -> agentKey, so eviction can forget its label
    this._nextSweepAt = 0;
  }

  _deleteBucket(key) {
    this.buckets.delete(key);
    const agentKey = this.bucketAgents.get(key);
    if (agentKey === undefined) return;
    this.bucketAgents.delete(key);
    const labels = this.actorLabels.get(agentKey);
    if (!labels) return;
    labels.delete(key.slice(agentKey.length + 4));
    if (labels.size === 0) this.actorLabels.delete(agentKey);
  }

  _sweep(now) {
    const cutoff = now - this.windowMs;
    for (const [key, stamps] of this.buckets) {
      if (stamps.length === 0 || stamps[stamps.length - 1] <= cutoff) this._deleteBucket(key);
    }
  }

  check(agent, now = Date.now(), { actor = null, scope = '' } = {}) {
    const limit = Number(agent?.rateLimitPerMin);
    if (!agent?.id || !Number.isInteger(limit) || limit <= 0) {
      return { allowed: true };
    }
    if (now >= this._nextSweepAt) {
      this._nextSweepAt = now + this.windowMs;
      this._sweep(now);
    }
    const cleanActor = typeof actor === 'string' && actor.trim() ? actor.trim().toLowerCase().slice(0, 64) : '';
    const agentKey = `${typeof scope === 'string' ? scope : ''}\u0000${agent.id}`;
    const cutoff = now - this.windowMs;

    // Always enforce the aggregate per-agent cap first so caller-supplied actor labels
    // can never multiply an agent's configured rateLimitPerMin budget.
    const prevAgent = this.buckets.get(agentKey) || [];
    const activeAgent = prevAgent.filter((ts) => ts > cutoff);
    if (activeAgent.length >= limit) {
      this.buckets.delete(agentKey);
      this.buckets.set(agentKey, activeAgent);
      const retryAfterSec = Math.max(1, Math.ceil((activeAgent[0] + this.windowMs - now) / 1000));
      return {
        allowed: false,
        limit,
        remaining: 0,
        retryAfterSec,
      };
    }

    // Optional tighter per-actor cap (only active when explicitly configured below limit).
    const rawActorLimit = Number(agent?.actorRateLimitPerMin);
    const hasTighterActorLimit =
      Boolean(cleanActor) && Number.isInteger(rawActorLimit) && rawActorLimit > 0 && rawActorLimit < limit;
    let actorBucketKey = null;
    let activeActor = null;
    if (hasTighterActorLimit) {
      let labels = this.actorLabels.get(agentKey);
      // Forget labels whose last call left the window, so they do not hold a slot.
      if (labels) {
        for (const label of labels) {
          const key = `${agentKey}::a:${label}`;
          const stamps = this.buckets.get(key);
          if (!stamps || stamps.length === 0 || stamps[stamps.length - 1] <= cutoff) this._deleteBucket(key);
        }
        labels = this.actorLabels.get(agentKey);
      }
      if (labels && labels.has(cleanActor)) {
        actorBucketKey = `${agentKey}::a:${cleanActor}`;
      } else if (!labels || labels.size < MAX_ACTOR_BUCKETS_PER_AGENT) {
        actorBucketKey = `${agentKey}::a:${cleanActor}`;
        if (!labels) {
          labels = new Set();
          this.actorLabels.set(agentKey, labels);
        }
        labels.add(cleanActor);
        this.bucketAgents.set(actorBucketKey, agentKey);
      } else {
        actorBucketKey = `${agentKey}::overflow`;
      }
      const prevActor = this.buckets.get(actorBucketKey) || [];
      activeActor = prevActor.filter((ts) => ts > cutoff);
      this.buckets.delete(actorBucketKey);
      if (activeActor.length >= rawActorLimit) {
        this.buckets.set(actorBucketKey, activeActor);
        const retryAfterSec = Math.max(1, Math.ceil((activeActor[0] + this.windowMs - now) / 1000));
        return {
          allowed: false,
          limit: rawActorLimit,
          remaining: 0,
          retryAfterSec,
        };
      }
      activeActor.push(now);
      this.buckets.set(actorBucketKey, activeActor);
    }

    // Delete and set agentKey last, so the aggregate bucket stays newest in LRU order.
    this.buckets.delete(agentKey);
    activeAgent.push(now);
    this.buckets.set(agentKey, activeAgent);
    while (this.buckets.size > this.maxKeys) {
      this._deleteBucket(this.buckets.keys().next().value);
    }
    const agentRemaining = Math.max(0, limit - activeAgent.length);
    const remaining = activeActor
      ? Math.min(agentRemaining, Math.max(0, rawActorLimit - activeActor.length))
      : agentRemaining;
    return { allowed: true, limit, remaining };
  }
}
