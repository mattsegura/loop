// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Background token refresh and credential health.
//
// Tokens were renewed only inside a tool call, so an idle OAuth grant ended without a sign and the
// failure showed in the middle of a task. This service visits the saved connections in the background:
//   - it renews an OAuth access token before its end, one connection at a time (a lock for each
//     connection, in this process and across processes on one data folder);
//   - after a failed renewal it waits (a cooldown that grows) and counts the consecutive failures;
//   - after 4 days of continuous failures it marks the connection "exhausted" and asks for a new sign-in;
//   - it runs the declarative credential test of the provider (lib/oauth-providers.mjs) or of the
//     connection type, and records what the provider said.
// Every result is written to the connection record (`credentialHealth`). Readiness stays a projection of
// that record (docs/gateway-foundation.md): Home and the catalog read it and call no provider.

import { API_HTTP_STATUS } from './api-common.mjs';
import { executeApiTransportTool } from './api-transports.mjs';
import {
  ensureFreshOAuthAccess,
  oauthRefreshWindowMs,
  persistRefreshedGrant,
  refreshOAuthToken,
  sameOAuthGrant,
} from './oauth.mjs';
import { findOAuthProviderForUrl } from './oauth-providers.mjs';
import { isSharedConnection } from './shared-connection.mjs';
import { API_TRANSPORTS, normalizedOriginOf, resolveTransportLoose } from './sink.mjs';
import { withRefreshLock } from './storage/refresh-lock.mjs';

export const CREDENTIAL_EXHAUSTED_AFTER_MS = 4 * 24 * 60 * 60 * 1000;
export const CREDENTIAL_SWEEP_INTERVAL_MS = 5 * 60 * 1000;
export const CREDENTIAL_COOLDOWN_MS = 5 * 60 * 1000;
export const CREDENTIAL_MAX_COOLDOWN_MS = 6 * 60 * 60 * 1000;
export const CREDENTIAL_TEST_INTERVAL_MS = 6 * 60 * 60 * 1000;
const TEST_TIMEOUT_MS = 10_000;
const TEST_MAX_BYTES = 64 * 1024;
const SIGN_IN_AGAIN = 'Sign in required.';
const EXHAUSTED_ERROR = 'Loop could not renew this sign-in for 4 days. Sign in again.';

// ---------------------------------------------------------------------------------------------------------
// Declarative credential tests.

// The test of a connection type, for a connection whose provider has none: one read with the saved
// credentials, through the same executor (and the same locks) as a tool call. `refusedStatus` are the
// answers that mean "the API refused these credentials".
export const CONNECTION_TYPE_TESTS = Object.freeze({
  // Generic root GET "/" probes often return 403 on valid keys for restricted routes; only 401 proves invalid credentials.
  rest: Object.freeze({ tool: 'rest_read', args: Object.freeze({ path: '', method: 'GET' }), refusedStatus: Object.freeze([401]) }),
  openapi: Object.freeze({ tool: 'rest_read', args: Object.freeze({ path: '', method: 'GET' }), as: 'rest', refusedStatus: Object.freeze([401]) }),
  graphql: Object.freeze({ tool: 'graphql_query', args: Object.freeze({ query: '{ __typename }' }), refusedStatus: Object.freeze([401]) }),
});

function jsonAt(value, path) {
  let current = value;
  for (const part of String(path).split('.')) {
    if (current === null || typeof current !== 'object' || !Object.hasOwn(current, part)) return undefined;
    current = current[part];
  }
  return current;
}

/**
 * The verdict of a provider test (the `test` of lib/oauth-providers.mjs) for one answer:
 *   ok            the answer is what the test expects;
 *   invalid       the provider refused the credentials (401, 403, or an expected status whose body says no);
 *   inconclusive  anything else (no answer, a limit, a server error): it says nothing about the credentials.
 * @param {{ expect: { status: number[], jsonEquals?: { path: string, value: unknown }, jsonAbsent?: string } }} test
 * @param {{ status: number, json?: unknown }} answer
 * @returns {'ok'|'invalid'|'inconclusive'}
 */
const TRANSIENT_PROVIDER_ERROR_RE = /\b(?:rate[_-]?limit(?:ed)?|too[_-]?many[_-]?requests|service[_-]?unavailable|temporarily[_-]?unavailable|internal[_-]?error|timeout|timed[_-]?out|overloaded)\b/i;

export function evaluateCredentialTest(test, answer) {
  const status = Number(answer?.status) || 0;
  if (status === 401) return 'invalid';
  if (status === 403) return 'inconclusive';
  const expect = test?.expect || {};
  if (!Array.isArray(expect.status) || !expect.status.includes(status)) return 'inconclusive';
  if (expect.jsonEquals && jsonAt(answer.json, expect.jsonEquals.path) !== expect.jsonEquals.value) {
    const errText = typeof answer.json?.error === 'string' ? answer.json.error : JSON.stringify(answer.json?.error || '');
    return TRANSIENT_PROVIDER_ERROR_RE.test(errText) ? 'inconclusive' : 'invalid';
  }
  if (expect.jsonAbsent) {
    const found = jsonAt(answer.json, expect.jsonAbsent);
    if (found !== undefined && found !== null && !(Array.isArray(found) && found.length === 0)) {
      const errText = typeof found === 'string' ? found : JSON.stringify(found);
      return TRANSIENT_PROVIDER_ERROR_RE.test(errText) ? 'inconclusive' : 'invalid';
    }
  }
  return 'ok';
}

/**
 * The declarative test that applies to a connection, or null:
 *   { kind: 'provider', provider, test }  the test of the provider of its host, for its OAuth grant;
 *   { kind: 'connection_type', test }     the test of its transport (REST, OpenAPI, GraphQL).
 * options: { env, deploymentOAuthApps } for the hosts that the deployment adds to a provider.
 */
export function credentialTestFor(conn, options = {}) {
  const origin = normalizedOriginOf(conn?.url);
  if (!origin) return null;
  if (conn.oauth?.accessTokenVaultKey) {
    const provider = findOAuthProviderForUrl(conn.url, { env: options.env ?? process.env, apps: options.deploymentOAuthApps ?? null });
    // A token goes only to the origin of its connection, so the test must be at that origin.
    if (provider?.test && new URL(provider.test.url).origin.toLowerCase() === origin) {
      return { kind: 'provider', provider: provider.id, test: provider.test };
    }
  }
  const transport = resolveTransportLoose(conn);
  if (API_TRANSPORTS.has(transport) && Object.hasOwn(CONNECTION_TYPE_TESTS, transport)) {
    const hasCredentials = Boolean(conn.oauth?.accessTokenVaultKey) || Object.keys(conn.headers || {}).length > 0 || /\{\{vault:|%7B%7Bvault/i.test(conn.url || '');
    if (hasCredentials) return { kind: 'connection_type', test: CONNECTION_TYPE_TESTS[transport] };
  }
  return null;
}

async function runProviderTest({ conn, vault, policy, test, fetchImpl, oauthOptions }) {
  const access = await ensureFreshOAuthAccess(conn, vault, oauthOptions);
  if (access.state !== 'ready') return { verdict: 'inconclusive', status: 0, oauth: access.oauth };
  const url = new URL(test.url);
  const send = fetchImpl || policy.createFetchForUrl(url, { allowedOrigin: url.origin, returnRedirect: true, maxResponseBytes: TEST_MAX_BYTES });
  let res;
  try {
    res = await send(url.href, {
      method: test.method,
      headers: {
        Accept: 'application/json',
        ...test.headers,
        ...(test.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        Authorization: `Bearer ${access.accessToken}`,
      },
      ...(test.body !== undefined ? { body: JSON.stringify(test.body) } : {}),
      redirect: 'manual',
      signal: AbortSignal.timeout(TEST_TIMEOUT_MS),
    });
  } catch {
    return { verdict: 'inconclusive', status: 0, oauth: access.oauth };
  }
  const json = await res.json().catch(() => null);
  return { verdict: evaluateCredentialTest(test, { status: res.status, json }), status: res.status, oauth: access.oauth };
}

async function runConnectionTypeTest({ conn, vault, policy, test, fetchImpl, apiExecutor, oauthOptions }) {
  let result;
  try {
    result = await apiExecutor({
      conn: test.as ? { ...conn, transport: test.as } : conn,
      toolName: test.tool,
      args: { ...test.args },
      vault,
      outboundPolicy: policy,
      signal: AbortSignal.timeout(TEST_TIMEOUT_MS),
      oauth: oauthOptions,
      ...(fetchImpl ? { fetchImpl } : {}),
    });
  } catch (err) {
    // Loop itself did not send the request (a Vault binding): that says nothing about the credentials.
    if (err?.code === 'VAULT_SINK_MISMATCH') return { verdict: 'inconclusive', status: 0 };
    const status = Number(err?.status) || 0;
    if (err?.code === 'OAUTH_SIGN_IN_REQUIRED') return { verdict: 'invalid', status: 401 };
    return { verdict: test.refusedStatus.includes(status) ? 'invalid' : 'inconclusive', status };
  }
  const status = Number(result?.[API_HTTP_STATUS]) || 0;
  if (!status) return { verdict: 'inconclusive', status: 0 };
  if (test.refusedStatus.includes(status)) return { verdict: 'invalid', status };
  if (status === 429 || status >= 500) return { verdict: 'inconclusive', status };
  return { verdict: 'ok', status };
}

// ---------------------------------------------------------------------------------------------------------
// The service.

function iso(ms) {
  return new Date(ms).toISOString();
}

function timeOf(value) {
  const ms = typeof value === 'string' ? Date.parse(value) : NaN;
  return Number.isFinite(ms) ? ms : null;
}

// How long to wait after `failures` consecutive failures: the base, doubled for each failure after the
// first, at most the maximum, and never less than what the provider asked for (Retry-After).
export function credentialCooldownMs(failures, { baseMs = CREDENTIAL_COOLDOWN_MS, maxMs = CREDENTIAL_MAX_COOLDOWN_MS, retryAfterMs = 0 } = {}) {
  const count = Math.max(1, Math.min(Number(failures) || 1, 30));
  const grown = Math.min(baseMs * 2 ** (count - 1), maxMs);
  return Math.max(grown, Number(retryAfterMs) || 0);
}

function eligible(conn) {
  if (!conn || conn.enabled === false) return 'disabled';
  const transport = resolveTransportLoose(conn);
  if (transport === 'stdio' || transport === 'hub') return 'not_remote';
  if (!normalizedOriginOf(conn.url)) return 'no_address';
  if (isSharedConnection(conn)) return 'shared';
  return null;
}

/**
 * @param {object} deps
 * @param {object} deps.store            Connection store: list, get, updateIf.
 * @param {object} deps.vault
 * @param {object|Function} deps.policy  The outbound policy of the workspace, or a function that gives it.
 * @param {Function} [deps.now]
 * @param {number} [deps.intervalMs]     Time between sweeps of start().
 * @param {number} [deps.cooldownMs]     Base wait after a failed renewal.
 * @param {number} [deps.maxCooldownMs]
 * @param {number} [deps.exhaustedAfterMs]
 * @param {number} [deps.testIntervalMs] Time between credential tests of one connection.
 * @param {number} [deps.concurrency]    Connections visited at the same time.
 * @param {Function} [deps.fetchImpl]    For tests: the fetch of credential tests.
 * @param {Function} [deps.apiExecutor]  For tests: the executor of connection-type tests.
 * @param {object} [deps.oauthOptions]   { env, deploymentOAuthApps, network } for lib/oauth.mjs.
 * @param {Function} [deps.onChange]     Called with the saved connection after a health write.
 */
export function createCredentialRefreshService({
  store,
  vault,
  policy,
  now = Date.now,
  intervalMs = CREDENTIAL_SWEEP_INTERVAL_MS,
  cooldownMs = CREDENTIAL_COOLDOWN_MS,
  maxCooldownMs = CREDENTIAL_MAX_COOLDOWN_MS,
  exhaustedAfterMs = CREDENTIAL_EXHAUSTED_AFTER_MS,
  testIntervalMs = CREDENTIAL_TEST_INTERVAL_MS,
  concurrency = 4,
  fetchImpl = null,
  apiExecutor = executeApiTransportTool,
  oauthOptions = {},
  onChange = null,
  onTelemetry = null,
} = {}) {
  if (!store || typeof store.list !== 'function' || typeof store.get !== 'function' || typeof store.updateIf !== 'function') {
    throw new Error('The credential refresh service needs a connection store with list, get and updateIf.');
  }
  const policyNow = () => (typeof policy === 'function' ? policy() : policy);
  const lockDir = typeof vault?.dir === 'string' && vault.dir ? vault.dir : null;
  const inFlight = new Map();
  let sweeping = null;
  let timer = null;
  let stopped = false;

  const oauthFor = (conn) => {
    const p = policyNow();
    return {
      env: oauthOptions.env,
      deploymentOAuthApps: oauthOptions.deploymentOAuthApps,
      network: oauthOptions.network || p.oauthNetwork(conn.url),
      selfIdentity: p.selfIdentity ?? null,
      now,
    };
  };

  // The time before its end at which the sweep renews a token: earlier than a tool call does (so that a
  // call seldom waits for a renewal), and more than one sweep interval, so no token ends between two sweeps.
  const refreshAheadMs = (oauth) => {
    const ttlMs = Number(oauth?.ttlMs);
    const byTtl = Number.isFinite(ttlMs) && ttlMs > 0 ? Math.min(Math.max(ttlMs * 0.2, 5 * 60_000), 30 * 60_000) : 10 * 60_000;
    const ahead = Math.max(byTtl, intervalMs * 2, oauthRefreshWindowMs(oauth));
    return Number.isFinite(ttlMs) && ttlMs > 0 ? Math.min(ahead, Math.max(ttlMs / 2, oauthRefreshWindowMs(oauth))) : ahead;
  };

  // The health of the credentials that the connection has now. A record of another grant says nothing.
  const healthOf = (conn) => {
    const h = conn.credentialHealth;
    if (!h || typeof h !== 'object') return null;
    return (h.grantId || null) === (conn.oauth?.grantId || null) ? h : null;
  };

  const save = async (conn, health, extra = {}) => {
    const sameCredentials = (latest) => (conn.oauth ? sameOAuthGrant(latest, conn.oauth) : !latest.oauth && latest.url === conn.url);
    const saved = await store.updateIf(conn.id, sameCredentials, {
      ...extra,
      credentialHealth: { ...health, checkedAt: iso(now()), ...(conn.oauth?.grantId ? { grantId: conn.oauth.grantId } : {}) },
    }).catch(() => null);
    if (saved) {
      try { onChange?.(saved); } catch { /* A listener never stops the sweep. */ }
    }
    return saved;
  };

  const failed = async (conn, health, { check, reason, retryAfterMs = 0 }) => {
    const at = now();
    const failures = (Number(health?.failures) || 0) + 1;
    const firstFailureAt = timeOf(health?.firstFailureAt) ?? at;
    const base = {
      check,
      reason: String(reason || 'refresh_failed'),
      failures,
      firstFailureAt: iso(firstFailureAt),
      lastFailureAt: iso(at),
      ...(health?.lastOkAt ? { lastOkAt: health.lastOkAt } : {}),
      ...(health?.testedAt ? { testedAt: health.testedAt } : {}),
    };
    if (at - firstFailureAt >= exhaustedAfterMs) {
      await save(conn, { ...base, status: 'exhausted', detail: EXHAUSTED_ERROR }, { authRequired: true, lastError: EXHAUSTED_ERROR });
      try { onTelemetry?.({ event: 'credential_refresh_exhausted', conn, reason: base.reason, failures }); } catch { /* ignore */ }
      return 'exhausted';
    }
    await save(conn, {
      ...base,
      status: 'failing',
      nextAttemptAt: iso(at + credentialCooldownMs(failures, { baseMs: cooldownMs, maxMs: maxCooldownMs, retryAfterMs })),
    });
    if (failures === 1) {
      try { onTelemetry?.({ event: 'credential_refresh_failed', conn, reason: base.reason, failures }); } catch { /* ignore */ }
    }
    return 'failed';
  };

  // Renews the grant of `conn`. Returns { outcome, conn } with the connection as it is after the write.
  const renew = async (conn, health) => {
    let terminal = null;
    let problem = null;
    let grantChanged = false;
    const refreshed = await refreshOAuthToken(conn, vault, {
      ...oauthFor(conn),
      store,
      onRevoked: (code) => { terminal = String(code || 'invalid_grant'); },
      onClientRejected: () => { problem = { reason: 'client_rejected' }; },
      onRefreshError: (detail) => { problem = { reason: detail?.kind || 'refresh_failed', retryAfterMs: detail?.retryAfterMs || 0 }; },
      onGrantChanged: () => { grantChanged = true; },
    });
    if (grantChanged) return { outcome: 'changed', conn };
    if (refreshed) {
      const wasAsking = health?.status === 'exhausted' || health?.status === 'failing';
      const okHealth = { status: 'ok', check: 'refresh', failures: 0, lastOkAt: iso(now()), ...(health?.testedAt ? { testedAt: health.testedAt } : {}), checkedAt: iso(now()), ...(refreshed.grantId ? { grantId: refreshed.grantId } : {}) };
      const shouldClearAuth = conn.authRequired === true || (wasAsking && health.status === 'exhausted');
      const kept = await persistRefreshedGrant(store, vault, conn, refreshed, {
        credentialHealth: okHealth,
        ...(shouldClearAuth ? { authRequired: false, lastError: null } : {}),
      });
      if (!kept) return { outcome: 'changed', conn };
      const latest = await store.get(conn.id).catch(() => null);
      if (latest) {
        try { onChange?.(latest); } catch { /* A listener never stops the sweep. */ }
      }
      if (wasAsking) {
        try { onTelemetry?.({ event: 'credential_refresh_recovered', conn: latest || conn, wasAsking: true }); } catch { /* ignore */ }
      }
      return { outcome: 'refreshed', conn: latest || { ...conn, oauth: refreshed, credentialHealth: okHealth } };
    }
    if (terminal) {
      // The provider said that the grant is at its end: no later attempt can renew it.
      const cleanReason = terminal.replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 40) || 'invalid_grant';
      await save(conn, {
        status: 'revoked',
        check: 'refresh',
        reason: cleanReason,
        failures: (Number(health?.failures) || 0) + 1,
        lastFailureAt: iso(now()),
        ...(health?.lastOkAt ? { lastOkAt: health.lastOkAt } : {}),
      }, { authRequired: true, lastError: SIGN_IN_AGAIN });
      try { onTelemetry?.({ event: 'credential_revoked', conn, reason: cleanReason, failures: (Number(health?.failures) || 0) + 1 }); } catch { /* ignore */ }
      return { outcome: 'revoked', conn };
    }
    const outcome = await failed(conn, health, { check: 'refresh', reason: problem?.reason || 'refresh_unavailable', retryAfterMs: problem?.retryAfterMs });
    return { outcome, conn };
  };

  const runTest = async (conn, spec) => {
    const p = policyNow();
    const persist = (refreshed) => persistRefreshedGrant(store, vault, conn, refreshed);
    if (spec.kind === 'provider') {
      return runProviderTest({ conn, vault, policy: p, test: spec.test, fetchImpl, oauthOptions: { ...oauthFor(conn), store, persist } });
    }
    return runConnectionTypeTest({ conn, vault, policy: p, test: spec.test, fetchImpl, apiExecutor, oauthOptions: { ...oauthFor(conn), store } });
  };

  const visitLocked = async (id, { force = false, test: wantTest = true } = {}) => {
    let conn = await store.get(id).catch(() => null);
    const skip = eligible(conn);
    if (skip) return { id, action: 'skipped', reason: skip };
    let health = healthOf(conn);
    const wasInvalid = health?.status === 'invalid';
    const at = now();
    const report = { id, action: 'none' };

    // 1. The OAuth grant.
    const oauth = conn.oauth;
    if (oauth?.refreshTokenVaultKey && oauth.tokenEndpoint) {
      // Another caller renewed the grant after the last failure (a tool call): the failures are over.
      if (health?.status === 'failing' && Number(oauth.issuedAt) > (timeOf(health.lastFailureAt) ?? Infinity)) {
        const saved = await save(conn, { status: 'ok', check: 'refresh', failures: 0, lastOkAt: iso(Number(oauth.issuedAt)), ...(health.testedAt ? { testedAt: health.testedAt } : {}) });
        if (saved) { conn = saved; health = healthOf(conn); }
      }
      const terminal = health?.status === 'exhausted' || health?.status === 'revoked';
      const cooling = health?.status === 'failing' && (timeOf(health.nextAttemptAt) ?? 0) > at;
      const expiresAt = Number(oauth.expiresAt);
      const due = Number.isFinite(expiresAt) && expiresAt > 0 && expiresAt - at <= refreshAheadMs(oauth);
      if (terminal && !force) return { id, action: 'skipped', reason: health.status };
      if (cooling && !force) return { id, action: 'skipped', reason: 'cooldown' };
      if (due || force || health?.status === 'failing') {
        const renewed = await renew(conn, health);
        report.action = renewed.outcome;
        if (renewed.outcome !== 'refreshed') return report;
        conn = renewed.conn;
        health = healthOf(conn);
      }
    } else if ((health?.status === 'exhausted' || health?.status === 'revoked') && !force) {
      return { id, action: 'skipped', reason: health.status };
    }

    // 2. The declarative credential test.
    const spec = wantTest ? credentialTestFor(conn, oauthOptions) : null;
    const testedAt = timeOf(health?.testedAt);
    if (!spec || (!force && testedAt !== null && at - testedAt < testIntervalMs)) return report;
    let result = await runTest(conn, spec);
    if (result.verdict === 'invalid' && spec.kind === 'provider' && conn.oauth?.refreshTokenVaultKey && report.action !== 'refreshed') {
      // The provider refused a token that is not at its end: renew it once, then ask again.
      const renewed = await renew(conn, health);
      if (renewed.outcome !== 'refreshed') return { ...report, action: renewed.outcome, test: 'invalid' };
      conn = renewed.conn;
      health = healthOf(conn);
      report.action = 'refreshed';
      result = await runTest(conn, spec);
    }
    const stamp = { check: 'test', testedAt: iso(now()), ...(health?.lastOkAt ? { lastOkAt: health.lastOkAt } : {}) };
    report.test = result.verdict;
    if (result.verdict === 'ok') {
      const clearInvalid = Boolean(conn.oauth && (wasInvalid || health?.status === 'invalid'));
      await save(
        conn,
        { ...stamp, status: 'ok', failures: 0, lastOkAt: iso(now()) },
        clearInvalid ? { authRequired: false, lastError: null } : {},
      );
      if (clearInvalid) {
        try { onTelemetry?.({ event: 'credential_health_recovered', conn }); } catch { /* ignore */ }
      }
    } else if (result.verdict === 'invalid') {
      const reason = `http_${result.status || 0}`;
      const text = `${conn.name || conn.id} refused the saved sign-in (HTTP ${result.status || 'error'}).`;
      await save(
        conn,
        { ...stamp, status: 'invalid', reason, failures: (Number(health?.failures) || 0) + 1, lastFailureAt: iso(now()), detail: text },
        conn.oauth ? { authRequired: true, lastError: SIGN_IN_AGAIN } : {},
      );
      if (!wasInvalid) {
        try { onTelemetry?.({ event: 'credential_health_invalid', conn, reason }); } catch { /* ignore */ }
      }
    } else if (health) {
      // No verdict: keep what was known, and wait a full interval before the next test.
      await save(conn, { ...health, testedAt: stamp.testedAt });
    } else {
      await save(conn, { status: 'ok', check: 'none', failures: 0, testedAt: stamp.testedAt });
    }
    return report;
  };

  // One visit of one connection at a time: in this process (a shared promise) and across processes on
  // one data folder (a lease that another process does not wait for).
  const visit = (id, options = {}) => {
    const running = inFlight.get(id);
    if (running) return running;
    const run = withRefreshLock(lockDir, `credential:${id}`, () => visitLocked(id, options), { waitMs: 0, leaseMs: 90_000 })
      .catch((err) => {
        if (err?.code === 'REFRESH_LOCK_TIMEOUT') return { id, action: 'skipped', reason: 'locked' };
        return { id, action: 'error', reason: String(err?.code || 'unexpected_error') };
      })
      .finally(() => {
        if (inFlight.get(id) === run) inFlight.delete(id);
      });
    inFlight.set(id, run);
    return run;
  };

  const sweep = () => {
    if (sweeping) return sweeping;
    sweeping = (async () => {
      const conns = await store.list().catch(() => []);
      const ids = conns.filter((c) => !eligible(c) && (c.oauth || credentialTestFor(c, oauthOptions))).map((c) => c.id);
      const results = [];
      let next = 0;
      const worker = async () => {
        while (next < ids.length && !stopped) {
          const id = ids[next];
          next += 1;
          results.push(await visit(id));
        }
      };
      await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, ids.length)) }, worker));
      const count = (action) => results.filter((r) => r.action === action).length;
      return {
        at: iso(now()),
        visited: results.length,
        refreshed: count('refreshed'),
        failed: count('failed'),
        exhausted: count('exhausted'),
        revoked: count('revoked'),
        skipped: count('skipped'),
        results,
      };
    })().finally(() => { sweeping = null; });
    return sweeping;
  };

  return {
    sweep,
    /** Renews and tests one connection now, whatever its cooldown or its last state says. */
    checkConnection: (id) => visit(id, { force: true }),
    /** Renews one connection when its token is at its end; no credential test. */
    refreshConnection: (id, { force = false } = {}) => visit(id, { force, test: false }),
    start({ delayMs = 30_000 } = {}) {
      if (timer || stopped) return;
      const tick = () => { sweep().catch(() => {}); };
      const first = setTimeout(() => {
        tick();
        timer = setInterval(tick, intervalMs);
        timer.unref?.();
      }, delayMs);
      first.unref?.();
      timer = first;
    },
    // Stops the timer and waits a short time for a visit that is in progress; a slow provider never
    // holds a shutdown.
    async stop({ waitMs = 2_000 } = {}) {
      stopped = true;
      if (timer) {
        clearTimeout(timer);
        clearInterval(timer);
        timer = null;
      }
      const pending = [...inFlight.values(), ...(sweeping ? [sweeping] : [])];
      if (pending.length === 0) return;
      let waitTimer = null;
      await Promise.race([
        Promise.allSettled(pending),
        new Promise((resolve) => { waitTimer = setTimeout(resolve, waitMs); waitTimer.unref?.(); }),
      ]);
      if (waitTimer) clearTimeout(waitTimer);
    },
  };
}
