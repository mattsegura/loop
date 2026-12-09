// Item 24: the background token refresh (a lock for each connection, a cooldown, a counter of
// consecutive failures, "exhausted" after 4 days of continuous failures) and the declarative credential
// tests, whose results go to the connection record so that readiness is a read of that record.

import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { API_HTTP_STATUS } from '../lib/api-common.mjs';
import { executeApiTransportTool } from '../lib/api-transports.mjs';
import { connectionReadiness } from '../lib/connection-readiness.mjs';
import {
  CONNECTION_TYPE_TESTS,
  CREDENTIAL_EXHAUSTED_AFTER_MS,
  createCredentialRefreshService,
  credentialCooldownMs,
  credentialTestFor,
  evaluateCredentialTest,
} from '../lib/credential-refresh.mjs';
import { getOAuthProvider } from '../lib/oauth-providers.mjs';
import { LoopStore } from '../lib/store.mjs';
import { withRefreshLock } from '../lib/storage/refresh-lock.mjs';

const TOKEN_ENDPOINT = 'https://auth.provider.example/token';
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const GMAIL_ENV = { LOOP_OAUTH_GMAIL_CLIENT_ID: 'deploy-gmail-client', LOOP_OAUTH_GMAIL_CLIENT_SECRET: 'deploy-gmail-secret' };
const GMAIL_PROFILE = 'https://gmail.googleapis.com/gmail/v1/users/me/profile';

let grantCount = 0;

async function tempDir(t, name) {
  const dir = await mkdtemp(path.join(os.tmpdir(), `loop-${name}-`));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

function memoryVault(dir = null) {
  const items = new Map();
  return {
    ...(dir ? { dir } : {}),
    items,
    deleted: [],
    async get(key) { return items.get(key) ?? null; },
    async set(key, value) { items.set(key, value); },
    async delete(key) { this.deleted.push(key); items.delete(key); },
    async getMeta() { return null; },
  };
}

// The token endpoint. `answer(call, count)` gives { status, body, headers }, or throws.
function tokenNetwork(answer = () => ({ body: { access_token: `access-renewed-${Date.now()}`, expires_in: 3600 } })) {
  const calls = [];
  const net = {
    calls,
    answer,
    assertUrl: (raw) => new URL(raw),
    async fetch(url, init = {}) {
      const call = { url: String(url), body: new URLSearchParams(init.body || '') };
      calls.push(call);
      const a = await net.answer(call, calls.length);
      return new Response(JSON.stringify(a.body ?? {}), { status: a.status ?? 200, headers: { 'Content-Type': 'application/json', ...(a.headers || {}) } });
    },
  };
  return net;
}

const serverError = () => ({ status: 500, body: { error: 'server_error' } });

// A store, a Vault and a clock that the test moves.
async function world(t, name, { lockDir = false } = {}) {
  const dir = await tempDir(t, name);
  const store = new LoopStore(dir);
  const vault = memoryVault(lockDir ? dir : null);
  const clock = { ms: Date.now() };
  const network = tokenNetwork();
  const service = (extra = {}) => createCredentialRefreshService({
    store,
    vault,
    policy: { selfIdentity: null },
    now: () => clock.ms,
    oauthOptions: { network, env: GMAIL_ENV },
    ...extra,
  });
  return { dir, store, vault, clock, network, service };
}

// Adds a connection with an OAuth grant whose access token ends `expiresInMs` after the clock.
async function addGrant({ store, vault, clock }, { expiresInMs = MINUTE, name = 'Mail', transport = 'http', url = 'https://mcp.provider.example/mcp', oauth = {}, ...connExtra } = {}) {
  grantCount += 1;
  const added = await store.add({ name, transport, url, ...connExtra });
  const tag = String(grantCount).padStart(8, '0');
  const grant = {
    grantId: `${tag}-0000-4000-8000-000000000000`,
    clientId: 'client-1',
    clientOrigin: 'static',
    issuer: 'https://auth.provider.example',
    tokenEndpoint: TOKEN_ENDPOINT,
    boundOrigin: new URL(url).origin,
    accessTokenVaultKey: `__oauth_access_${added.id}_${tag}`,
    refreshTokenVaultKey: `__oauth_refresh_${added.id}_${tag}`,
    ttlMs: HOUR,
    issuedAt: clock.ms - HOUR + expiresInMs,
    expiresAt: clock.ms + expiresInMs,
    ...oauth,
  };
  await vault.set(grant.accessTokenVaultKey, `access-old-${tag}`);
  if (grant.refreshTokenVaultKey) await vault.set(grant.refreshTokenVaultKey, `refresh-${tag}`);
  return store.update(added.id, { oauth: grant });
}

const healthOf = async (store, id) => (await store.get(id)).credentialHealth;

// ---------------------------------------------------------------------------------------------------------
// The sweep.

test('sweep: a token near its end is renewed in the background; a token with time left is not', async (t) => {
  const w = await world(t, 'sweep');
  const due = await addGrant(w, { name: 'Due', expiresInMs: MINUTE });
  const fresh = await addGrant(w, { name: 'Fresh', url: 'https://mcp.other.example/mcp', expiresInMs: 50 * MINUTE });
  w.network.answer = () => ({ body: { access_token: 'access-renewed-1', refresh_token: 'refresh-rotated-1', expires_in: 3600 } });
  const oldRefresh = await w.vault.get(due.oauth.refreshTokenVaultKey);
  const changes = [];

  const summary = await w.service({ onChange: (conn) => { changes.push(conn.id); } }).sweep();
  assert.equal(summary.visited, 2);
  assert.equal(summary.refreshed, 1);
  assert.equal(summary.failed, 0);
  assert.deepEqual(summary.results.find((r) => r.id === fresh.id), { id: fresh.id, action: 'none' });

  assert.equal(w.network.calls.length, 1);
  assert.equal(w.network.calls[0].url, TOKEN_ENDPOINT);
  assert.equal(w.network.calls[0].body.get('grant_type'), 'refresh_token');
  assert.equal(w.network.calls[0].body.get('refresh_token'), oldRefresh);
  assert.equal(await w.vault.get(due.oauth.accessTokenVaultKey), 'access-renewed-1');
  assert.equal(await w.vault.get(due.oauth.refreshTokenVaultKey), 'refresh-rotated-1');

  const saved = await w.store.get(due.id);
  assert.ok(saved.oauth.expiresAt > Date.now() + 50 * MINUTE, 'the record has the new end time');
  assert.equal(saved.oauth.grantId, due.oauth.grantId);
  const health = saved.credentialHealth;
  assert.equal(health.status, 'ok');
  assert.equal(health.check, 'refresh');
  assert.equal(health.failures, 0);
  assert.equal(health.grantId, due.oauth.grantId);
  assert.equal(health.lastOkAt, new Date(w.clock.ms).toISOString());
  assert.equal(health.firstFailureAt, undefined);
  assert.deepEqual(changes, [due.id]);
  assert.equal((await w.store.get(fresh.id)).credentialHealth, undefined, 'a connection with nothing to tell gets no write');
});

test('sweep: it visits remote connections that are on and have credentials, and no others', async (t) => {
  const w = await world(t, 'eligible');
  const off = await addGrant(w, { name: 'Off', enabled: false });
  const local = await w.store.add({ name: 'Local', transport: 'stdio', command: 'npx', args: ['-y', 'some-server'] });
  const open = await w.store.add({ name: 'Open API', transport: 'rest', url: 'https://open.example.com/v1' });
  const summary = await w.service().sweep();
  assert.equal(summary.visited, 0);
  assert.equal(w.network.calls.length, 0);
  const service = w.service();
  assert.deepEqual(await service.refreshConnection(off.id), { id: off.id, action: 'skipped', reason: 'disabled' });
  assert.deepEqual(await service.refreshConnection(local.id), { id: local.id, action: 'skipped', reason: 'not_remote' });
  assert.deepEqual(await service.refreshConnection(open.id), { id: open.id, action: 'none' });
  assert.deepEqual(await service.refreshConnection('conn_missing'), { id: 'conn_missing', action: 'skipped', reason: 'disabled' });
  assert.throws(() => createCredentialRefreshService({ store: {}, vault: w.vault }), /needs a connection store with list, get and updateIf/);
});

// ---------------------------------------------------------------------------------------------------------
// Cooldown and the counter of consecutive failures.

test('cooldown: the wait doubles for each consecutive failure, has a maximum, and respects Retry-After', () => {
  const opts = { baseMs: 5 * MINUTE, maxMs: 6 * HOUR };
  assert.equal(credentialCooldownMs(1, opts), 5 * MINUTE);
  assert.equal(credentialCooldownMs(2, opts), 10 * MINUTE);
  assert.equal(credentialCooldownMs(3, opts), 20 * MINUTE);
  assert.equal(credentialCooldownMs(7, opts), 320 * MINUTE);
  assert.equal(credentialCooldownMs(8, opts), 6 * HOUR);
  assert.equal(credentialCooldownMs(5000, opts), 6 * HOUR);
  assert.equal(credentialCooldownMs(0, opts), 5 * MINUTE);
  assert.equal(credentialCooldownMs(1, { ...opts, retryAfterMs: HOUR }), HOUR);
  assert.equal(credentialCooldownMs(1, { ...opts, retryAfterMs: 1000 }), 5 * MINUTE);
});

test('failures: a failed renewal starts a cooldown and counts; no request goes out during the cooldown', async (t) => {
  const w = await world(t, 'cooldown');
  const conn = await addGrant(w);
  w.network.answer = serverError;
  const service = w.service({ cooldownMs: MINUTE, maxCooldownMs: HOUR });
  const start = w.clock.ms;

  const first = await service.sweep();
  assert.equal(first.failed, 1);
  let health = await healthOf(w.store, conn.id);
  assert.equal(health.status, 'failing');
  assert.equal(health.check, 'refresh');
  assert.equal(health.reason, 'http_error');
  assert.equal(health.failures, 1);
  assert.equal(health.firstFailureAt, new Date(start).toISOString());
  assert.equal(health.lastFailureAt, new Date(start).toISOString());
  assert.equal(health.nextAttemptAt, new Date(start + MINUTE).toISOString());
  assert.equal(w.network.calls.length, 1);
  const saved = await w.store.get(conn.id);
  assert.ok(!saved.authRequired, 'a short failure does not ask the owner for a sign-in');
  assert.equal(await w.vault.get(conn.oauth.refreshTokenVaultKey) !== null, true, 'the refresh token stays');

  // Inside the cooldown: skipped, and the record does not change.
  w.clock.ms = start + 30_000;
  const cooling = await service.sweep();
  assert.equal(cooling.skipped, 1);
  assert.deepEqual(cooling.results, [{ id: conn.id, action: 'skipped', reason: 'cooldown' }]);
  assert.equal(w.network.calls.length, 1);
  assert.deepEqual(await healthOf(w.store, conn.id), health);

  // After the cooldown: the next attempt, the next count, a longer wait. The first failure time stays.
  w.clock.ms = start + MINUTE + 1;
  await service.sweep();
  health = await healthOf(w.store, conn.id);
  assert.equal(w.network.calls.length, 2);
  assert.equal(health.failures, 2);
  assert.equal(health.firstFailureAt, new Date(start).toISOString());
  assert.equal(health.nextAttemptAt, new Date(w.clock.ms + 2 * MINUTE).toISOString());

  w.clock.ms += 2 * MINUTE + 1;
  await service.sweep();
  health = await healthOf(w.store, conn.id);
  assert.equal(health.failures, 3);
  assert.equal(health.nextAttemptAt, new Date(w.clock.ms + 4 * MINUTE).toISOString());

  // A network error counts the same way.
  w.network.answer = () => { throw new Error('ECONNREFUSED'); };
  w.clock.ms += 4 * MINUTE + 1;
  await service.sweep();
  health = await healthOf(w.store, conn.id);
  assert.equal(health.failures, 4);
  assert.equal(health.reason, 'network');
});

test('failures: a success ends the sequence; the next failure starts a new one', async (t) => {
  const w = await world(t, 'recover');
  const conn = await addGrant(w);
  const service = w.service({ cooldownMs: MINUTE });
  w.network.answer = serverError;
  await service.sweep();
  w.clock.ms += MINUTE + 1;
  await service.sweep();
  assert.equal((await healthOf(w.store, conn.id)).failures, 2);

  // The provider is back. The new token ends in one minute, so the sweep visits it again later.
  w.network.answer = () => ({ body: { access_token: 'access-back', expires_in: 60 } });
  w.clock.ms += 2 * MINUTE + 1;
  const back = await service.sweep();
  assert.equal(back.refreshed, 1);
  let health = await healthOf(w.store, conn.id);
  assert.equal(health.status, 'ok');
  assert.equal(health.failures, 0);
  assert.equal(health.firstFailureAt, undefined);
  assert.equal(health.nextAttemptAt, undefined);
  assert.equal(health.lastOkAt, new Date(w.clock.ms).toISOString());

  w.network.answer = serverError;
  w.clock.ms += DAY;
  await service.sweep();
  health = await healthOf(w.store, conn.id);
  assert.equal(health.status, 'failing');
  assert.equal(health.failures, 1, 'the count starts again');
  assert.equal(health.firstFailureAt, new Date(w.clock.ms).toISOString(), 'the 4 days start again');
});

test('failures: a provider that asks for a wait (Retry-After) gets it', async (t) => {
  const w = await world(t, 'retry-after');
  const conn = await addGrant(w);
  w.network.answer = () => ({ status: 429, headers: { 'Retry-After': '600' }, body: { error: 'slow_down' } });
  await w.service({ cooldownMs: MINUTE }).sweep();
  const health = await healthOf(w.store, conn.id);
  assert.equal(health.status, 'failing');
  assert.equal(health.reason, 'rate_limited');
  assert.equal(health.failures, 1);
  assert.equal(health.nextAttemptAt, new Date(w.clock.ms + 10 * MINUTE).toISOString(), 'ten minutes, not the base of one minute');
});

test('failures: a renewal by a tool call after the last failure ends the sequence without a request', async (t) => {
  const w = await world(t, 'tool-renewed');
  const conn = await addGrant(w);
  const service = w.service({ cooldownMs: HOUR });
  w.network.answer = serverError;
  await service.sweep();
  assert.equal((await healthOf(w.store, conn.id)).status, 'failing');

  // A tool call renewed the grant (lib/oauth.mjs): the same grant, a later issue time.
  w.clock.ms += MINUTE;
  const current = await w.store.get(conn.id);
  await w.store.update(conn.id, { oauth: { ...current.oauth, issuedAt: w.clock.ms, expiresAt: w.clock.ms + HOUR } });
  const summary = await service.sweep();
  assert.equal(w.network.calls.length, 1, 'no new request');
  assert.equal(summary.results[0].action, 'none');
  const health = await healthOf(w.store, conn.id);
  assert.equal(health.status, 'ok');
  assert.equal(health.failures, 0);
});

// ---------------------------------------------------------------------------------------------------------
// Exhausted after 4 days.

test('exhausted: after 4 days of continuous failures the connection is "exhausted" and asks for a sign-in', async (t) => {
  assert.equal(CREDENTIAL_EXHAUSTED_AFTER_MS, 4 * DAY);
  const w = await world(t, 'exhausted');
  const conn = await addGrant(w);
  w.network.answer = serverError;
  const service = w.service({ cooldownMs: HOUR, maxCooldownMs: 6 * HOUR });
  const start = w.clock.ms;

  await service.sweep();
  let health = await healthOf(w.store, conn.id);
  let attempts = 1;
  while (health.status === 'failing') {
    assert.ok(Date.parse(health.lastFailureAt) - start < 4 * DAY, 'failing, not exhausted, before 4 days');
    assert.ok(!(await w.store.get(conn.id)).authRequired);
    w.clock.ms = Date.parse(health.nextAttemptAt) + 1;
    await service.sweep();
    attempts += 1;
    health = await healthOf(w.store, conn.id);
    assert.ok(attempts < 100, 'the sequence ends');
  }

  assert.equal(health.status, 'exhausted');
  assert.ok(w.clock.ms - start >= 4 * DAY);
  assert.ok(w.clock.ms - start < 4 * DAY + 6 * HOUR + 1000, 'at the first attempt after 4 days');
  assert.equal(health.failures, attempts);
  assert.equal(w.network.calls.length, attempts);
  assert.equal(health.firstFailureAt, new Date(start).toISOString());
  assert.equal(health.detail, 'Loop could not renew this sign-in for 4 days. Sign in again.');
  const saved = await w.store.get(conn.id);
  assert.equal(saved.authRequired, true);
  assert.equal(saved.lastError, 'Loop could not renew this sign-in for 4 days. Sign in again.');
  assert.ok(await w.vault.get(conn.oauth.refreshTokenVaultKey), 'Loop keeps the tokens: the provider did not end the grant');

  // An exhausted connection gets no more attempts.
  w.clock.ms += 2 * DAY;
  const later = await service.sweep();
  assert.deepEqual(later.results, [{ id: conn.id, action: 'skipped', reason: 'exhausted' }]);
  assert.equal(w.network.calls.length, attempts);

  // Readiness reads the record: no request.
  const readiness = connectionReadiness({ ...saved, tools: [{ name: 'x', enabled: true }] });
  assert.equal(readiness.state, 'needs_sign_in');
  assert.equal(readiness.label, 'Sign-in expired');
  assert.equal(readiness.action, 'sign_in');
  assert.equal(readiness.credentialHealth.status, 'exhausted');
  assert.equal(w.network.calls.length, attempts);

  // The owner asks for a check when the provider is back: the connection works again.
  w.network.answer = () => ({ body: { access_token: 'access-back', expires_in: 3600 } });
  const checked = await service.checkConnection(conn.id);
  assert.equal(checked.action, 'refreshed');
  const healed = await w.store.get(conn.id);
  assert.equal(healed.credentialHealth.status, 'ok');
  assert.equal(healed.credentialHealth.failures, 0);
  assert.equal(healed.authRequired, false);
  assert.ok(!healed.lastError);
});

test('exhausted: failures with a pause of less than 4 days between the first and the last do not exhaust', async (t) => {
  const w = await world(t, 'not-exhausted');
  const conn = await addGrant(w);
  w.network.answer = serverError;
  const service = w.service({ cooldownMs: HOUR, maxCooldownMs: 6 * HOUR });
  await service.sweep();
  w.clock.ms += 4 * DAY - MINUTE;
  await service.sweep();
  const health = await healthOf(w.store, conn.id);
  assert.equal(health.status, 'failing');
  assert.equal(health.failures, 2);
  w.clock.ms = Date.parse(health.nextAttemptAt) + 1;
  await service.sweep();
  assert.equal((await healthOf(w.store, conn.id)).status, 'exhausted');
});

test('exhausted: a new sign-in starts with a clean record', async (t) => {
  const w = await world(t, 'new-grant');
  const conn = await addGrant(w);
  w.network.answer = serverError;
  const service = w.service({ cooldownMs: HOUR, exhaustedAfterMs: 0 });
  await service.sweep();
  assert.equal((await healthOf(w.store, conn.id)).status, 'exhausted');

  // The owner signs in again: another grant.
  const newKey = `__oauth_access_${conn.id}_newgrant`;
  const newRefresh = `__oauth_refresh_${conn.id}_newgrant`;
  await w.vault.set(newKey, 'access-new-grant');
  await w.vault.set(newRefresh, 'refresh-new-grant');
  const signedIn = await w.store.update(conn.id, {
    oauth: { ...conn.oauth, grantId: 'ffffffff-0000-4000-8000-00000000000f', accessTokenVaultKey: newKey, refreshTokenVaultKey: newRefresh, expiresAt: w.clock.ms + MINUTE },
    authRequired: false,
    lastError: null,
  });
  assert.equal(signedIn.credentialHealth, undefined, 'the health of the old grant does not stay');

  w.network.answer = () => ({ body: { access_token: 'access-renewed', expires_in: 3600 } });
  const summary = await w.service().sweep();
  assert.equal(summary.refreshed, 1);
  assert.equal(w.network.calls.at(-1).body.get('refresh_token'), 'refresh-new-grant');
  assert.equal((await healthOf(w.store, conn.id)).status, 'ok');
});

test('revoked: a grant that the provider ended is not tried again, and the connection asks for a sign-in', async (t) => {
  const w = await world(t, 'revoked');
  const conn = await addGrant(w);
  w.network.answer = () => ({ status: 400, body: { error: 'invalid_grant' } });
  const service = w.service();
  const summary = await service.sweep();
  assert.equal(summary.revoked, 1);
  const saved = await w.store.get(conn.id);
  assert.equal(saved.credentialHealth.status, 'revoked');
  assert.equal(saved.credentialHealth.reason, 'invalid_grant');
  assert.equal(saved.authRequired, true);
  assert.equal(saved.lastError, 'Sign in required.');
  assert.ok(w.vault.deleted.includes(conn.oauth.refreshTokenVaultKey));
  assert.equal(connectionReadiness(saved).state, 'needs_sign_in');

  w.clock.ms += DAY;
  const again = await service.sweep();
  assert.deepEqual(again.results, [{ id: conn.id, action: 'skipped', reason: 'revoked' }]);
  assert.equal(w.network.calls.length, 1);
});

// ---------------------------------------------------------------------------------------------------------
// The lock of a connection.

test('lock: concurrent visits of one connection in one process make one token request', async (t) => {
  const w = await world(t, 'lock-process');
  const conn = await addGrant(w);
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  w.network.answer = async () => { await gate; return { body: { access_token: 'access-once', expires_in: 3600 } }; };
  const service = w.service();

  const visits = [service.refreshConnection(conn.id), service.refreshConnection(conn.id), service.sweep(), service.sweep()];
  assert.equal(visits[2], visits[3], 'one sweep at a time');
  release();
  const [a, b, summary] = await Promise.all(visits);
  assert.equal(w.network.calls.length, 1);
  assert.equal(a.action, 'refreshed');
  assert.deepEqual(b, a);
  assert.equal(summary.refreshed, 1);
});

test('lock: two processes on one data folder do not renew one connection at the same time', async (t) => {
  const w = await world(t, 'lock-folder', { lockDir: true });
  const conn = await addGrant(w);
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  w.network.answer = async () => { await gate; return { body: { access_token: 'access-once', expires_in: 3600 } }; };

  // Two services stand for two Loop processes with the same data folder.
  const one = w.service();
  const two = w.service();
  const first = one.refreshConnection(conn.id);
  const second = await two.refreshConnection(conn.id);
  assert.deepEqual(second, { id: conn.id, action: 'skipped', reason: 'locked' }, 'the second process does not wait and does not renew');
  release();
  assert.equal((await first).action, 'refreshed');
  assert.equal(w.network.calls.length, 1);

  // The lock is free again after the visit. The lock of one connection does not hold another connection.
  const other = await addGrant(w, { name: 'Other', url: 'https://mcp.other.example/mcp' });
  let inside = null;
  await withRefreshLock(w.dir, `credential:${conn.id}`, async () => {
    inside = {
      same: await two.refreshConnection(conn.id, { force: true }),
      other: await two.refreshConnection(other.id),
    };
  });
  assert.deepEqual(inside.same, { id: conn.id, action: 'skipped', reason: 'locked' });
  assert.equal(inside.other.action, 'refreshed');
  assert.equal((await two.refreshConnection(conn.id, { force: true })).action, 'refreshed');
});

test('lock: a record that got another grant during the renewal keeps that grant', async (t) => {
  const w = await world(t, 'lock-changed');
  const conn = await addGrant(w);
  const newKey = `__oauth_access_${conn.id}_other`;
  w.network.answer = async () => {
    await w.vault.set(newKey, 'access-of-new-sign-in');
    await w.store.update(conn.id, { oauth: { ...conn.oauth, grantId: 'eeeeeeee-0000-4000-8000-00000000000e', accessTokenVaultKey: newKey, refreshTokenVaultKey: null } });
    return { body: { access_token: 'access-late', expires_in: 3600 } };
  };
  const result = await w.service().refreshConnection(conn.id);
  assert.equal(result.action, 'changed');
  const saved = await w.store.get(conn.id);
  assert.equal(saved.oauth.grantId, 'eeeeeeee-0000-4000-8000-00000000000e');
  assert.equal(saved.credentialHealth, undefined);
  assert.equal(await w.vault.get(newKey), 'access-of-new-sign-in');
});

// ---------------------------------------------------------------------------------------------------------
// Declarative credential tests.

test('declarative test: the verdict of an answer', () => {
  const gmail = getOAuthProvider('gmail').test;
  assert.equal(evaluateCredentialTest(gmail, { status: 200, json: { emailAddress: 'a@example.com' } }), 'ok');
  assert.equal(evaluateCredentialTest(gmail, { status: 401, json: {} }), 'invalid');
  assert.equal(evaluateCredentialTest(gmail, { status: 403, json: {} }), 'inconclusive');
  for (const status of [0, 404, 429, 500, 503]) {
    assert.equal(evaluateCredentialTest(gmail, { status, json: null }), 'inconclusive', String(status));
  }
  // Slack answers HTTP 200 for a refused token: the body decides.
  const slack = getOAuthProvider('slack').test;
  assert.equal(evaluateCredentialTest(slack, { status: 200, json: { ok: true, user: 'u' } }), 'ok');
  assert.equal(evaluateCredentialTest(slack, { status: 200, json: { ok: false, error: 'invalid_auth' } }), 'invalid');
  assert.equal(evaluateCredentialTest(slack, { status: 200, json: null }), 'invalid');
  // Linear (GraphQL): an "errors" list in an HTTP 200 answer is a refusal.
  const linear = getOAuthProvider('linear').test;
  assert.equal(evaluateCredentialTest(linear, { status: 200, json: { data: { viewer: { id: '1' } } } }), 'ok');
  assert.equal(evaluateCredentialTest(linear, { status: 200, json: { data: null, errors: [{ message: 'auth' }] } }), 'invalid');
  assert.equal(evaluateCredentialTest(linear, { status: 200, json: { data: {}, errors: [] } }), 'ok');
  // A test with a nested path.
  const nested = { expect: { status: [200], jsonEquals: { path: 'data.active', value: true } } };
  assert.equal(evaluateCredentialTest(nested, { status: 200, json: { data: { active: true } } }), 'ok');
  assert.equal(evaluateCredentialTest(nested, { status: 200, json: { data: {} } }), 'invalid');
  assert.equal(evaluateCredentialTest({}, { status: 200 }), 'inconclusive');
});

test('declarative test: which test applies to a connection', () => {
  const oauth = { accessTokenVaultKey: '__oauth_access_x', refreshTokenVaultKey: '__oauth_refresh_x' };
  const env = {};
  const gmail = credentialTestFor({ transport: 'rest', url: 'https://gmail.googleapis.com/gmail/v1', oauth }, { env });
  assert.equal(gmail.kind, 'provider');
  assert.equal(gmail.provider, 'gmail');
  assert.equal(gmail.test.url, GMAIL_PROFILE);

  // A provider test goes only to the origin of the connection. An MCP server of the operator that
  // signs in with Google gets no Gmail request with its token.
  const operatorHost = credentialTestFor(
    { transport: 'http', url: 'https://mail-mcp.example.com/mcp', oauth },
    { env: { ...GMAIL_ENV, LOOP_OAUTH_GMAIL_HOSTS: 'mail-mcp.example.com' } },
  );
  assert.equal(operatorHost, null);

  // The test of the connection type.
  const keyed = credentialTestFor({ transport: 'rest', url: 'https://api.example.com/v1', headers: { 'X-Api-Key': '{{vault:K}}' } }, { env });
  assert.deepEqual(keyed, { kind: 'connection_type', test: CONNECTION_TYPE_TESTS.rest });
  assert.equal(credentialTestFor({ transport: 'graphql', url: 'https://api.example.com/graphql', headers: { Authorization: 'Bearer {{vault:K}}' } }, { env }).test.tool, 'graphql_query');
  assert.equal(credentialTestFor({ transport: 'openapi', url: 'https://api.example.com/v1', oauth }, { env }).test.as, 'rest');
  assert.equal(credentialTestFor({ transport: 'rest', url: 'https://api.example.com/v1?key={{vault:K}}' }, { env }).kind, 'connection_type');
  // Nothing to test: no credentials, an MCP server without a provider test, a local program.
  assert.equal(credentialTestFor({ transport: 'rest', url: 'https://open.example.com/v1', headers: {} }, { env }), null);
  assert.equal(credentialTestFor({ transport: 'http', url: 'https://mcp.example.com/mcp', oauth }, { env }), null);
  assert.equal(credentialTestFor({ transport: 'stdio', command: 'npx' }, { env }), null);
  assert.equal(credentialTestFor(null, { env }), null);
  assert.deepEqual([...CONNECTION_TYPE_TESTS.rest.refusedStatus], [401]);
  assert.deepEqual([...CONNECTION_TYPE_TESTS.openapi.refusedStatus], [401]);
  assert.deepEqual([...CONNECTION_TYPE_TESTS.graphql.refusedStatus], [401]);
});

function gmailGrant(w, extra = {}) {
  return addGrant(w, {
    name: 'Gmail',
    transport: 'rest',
    url: 'https://gmail.googleapis.com/gmail/v1',
    expiresInMs: 50 * MINUTE,
    oauth: { provider: 'gmail', clientOrigin: 'deployment', clientId: 'deploy-gmail-client', issuer: 'https://accounts.google.com', tokenEndpoint: 'https://oauth2.googleapis.com/token' },
    ...extra,
  });
}

// The API of the provider, for its credential test.
function providerApi(answer) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url: String(url), method: init.method, headers: init.headers || {}, body: init.body ?? null });
    const a = await answer(calls.at(-1), calls.length);
    return new Response(JSON.stringify(a.body ?? {}), { status: a.status ?? 200, headers: { 'Content-Type': 'application/json' } });
  };
  return { calls, fetchImpl };
}

test('provider test: the result goes to the record, and the test runs once in each interval', async (t) => {
  const w = await world(t, 'provider-ok');
  const conn = await gmailGrant(w);
  const api = providerApi(() => ({ status: 200, body: { emailAddress: 'a@example.com' } }));
  const service = w.service({ fetchImpl: api.fetchImpl, testIntervalMs: 6 * HOUR });

  const summary = await service.sweep();
  assert.equal(summary.results[0].test, 'ok');
  assert.equal(api.calls.length, 1);
  assert.equal(api.calls[0].url, GMAIL_PROFILE);
  assert.equal(api.calls[0].method, 'GET');
  assert.equal(api.calls[0].headers.Authorization, `Bearer ${await w.vault.get(conn.oauth.accessTokenVaultKey)}`);
  assert.equal(w.network.calls.length, 0, 'the token was not due');
  let health = await healthOf(w.store, conn.id);
  assert.equal(health.status, 'ok');
  assert.equal(health.check, 'test');
  assert.equal(health.testedAt, new Date(w.clock.ms).toISOString());
  assert.equal(health.lastOkAt, new Date(w.clock.ms).toISOString());

  // Readiness is a read of the record.
  const readiness = connectionReadiness({ ...(await w.store.get(conn.id)), tools: [{ name: 'x', enabled: true }] });
  assert.deepEqual(readiness.credentialHealth, { status: 'ok', checkedAt: health.checkedAt });
  assert.equal(api.calls.length, 1);

  // Inside the interval: no test. After it: the next test.
  const keepTokenFresh = async () => {
    const current = await w.store.get(conn.id);
    await w.store.update(conn.id, { oauth: { ...current.oauth, expiresAt: w.clock.ms + 50 * MINUTE } });
  };
  w.clock.ms += HOUR;
  await keepTokenFresh();
  await service.sweep();
  assert.equal(api.calls.length, 1, 'inside the interval: no test');
  w.clock.ms += 5 * HOUR + 1;
  await keepTokenFresh();
  const next = await service.sweep();
  assert.equal(next.results[0].test, 'ok');
  assert.equal(api.calls.length, 2);
  health = await healthOf(w.store, conn.id);
  assert.equal(health.status, 'ok');
  assert.equal(health.testedAt, new Date(w.clock.ms).toISOString());
  assert.equal(w.network.calls.length, 0);
});

test('provider test: a token near its end is renewed first, and the test uses the new token', async (t) => {
  const w = await world(t, 'provider-renew-first');
  const conn = await gmailGrant(w, { expiresInMs: MINUTE });
  w.network.answer = () => ({ body: { access_token: 'access-second', expires_in: 3600 } });
  const api = providerApi(() => ({ status: 200, body: {} }));
  const summary = await w.service({ fetchImpl: api.fetchImpl }).sweep();
  assert.deepEqual(summary.results[0], { id: conn.id, action: 'refreshed', test: 'ok' });
  assert.equal(w.network.calls.length, 1);
  assert.equal(w.network.calls[0].url, 'https://oauth2.googleapis.com/token');
  assert.equal(w.network.calls[0].body.get('client_secret'), 'deploy-gmail-secret', 'the app of the deployment renews the grant');
  assert.equal(api.calls.length, 1);
  assert.equal(api.calls[0].headers.Authorization, 'Bearer access-second');
  const health = await healthOf(w.store, conn.id);
  assert.equal(health.status, 'ok');
  assert.equal(health.check, 'test');
});

test('provider test: a refused token is renewed once; a second refusal marks the sign-in invalid', async (t) => {
  // The provider refuses the old token and takes the new one.
  const w = await world(t, 'provider-renew');
  const conn = await gmailGrant(w);
  w.network.answer = () => ({ body: { access_token: 'access-renewed', expires_in: 3600 } });
  const api = providerApi((call) => (call.headers.Authorization === 'Bearer access-renewed' ? { status: 200, body: {} } : { status: 401, body: {} }));
  const summary = await w.service({ fetchImpl: api.fetchImpl }).sweep();
  assert.deepEqual(summary.results[0], { id: conn.id, action: 'refreshed', test: 'ok' });
  assert.equal(api.calls.length, 2);
  assert.equal(w.network.calls.length, 1);
  assert.equal((await healthOf(w.store, conn.id)).status, 'ok');
  assert.ok(!(await w.store.get(conn.id)).authRequired);

  // The provider refuses the new token too (the owner removed the access of the app).
  const w2 = await world(t, 'provider-invalid');
  const conn2 = await gmailGrant(w2);
  w2.network.answer = () => ({ body: { access_token: 'access-renewed', expires_in: 3600 } });
  const api2 = providerApi(() => ({ status: 401, body: { error: 'invalid_token' } }));
  const service2 = w2.service({ fetchImpl: api2.fetchImpl });
  const summary2 = await service2.sweep();
  assert.equal(summary2.results[0].test, 'invalid');
  assert.equal(api2.calls.length, 2);
  assert.equal(w2.network.calls.length, 1, 'one renewal');
  const saved = await w2.store.get(conn2.id);
  assert.equal(saved.credentialHealth.status, 'invalid');
  assert.equal(saved.credentialHealth.check, 'test');
  assert.equal(saved.credentialHealth.reason, 'http_401');
  assert.equal(saved.credentialHealth.detail, 'Gmail refused the saved sign-in (HTTP 401).');
  assert.equal(saved.authRequired, true);
  assert.equal(connectionReadiness(saved).state, 'needs_sign_in');
  // Inside the interval the sweep does not ask the provider again.
  await service2.sweep();
  assert.equal(api2.calls.length, 2);
});

test('provider test: a previously invalid OAuth connection clears authRequired and lastError when a later test passes', async (t) => {
  const w = await world(t, 'provider-recover-invalid');
  const conn = await gmailGrant(w);
  let answer = { status: 401, body: { error: 'invalid_token' } };
  w.network.answer = () => ({ body: { access_token: 'access-renewed', expires_in: 3600 } });
  const api = providerApi(() => answer);
  const service = w.service({ fetchImpl: api.fetchImpl, testIntervalMs: HOUR });

  // First sweep: provider refuses both old and renewed token -> invalid + authRequired + lastError.
  const first = await service.sweep();
  assert.equal(first.results[0].test, 'invalid');
  let saved = await w.store.get(conn.id);
  assert.equal(saved.credentialHealth.status, 'invalid');
  assert.equal(saved.authRequired, true);
  assert.ok(saved.lastError);
  assert.equal(connectionReadiness(saved).state, 'needs_sign_in');

  // Later sweep (no refresh needed): provider accepts the token again -> clears authRequired and lastError.
  answer = { status: 200, body: { emailAddress: 'a@example.com' } };
  w.clock.ms += HOUR + 1;
  await w.store.update(conn.id, { oauth: { ...saved.oauth, expiresAt: w.clock.ms + 50 * MINUTE } });
  const second = await service.sweep();
  assert.equal(second.results[0].test, 'ok');
  assert.equal(second.results[0].action, 'none');
  saved = await w.store.get(conn.id);
  assert.equal(saved.credentialHealth.status, 'ok');
  assert.equal(saved.credentialHealth.failures, 0);
  assert.equal(saved.authRequired, false);
  assert.equal(saved.lastError, null);
  assert.notEqual(connectionReadiness({ ...saved, tools: [{ name: 'x', enabled: true }] }).state, 'needs_sign_in');

  // Also when checkConnection(id) refreshes first and then passes the declarative test after an invalid state.
  const w2 = await world(t, 'provider-recover-forced');
  const conn2 = await gmailGrant(w2);
  let answer2 = { status: 401, body: {} };
  w2.network.answer = () => ({ body: { access_token: 'access-renewed-2', expires_in: 3600 } });
  const api2 = providerApi(() => answer2);
  const service2 = w2.service({ fetchImpl: api2.fetchImpl, testIntervalMs: HOUR });
  await service2.sweep();
  let saved2 = await w2.store.get(conn2.id);
  assert.equal(saved2.credentialHealth.status, 'invalid');
  assert.equal(saved2.authRequired, true);
  assert.ok(saved2.lastError);

  answer2 = { status: 200, body: { emailAddress: 'a@example.com' } };
  const forced = await service2.checkConnection(conn2.id);
  assert.equal(forced.action, 'refreshed');
  assert.equal(forced.test, 'ok');
  saved2 = await w2.store.get(conn2.id);
  assert.equal(saved2.credentialHealth.status, 'ok');
  assert.equal(saved2.credentialHealth.failures, 0);
  assert.equal(saved2.authRequired, false);
  assert.equal(saved2.lastError, null);
});

test('provider test: an answer that says nothing about the credentials keeps what the record had', async (t) => {
  const w = await world(t, 'provider-inconclusive');
  const conn = await gmailGrant(w);
  let answer = { status: 200, body: {} };
  const api = providerApi(() => answer);
  const service = w.service({ fetchImpl: api.fetchImpl, testIntervalMs: HOUR });
  await service.sweep();
  const okAt = (await healthOf(w.store, conn.id)).lastOkAt;

  for (const next of [{ status: 500 }, { status: 429 }, { status: 404 }]) {
    answer = next;
    w.clock.ms += HOUR + 1;
    // Keep the token away from its end, so that only the test runs.
    const current = await w.store.get(conn.id);
    await w.store.update(conn.id, { oauth: { ...current.oauth, expiresAt: w.clock.ms + 50 * MINUTE } });
    const summary = await service.sweep();
    assert.equal(summary.results[0].test, 'inconclusive', String(next.status));
    const saved = await w.store.get(conn.id);
    assert.equal(saved.credentialHealth.status, 'ok', String(next.status));
    assert.equal(saved.credentialHealth.lastOkAt, okAt);
    assert.equal(saved.credentialHealth.testedAt, new Date(w.clock.ms).toISOString());
    assert.ok(!saved.authRequired);
  }
  // The provider cannot be reached.
  w.clock.ms += HOUR + 1;
  const current = await w.store.get(conn.id);
  await w.store.update(conn.id, { oauth: { ...current.oauth, expiresAt: w.clock.ms + 50 * MINUTE } });
  const offline = w.service({ fetchImpl: async () => { throw new Error('ENOTFOUND'); }, testIntervalMs: HOUR });
  assert.equal((await offline.sweep()).results[0].test, 'inconclusive');
  assert.equal((await healthOf(w.store, conn.id)).status, 'ok');
});

test('connection-type test: a REST key is tested through the API executor, and a refusal shows in readiness', async (t) => {
  const w = await world(t, 'type-test');
  const conn = await w.store.add({ name: 'Pay', transport: 'rest', url: 'https://api.example.com/v1', headers: { 'X-Api-Key': '{{vault:PAY_KEY}}' } });
  const seen = [];
  let status = 200;
  const apiExecutor = async (opts) => {
    seen.push(opts);
    return { content: [], isError: status >= 400, [API_HTTP_STATUS]: status };
  };
  const service = w.service({ apiExecutor, testIntervalMs: HOUR });

  const first = await service.sweep();
  assert.deepEqual(first.results, [{ id: conn.id, action: 'none', test: 'ok' }]);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].toolName, 'rest_read');
  assert.deepEqual(seen[0].args, { path: '', method: 'GET' });
  assert.equal(seen[0].conn.id, conn.id);
  assert.equal(seen[0].vault, w.vault);
  let saved = await w.store.get(conn.id);
  assert.equal(saved.credentialHealth.status, 'ok');
  assert.equal(saved.credentialHealth.grantId, undefined);
  const base = { ...saved, tools: [{ name: 'rest_read', enabled: true }] };
  const before = connectionReadiness(base);
  assert.equal(before.credentialHealth.status, 'ok');

  // The API refuses the key.
  status = 401;
  w.clock.ms += HOUR + 1;
  await service.sweep();
  saved = await w.store.get(conn.id);
  assert.equal(saved.credentialHealth.status, 'invalid');
  assert.equal(saved.credentialHealth.reason, 'http_401');
  assert.equal(saved.credentialHealth.failures, 1);
  assert.ok(!saved.authRequired, 'a key has no sign-in to ask for');
  const refused = connectionReadiness({ ...saved, tools: base.tools });
  assert.equal(refused.state, 'token_rejected');
  assert.equal(refused.label, 'Token rejected');
  assert.equal(refused.action, 'credentials');
  assert.equal(refused.ready, false);

  // A server error says nothing; the key that works again clears the state.
  status = 503;
  w.clock.ms += HOUR + 1;
  await service.sweep();
  assert.equal((await healthOf(w.store, conn.id)).status, 'invalid');
  status = 200;
  w.clock.ms += HOUR + 1;
  await service.sweep();
  saved = await w.store.get(conn.id);
  assert.equal(saved.credentialHealth.status, 'ok');
  assert.equal(saved.credentialHealth.failures, 0);
  assert.equal(connectionReadiness({ ...saved, tools: base.tools }).state, before.state);

  // A refusal by Loop itself (a Vault binding) is not a verdict of the API.
  const blocked = w.service({
    testIntervalMs: HOUR,
    apiExecutor: async () => { throw Object.assign(new Error('bound to another destination'), { status: 403, code: 'VAULT_SINK_MISMATCH' }); },
  });
  w.clock.ms += HOUR + 1;
  assert.equal((await blocked.sweep()).results[0].test, 'inconclusive');
  assert.equal((await healthOf(w.store, conn.id)).status, 'ok');

  // A new address is another API: the health of the old one does not stay.
  const movedConn = await w.store.update(conn.id, { url: 'https://api.other.example/v1' });
  assert.equal(movedConn.credentialHealth, undefined);
});

test('connection-type test: with the real executor, the test request has the saved key and reads the base address', async (t) => {
  const hits = [];
  let status = 401;
  const srv = http.createServer((req, res) => {
    hits.push({ method: req.method, url: req.url, key: req.headers['x-api-key'] });
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end('{}');
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => { srv.closeAllConnections?.(); srv.close(r); }));
  const origin = `http://127.0.0.1:${srv.address().port}`;

  const w = await world(t, 'type-real');
  await w.vault.set('PAY_KEY', 'pay-key-0123456789abcdef');
  const conn = await w.store.add({ name: 'Pay', transport: 'rest', url: `${origin}/v1`, headers: { 'X-Api-Key': '{{vault:PAY_KEY}}' } });
  const service = w.service({
    testIntervalMs: HOUR,
    apiExecutor: (opts) => executeApiTransportTool({ ...opts, outboundPolicy: undefined }),
  });
  assert.equal((await service.sweep()).results[0].test, 'invalid');
  assert.deepEqual(hits, [{ method: 'GET', url: '/v1', key: 'pay-key-0123456789abcdef' }]);
  assert.equal((await healthOf(w.store, conn.id)).status, 'invalid');

  status = 200;
  assert.equal((await service.checkConnection(conn.id)).test, 'ok', 'a check on request does not wait for the interval');
  assert.equal((await healthOf(w.store, conn.id)).status, 'ok');
});

// ---------------------------------------------------------------------------------------------------------
// Readiness and the record.

test('readiness: a projection of the health in the record, with no health for a record that has none', () => {
  const base = { id: 'c', name: 'Mail', transport: 'http', url: 'https://mcp.provider.example/mcp', enabled: true, tools: [{ name: 'send', enabled: true }] };
  const plain = connectionReadiness(base);
  assert.equal(Object.hasOwn(plain, 'credentialHealth'), false);

  const health = (status) => ({ status, checkedAt: '2026-12-01T00:00:00.000Z', failures: 3 });
  const ok = connectionReadiness({ ...base, credentialHealth: health('ok') });
  assert.equal(ok.state, plain.state);
  assert.deepEqual(ok.credentialHealth, { status: 'ok', checkedAt: '2026-12-01T00:00:00.000Z' });
  // A sequence of failures that is not at 4 days yet does not change what the owner sees.
  assert.equal(connectionReadiness({ ...base, credentialHealth: health('failing') }).state, plain.state);
  for (const status of ['exhausted', 'revoked']) {
    const r = connectionReadiness({ ...base, credentialHealth: health(status) });
    assert.equal(r.state, 'needs_sign_in', status);
    assert.equal(r.label, 'Sign-in expired', status);
    assert.equal(r.ready, false, status);
  }
  assert.equal(connectionReadiness({ ...base, credentialHealth: health('invalid') }).state, 'token_rejected');
  // A local program has no remote credentials: its record is read as before.
  const local = { id: 'l', name: 'Local', transport: 'stdio', command: 'npx', enabled: true, tools: [{ name: 'x', enabled: true }] };
  assert.equal(connectionReadiness({ ...local, credentialHealth: health('exhausted') }).state, connectionReadiness(local).state);
});

test('record: the store keeps a valid health record and drops what is not valid', async (t) => {
  const dir = await tempDir(t, 'health-store');
  const store = new LoopStore(dir);
  const conn = await store.add({ name: 'Mail', transport: 'http', url: 'https://mcp.provider.example/mcp' });
  const saved = await store.update(conn.id, {
    credentialHealth: {
      status: 'failing', checkedAt: '2026-12-01T00:00:00.000Z', firstFailureAt: '2026-11-30T00:00:00.000Z', nextAttemptAt: 'not a time',
      failures: 3, check: 'refresh', reason: 'http_error\nwith a line break', detail: 'x'.repeat(500), secret: 'must not stay',
    },
  });
  const h = saved.credentialHealth;
  assert.equal(h.status, 'failing');
  assert.equal(h.failures, 3);
  assert.equal(h.firstFailureAt, '2026-11-30T00:00:00.000Z');
  assert.equal(h.nextAttemptAt, undefined);
  assert.equal(h.secret, undefined);
  assert.equal(h.reason.includes('\n'), false);
  assert.equal(h.detail.length, 200);
  assert.deepEqual((await new LoopStore(dir).get(conn.id)).credentialHealth, h, 'it is in the saved file');
  assert.equal((await store.update(conn.id, { credentialHealth: { status: 'made-up' } })).credentialHealth, undefined);
  await store.update(conn.id, { credentialHealth: h });
  assert.equal((await store.update(conn.id, { credentialHealth: null })).credentialHealth, undefined);
});

// ---------------------------------------------------------------------------------------------------------
// The timer.

test('timer: start() sweeps at an interval and stop() ends it', async (t) => {
  const w = await world(t, 'timer');
  await addGrant(w);
  // The provider is down and the cooldown is 1 ms, so each sweep makes one attempt. The clock is the real one.
  w.network.answer = serverError;
  const service = w.service({ now: Date.now, intervalMs: 15, cooldownMs: 1, maxCooldownMs: 1 });
  t.after(() => service.stop());
  service.start({ delayMs: 0 });
  service.start({ delayMs: 0 }); // a second start does nothing
  const deadline = Date.now() + 5_000;
  while (w.network.calls.length < 3 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 10));
  assert.ok(w.network.calls.length >= 3, 'the sweep ran again and again');
  await service.stop();
  const after = w.network.calls.length;
  await new Promise((r) => setTimeout(r, 80));
  assert.equal(w.network.calls.length, after, 'no sweep after stop()');
  service.start({ delayMs: 0 });
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(w.network.calls.length, after, 'a stopped service does not start again');
});
