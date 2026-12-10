// Item 25: a disconnect tells the provider to end the grant (RFC 7009, or the form of the provider).
// The revocation is best effort: a provider that fails never stops the removal of the tokens in Loop.

import assert from 'node:assert/strict';
import http from 'node:http';
import { Readable } from 'node:stream';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { deleteConnection, disconnectOAuthGrant, revokeUpstreamGrant } from '../lib/connection-admission.mjs';
import { CLI_TOOL_COMMAND } from '../lib/cli-tool.mjs';
import { revokeOAuthGrant } from '../lib/oauth.mjs';
import { McpOAuthServer, workspaceRevocations } from '../lib/mcp-oauth.mjs';
import { agentTokenVaultKey, findAgentByToken, generateAgentToken, hashAgentToken } from '../lib/agents.mjs';
import { handleMcpOAuthPublicRoutes } from '../lib/routes/oauth-consent.mjs';
import { LoopStore, oauthRotation } from '../lib/store.mjs';
import { Vault } from '../lib/vault.mjs';
import { startServer } from '../server.mjs';

const ACCESS_KEY = '__oauth_access_c1_aaaaaaaa';
const REFRESH_KEY = '__oauth_refresh_c1_aaaaaaaa';
const SECRET_KEY = '__oauth_client_secret_c1_aaaaaaaa';
const ACCESS = 'access-token-AAAAAAAAAAAAAAAA';
const REFRESH = 'refresh-token-BBBBBBBBBBBBBBBB';
const CLIENT_SECRET = 'client-secret-CCCCCCCCCCCCCCCC';
const AUTH = 'https://auth.provider.example';

async function tempDir(t, name) {
  const dir = await mkdtemp(path.join(os.tmpdir(), `loop-${name}-`));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

function memoryVault(initial = { [ACCESS_KEY]: ACCESS, [REFRESH_KEY]: REFRESH, [SECRET_KEY]: CLIENT_SECRET }) {
  const items = new Map(Object.entries(initial));
  return {
    items,
    deleted: [],
    async get(key) { return items.get(key) ?? null; },
    async set(key, value) { items.set(key, value); },
    async delete(key) { this.deleted.push(key); items.delete(key); },
  };
}

// A network that records each request. `answer(call)` gives { status, body } or throws.
function fakeNetwork(answer = () => ({ status: 200 })) {
  const calls = [];
  return {
    calls,
    assertUrl: (raw) => new URL(raw),
    async fetch(url, init = {}) {
      const call = { url: String(url), method: init.method || 'GET', headers: init.headers || {}, body: init.body ?? null };
      calls.push(call);
      const a = await answer(call);
      return new Response(a.body === undefined ? null : JSON.stringify(a.body), {
        status: a.status ?? 200,
        headers: { 'Content-Type': 'application/json' },
      });
    },
  };
}

function grantConn(extra = {}, connExtra = {}) {
  return {
    id: 'c1',
    name: 'Mail',
    url: 'https://mcp.provider.example/mcp',
    oauth: {
      grantId: 'aaaaaaaa-0000-4000-8000-000000000001',
      clientId: 'client-1',
      clientOrigin: 'static',
      clientSecretVaultKey: SECRET_KEY,
      tokenEndpointAuthMethod: 'client_secret_post',
      issuer: AUTH,
      tokenEndpoint: `${AUTH}/token`,
      revocationEndpoint: `${AUTH}/revoke`,
      boundOrigin: 'https://mcp.provider.example',
      accessTokenVaultKey: ACCESS_KEY,
      refreshTokenVaultKey: REFRESH_KEY,
      ...extra,
    },
    ...connExtra,
  };
}

const form = (call) => new URLSearchParams(call.body);

// ---------------------------------------------------------------------------------------------------------
// revokeOAuthGrant.

test('RFC 7009: a disconnect revokes the refresh token, then the access token, at the revocation endpoint', async () => {
  const net = fakeNetwork();
  const vault = memoryVault();
  const outcome = await revokeOAuthGrant(grantConn(), vault, { network: net });

  assert.equal(outcome.status, 'revoked');
  assert.equal(outcome.reason, null);
  assert.equal(outcome.endpointHost, 'auth.provider.example');
  assert.deepEqual(outcome.tokens, [
    { type: 'refresh_token', status: 'revoked', httpStatus: 200 },
    { type: 'access_token', status: 'revoked', httpStatus: 200 },
  ]);
  assert.ok(!Number.isNaN(Date.parse(outcome.at)));

  assert.equal(net.calls.length, 2);
  for (const call of net.calls) {
    assert.equal(call.url, `${AUTH}/revoke`);
    assert.equal(call.method, 'POST');
    assert.equal(call.headers['Content-Type'], 'application/x-www-form-urlencoded');
    assert.equal(form(call).get('client_id'), 'client-1');
    assert.equal(form(call).get('client_secret'), CLIENT_SECRET);
  }
  assert.equal(form(net.calls[0]).get('token'), REFRESH);
  assert.equal(form(net.calls[0]).get('token_type_hint'), 'refresh_token');
  assert.equal(form(net.calls[1]).get('token'), ACCESS);
  assert.equal(form(net.calls[1]).get('token_type_hint'), 'access_token');

  // The result holds no token and no secret, and the function changes nothing in the Vault.
  const text = JSON.stringify(outcome);
  for (const secret of [ACCESS, REFRESH, CLIENT_SECRET]) assert.equal(text.includes(secret), false);
  assert.deepEqual(vault.deleted, []);
  assert.equal(vault.items.size, 3);
});

test('RFC 7009: client_secret_basic sends the client in the Authorization header', async () => {
  const net = fakeNetwork();
  await revokeOAuthGrant(grantConn({ tokenEndpointAuthMethod: 'client_secret_basic' }), memoryVault(), { network: net });
  const call = net.calls[0];
  assert.equal(call.headers.Authorization, `Basic ${Buffer.from(`client-1:${CLIENT_SECRET}`).toString('base64')}`);
  assert.equal(form(call).has('client_secret'), false);
  assert.equal(form(call).get('token'), REFRESH);
});

test('RFC 7009: an upstream error gives a "failed" outcome and does not throw', async () => {
  // The provider answers with an error.
  const down = fakeNetwork(() => ({ status: 503, body: { error: 'temporarily_unavailable' } }));
  const failed = await revokeOAuthGrant(grantConn(), memoryVault(), { network: down });
  assert.equal(failed.status, 'failed');
  assert.equal(failed.reason, 'temporarily_unavailable');
  assert.deepEqual(failed.tokens.map((t) => [t.type, t.status, t.httpStatus]), [
    ['refresh_token', 'failed', 503],
    ['access_token', 'failed', 503],
  ]);

  // An error body that is not JSON: the reason is the HTTP status.
  const plain = await revokeOAuthGrant(grantConn(), memoryVault(), { network: fakeNetwork(() => ({ status: 500 })) });
  assert.equal(plain.status, 'failed');
  assert.equal(plain.reason, 'http_500');

  // The provider cannot be reached.
  const offline = fakeNetwork(() => { throw new Error('ECONNREFUSED'); });
  const unreachable = await revokeOAuthGrant(grantConn(), memoryVault(), { network: offline });
  assert.equal(unreachable.status, 'failed');
  assert.equal(unreachable.reason, 'network');

  // The Vault fails: still no throw.
  const brokenVault = { get: async () => { throw new Error('vault is locked'); } };
  const noTokens = await revokeOAuthGrant(grantConn(), brokenVault, { network: fakeNetwork() });
  assert.equal(noTokens.status, 'skipped');
  assert.equal(noTokens.reason, 'no_tokens');

  // An error text from the provider cannot put odd characters into the record.
  const odd = fakeNetwork(() => ({ status: 400, body: { error: '<script>alert(1)</script> bad\ntoken' } }));
  const cleaned = await revokeOAuthGrant(grantConn(), memoryVault(), { network: odd });
  assert.match(cleaned.reason, /^[A-Za-z0-9_.-]+$/);
});

test('RFC 7009: the refresh token is the root of the grant; the outcome follows it', async () => {
  // The refresh token is revoked and the provider refuses the access token: the grant is at its end.
  const rootOnly = fakeNetwork((call) => (form(call).get('token_type_hint') === 'refresh_token'
    ? { status: 200 }
    : { status: 400, body: { error: 'unsupported_token_type' } }));
  const a = await revokeOAuthGrant(grantConn(), memoryVault(), { network: rootOnly });
  assert.equal(a.status, 'revoked');
  assert.equal(a.tokens[1].status, 'unsupported_token_type');

  // The refresh token stays and only the access token is revoked: the grant is still alive.
  const leafOnly = fakeNetwork((call) => (form(call).get('token_type_hint') === 'refresh_token'
    ? { status: 503, body: { error: 'server_error' } }
    : { status: 200 }));
  const b = await revokeOAuthGrant(grantConn(), memoryVault(), { network: leafOnly });
  assert.equal(b.status, 'partial');
  assert.equal(b.reason, 'server_error');

  // A grant with an access token only.
  const net = fakeNetwork();
  const c = await revokeOAuthGrant(grantConn({ refreshTokenVaultKey: null }), memoryVault(), { network: net });
  assert.equal(c.status, 'revoked');
  assert.equal(net.calls.length, 1);
  assert.equal(form(net.calls[0]).get('token'), ACCESS);
});

test('RFC 7009: a grant without a saved revocation endpoint reads it from the metadata of its issuer', async () => {
  const metadata = (extra = {}) => ({
    status: 200,
    body: { issuer: AUTH, token_endpoint: `${AUTH}/token`, revocation_endpoint: `${AUTH}/oauth/revoke`, ...extra },
  });
  const net = fakeNetwork((call) => (call.url.includes('/.well-known/') ? metadata() : { status: 200 }));
  const found = await revokeOAuthGrant(grantConn({ revocationEndpoint: undefined }), memoryVault(), { network: net });
  assert.equal(found.status, 'revoked');
  assert.equal(net.calls.filter((c) => c.url === `${AUTH}/oauth/revoke`).length, 2);

  // Metadata that names another token endpoint is not the metadata of this grant.
  const other = fakeNetwork((call) => (call.url.includes('/.well-known/')
    ? metadata({ token_endpoint: 'https://elsewhere.example/token' })
    : { status: 200 }));
  const refused = await revokeOAuthGrant(grantConn({ revocationEndpoint: undefined }), memoryVault(), { network: other });
  assert.equal(refused.status, 'unsupported');
  assert.equal(refused.reason, 'no_revocation_endpoint');
  assert.equal(other.calls.some((c) => c.method === 'POST'), false, 'no token left Loop');

  // A server with no revocation endpoint.
  const none = fakeNetwork((call) => (call.url.includes('/.well-known/') ? metadata({ revocation_endpoint: undefined }) : { status: 200 }));
  const unsupported = await revokeOAuthGrant(grantConn({ revocationEndpoint: undefined }), memoryVault(), { network: none });
  assert.equal(unsupported.status, 'unsupported');
});

test('RFC 7009: the client secret goes only to the origin of the token endpoint or of the issuer', async () => {
  const net = fakeNetwork();
  const outcome = await revokeOAuthGrant(
    grantConn({ revocationEndpoint: 'https://revoke.elsewhere.example/revoke' }),
    memoryVault(),
    { network: net },
  );
  assert.equal(outcome.status, 'revoked');
  assert.equal(outcome.endpointHost, 'revoke.elsewhere.example');
  for (const call of net.calls) {
    assert.equal(form(call).get('client_id'), 'client-1');
    assert.equal(form(call).has('client_secret'), false);
    assert.equal(call.headers.Authorization, undefined);
    assert.equal(String(call.body).includes(CLIENT_SECRET), false);
  }

  // An endpoint that the network policy refuses gets nothing.
  const strict = fakeNetwork();
  strict.assertUrl = (raw) => {
    if (String(raw).includes('internal')) throw new Error('refused');
    return new URL(raw);
  };
  const refused = await revokeOAuthGrant(grantConn({ revocationEndpoint: 'https://internal.example/revoke' }), memoryVault(), { network: strict });
  assert.equal(refused.status, 'failed');
  assert.equal(refused.reason, 'endpoint_refused');
  assert.equal(strict.calls.length, 0);
});

test('revocation: nothing to revoke is "skipped", and a provider without revocation is "unsupported"', async () => {
  const net = fakeNetwork();
  assert.equal((await revokeOAuthGrant({ id: 'c1', url: 'https://x.example' }, memoryVault(), { network: net })).reason, 'no_grant');
  assert.equal((await revokeOAuthGrant(grantConn(), null, { network: net })).reason, 'no_vault');
  assert.equal((await revokeOAuthGrant(grantConn(), memoryVault({}), { network: net })).reason, 'no_tokens');
  assert.equal((await revokeOAuthGrant(null, memoryVault(), { network: net })).status, 'skipped');

  const microsoft = grantConn({
    provider: 'microsoft',
    tokenEndpoint: 'https://login.microsoftonline.com/common/oauth2/v2.0/token',
    revocationEndpoint: undefined,
  });
  const outcome = await revokeOAuthGrant(microsoft, memoryVault(), { network: net });
  assert.equal(outcome.status, 'unsupported');
  assert.equal(outcome.reason, 'provider_has_no_revocation');
  assert.equal(outcome.provider, 'microsoft');
  assert.equal(net.calls.length, 0);
});

test('revocation: registry providers use their own form (Google, GitHub, Slack)', async () => {
  // Google: RFC 7009 with the app of the deployment.
  const google = fakeNetwork();
  const gmail = grantConn({
    provider: 'gmail',
    clientOrigin: 'deployment',
    clientId: 'deploy-gmail-client',
    clientSecretVaultKey: null,
    issuer: 'https://accounts.google.com',
    tokenEndpoint: 'https://oauth2.googleapis.com/token',
    revocationEndpoint: 'https://oauth2.googleapis.com/revoke',
  }, { url: 'https://gmail.googleapis.com/gmail/v1' });
  const g = await revokeOAuthGrant(gmail, memoryVault(), {
    network: google,
    env: { LOOP_OAUTH_GMAIL_CLIENT_ID: 'deploy-gmail-client', LOOP_OAUTH_GMAIL_CLIENT_SECRET: 'deploy-secret' },
  });
  assert.equal(g.status, 'revoked');
  assert.equal(g.provider, 'gmail');
  assert.equal(google.calls[0].url, 'https://oauth2.googleapis.com/revoke');
  assert.equal(form(google.calls[0]).get('token'), REFRESH);

  // GitHub: DELETE of the grant with the client as Basic credentials and the access token as JSON.
  const github = fakeNetwork(() => ({ status: 204 }));
  const gh = grantConn({
    provider: 'github',
    clientId: 'gh client/1',
    tokenEndpoint: 'https://github.com/login/oauth/access_token',
    revocationEndpoint: undefined,
    refreshTokenVaultKey: null,
  }, { url: 'https://api.github.com' });
  const h = await revokeOAuthGrant(gh, memoryVault(), { network: github });
  assert.equal(h.status, 'revoked');
  assert.equal(github.calls.length, 1);
  assert.equal(github.calls[0].method, 'DELETE');
  assert.equal(github.calls[0].url, 'https://api.github.com/applications/gh%20client%2F1/grant');
  assert.equal(github.calls[0].headers.Authorization, `Basic ${Buffer.from(`gh client/1:${CLIENT_SECRET}`).toString('base64')}`);
  assert.deepEqual(JSON.parse(github.calls[0].body), { access_token: ACCESS });

  // GitHub without the client secret: nothing goes out.
  const noSecret = fakeNetwork();
  const missing = await revokeOAuthGrant(gh, memoryVault({ [ACCESS_KEY]: ACCESS }), { network: noSecret });
  assert.equal(missing.status, 'failed');
  assert.equal(missing.reason, 'client_secret_missing');
  assert.equal(noSecret.calls.length, 0);

  // Slack: the token is the Bearer credential; HTTP 200 with ok:false is a refusal.
  const slackConn = grantConn({
    provider: 'slack',
    tokenEndpoint: 'https://slack.com/api/oauth.v2.access',
    revocationEndpoint: undefined,
    refreshTokenVaultKey: null,
  }, { url: 'https://slack.com/api' });
  const slackOk = fakeNetwork(() => ({ status: 200, body: { ok: true, revoked: true } }));
  const s1 = await revokeOAuthGrant(slackConn, memoryVault(), { network: slackOk });
  assert.equal(s1.status, 'revoked');
  assert.equal(slackOk.calls[0].url, 'https://slack.com/api/auth.revoke');
  assert.equal(slackOk.calls[0].headers.Authorization, `Bearer ${ACCESS}`);
  assert.equal(slackOk.calls[0].body, null);
  const slackNo = fakeNetwork(() => ({ status: 200, body: { ok: false, error: 'invalid_auth' } }));
  const s2 = await revokeOAuthGrant(slackConn, memoryVault(), { network: slackNo });
  assert.equal(s2.status, 'failed');
  assert.equal(s2.reason, 'invalid_auth');
});

test('revocation: a grant that only says it is of a provider does not use the plan or the secret of that provider', async () => {
  // The record names Gmail, but its token endpoint is not the one of the registry.
  const net = fakeNetwork();
  const conn = grantConn({
    provider: 'gmail',
    clientOrigin: 'deployment',
    clientId: 'deploy-gmail-client',
    clientSecretVaultKey: null,
    tokenEndpoint: 'https://auth.evil.example/token',
    issuer: 'https://auth.evil.example',
    revocationEndpoint: 'https://auth.evil.example/revoke',
  });
  const outcome = await revokeOAuthGrant(conn, memoryVault(), {
    network: net,
    env: { LOOP_OAUTH_GMAIL_CLIENT_ID: 'deploy-gmail-client', LOOP_OAUTH_GMAIL_CLIENT_SECRET: 'deploy-secret-DDDDDDDD' },
  });
  assert.equal(outcome.status, 'revoked');
  for (const call of net.calls) {
    assert.equal(new URL(call.url).host, 'auth.evil.example');
    assert.equal(String(call.body).includes('deploy-secret-DDDDDDDD'), false);
  }
});

// ---------------------------------------------------------------------------------------------------------
// The disconnect and the removal of a connection.

const policyWith = (network) => ({ oauthNetwork: () => network, selfIdentity: null });

async function savedGrant(t, name) {
  const dir = await tempDir(t, name);
  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  const added = await store.add({ name: 'Mail', transport: 'http', url: 'https://mcp.provider.example/mcp' });
  const keys = {
    access: `__oauth_access_${added.id}_aaaaaaaa`,
    refresh: `__oauth_refresh_${added.id}_aaaaaaaa`,
    secret: `__oauth_client_secret_${added.id}_aaaaaaaa`,
  };
  await vault.set(keys.access, ACCESS);
  await vault.set(keys.refresh, REFRESH);
  await vault.set(keys.secret, CLIENT_SECRET);
  const { oauth } = grantConn({ accessTokenVaultKey: keys.access, refreshTokenVaultKey: keys.refresh, clientSecretVaultKey: keys.secret });
  const conn = await store.update(added.id, { oauth, authRequired: false });
  return { dir, store, vault, conn, keys };
}

test('revokeUpstreamGrant: it needs a network policy and never throws', async () => {
  const vault = memoryVault();
  assert.deepEqual(
    (({ status, reason }) => ({ status, reason }))(await revokeUpstreamGrant({ conn: grantConn(), vault, policy: null })),
    { status: 'skipped', reason: 'no_network_policy' },
  );
  assert.equal((await revokeUpstreamGrant({ conn: { id: 'c1' }, vault, policy: policyWith(fakeNetwork()) })).reason, 'no_grant');
  const throwing = { oauthNetwork: () => { throw new Error('policy is broken'); } };
  const outcome = await revokeUpstreamGrant({ conn: grantConn(), vault, policy: throwing });
  assert.equal(outcome.status, 'failed');
  assert.equal(outcome.reason, 'unexpected_error');
  const ok = await revokeUpstreamGrant({ conn: grantConn(), vault, policy: policyWith(fakeNetwork()) });
  assert.equal(ok.status, 'revoked');
});

test('disconnect: the provider ends the grant, the tokens leave the Vault, and the connection asks for a sign-in', async (t) => {
  const { store, vault, conn, keys } = await savedGrant(t, 'disconnect-ok');
  const net = fakeNetwork();
  const retired = [];
  const done = await disconnectOAuthGrant({
    id: conn.id, store, vault, pool: { retire: async (id) => { retired.push(id); } }, policy: policyWith(net),
  });

  assert.equal(done.revocation.status, 'revoked');
  assert.equal(net.calls.length, 2);
  assert.equal(form(net.calls[0]).get('token'), REFRESH, 'the provider got the token before Loop removed it');
  assert.ok(!done.entry.oauth);
  assert.equal(done.entry.authRequired, true);
  assert.equal(done.entry.lastError, 'Sign in required.');
  const saved = await store.get(conn.id);
  assert.ok(saved, 'the connection stays');
  assert.ok(!saved.oauth);
  for (const key of Object.values(keys)) assert.equal(await vault.get(key), null, key);
  assert.deepEqual(retired, [conn.id]);

  // A second disconnect has no grant to end.
  const again = await disconnectOAuthGrant({ id: conn.id, store, vault, policy: policyWith(net) });
  assert.equal(again.revocation.status, 'skipped');
  assert.equal(net.calls.length, 2);
  assert.equal(await disconnectOAuthGrant({ id: 'conn_missing', store, vault, policy: policyWith(net) }), null);
});

test('disconnect: an upstream error does not stop the local cleanup, and the outcome says what failed', async (t) => {
  for (const [name, answer, reason] of [
    ['http', () => ({ status: 500, body: { error: 'server_error' } }), 'server_error'],
    ['network', () => { throw new Error('ETIMEDOUT'); }, 'network'],
  ]) {
    const { store, vault, conn, keys } = await savedGrant(t, `disconnect-${name}`);
    const done = await disconnectOAuthGrant({ id: conn.id, store, vault, policy: policyWith(fakeNetwork(answer)) });
    assert.equal(done.revocation.status, 'failed', name);
    assert.equal(done.revocation.reason, reason, name);
    assert.ok(!done.entry.oauth, name);
    assert.equal(done.entry.authRequired, true, name);
    for (const key of Object.values(keys)) assert.equal(await vault.get(key), null, `${name}: ${key}`);
  }
});

test('disconnect: a sign-in that finished during the revocation keeps its new grant', async (t) => {
  const { store, vault, conn, keys } = await savedGrant(t, 'disconnect-race');
  const newAccess = `__oauth_access_${conn.id}_bbbbbbbb`;
  const net = fakeNetwork(async () => {
    // During the request to the provider, another sign-in saves a new grant.
    if ((await store.get(conn.id)).oauth.grantId !== 'bbbbbbbb-0000-4000-8000-000000000002') {
      await vault.set(newAccess, 'access-of-the-new-grant');
      await store.update(conn.id, { oauth: { ...conn.oauth, grantId: 'bbbbbbbb-0000-4000-8000-000000000002', accessTokenVaultKey: newAccess, refreshTokenVaultKey: null } });
    }
    return { status: 200 };
  });
  const done = await disconnectOAuthGrant({ id: conn.id, store, vault, policy: policyWith(net) });
  assert.equal(done.revocation.status, 'revoked');
  assert.equal(done.entry.oauth.grantId, 'bbbbbbbb-0000-4000-8000-000000000002');
  assert.equal(await vault.get(newAccess), 'access-of-the-new-grant');
  assert.ok(keys.access);
});

test('remove: deleting a connection revokes its grant first; an upstream error does not keep the connection', async (t) => {
  const ok = await savedGrant(t, 'delete-ok');
  const net = fakeNetwork();
  const seen = [];
  const removed = await deleteConnection({
    id: ok.conn.id, store: ok.store, vault: ok.vault, policy: policyWith(net), onRevocation: (outcome) => { seen.push(outcome); },
  });
  assert.ok(removed);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].status, 'revoked');
  assert.equal(form(net.calls[0]).get('token'), REFRESH);
  assert.equal(await ok.store.get(ok.conn.id), null);
  for (const key of Object.values(ok.keys)) assert.equal(await ok.vault.get(key), null, key);

  const bad = await savedGrant(t, 'delete-fail');
  const outcomes = [];
  const gone = await deleteConnection({
    id: bad.conn.id,
    store: bad.store,
    vault: bad.vault,
    policy: policyWith(fakeNetwork(() => { throw new Error('ECONNRESET'); })),
    onRevocation: (outcome) => { outcomes.push(outcome); throw new Error('a listener that fails'); },
  });
  assert.ok(gone);
  assert.equal(outcomes[0].status, 'failed');
  assert.equal(outcomes[0].reason, 'network');
  assert.equal(await bad.store.get(bad.conn.id), null);
  for (const key of Object.values(bad.keys)) assert.equal(await bad.vault.get(key), null, key);

  // A connection without a grant: no request, no outcome.
  const plain = await savedGrant(t, 'delete-plain');
  await plain.store.update(plain.conn.id, { oauth: null });
  const quiet = fakeNetwork();
  const notes = [];
  await deleteConnection({ id: plain.conn.id, store: plain.store, vault: plain.vault, policy: policyWith(quiet), onRevocation: (o) => { notes.push(o); } });
  assert.equal(quiet.calls.length, 0);
  assert.deepEqual(notes, []);
});

// ---------------------------------------------------------------------------------------------------------
// The routes of the owner.

async function startRevocationServer(t, handler) {
  const hits = [];
  const srv = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      hits.push({ method: req.method, url: req.url, body: new URLSearchParams(raw) });
      handler(req, res);
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => { srv.closeAllConnections?.(); srv.close(r); }));
  return { hits, origin: `http://127.0.0.1:${srv.address().port}` };
}

async function loopWithGrant(t, name, authOrigin) {
  // node:test runs t.after hooks in the order they were added, so tempDir() would remove the folder before the
  // server closes, while it can still write there (logo cache): rmdir then fails with ENOTEMPTY under load.
  // One hook closes the server first, then removes its folder.
  const dataDir = await mkdtemp(path.join(os.tmpdir(), `loop-${name}-`));
  let srv = null;
  t.after(async () => {
    await srv?.close();
    await rm(dataDir, { recursive: true, force: true });
  });
  const store = new LoopStore(dataDir);
  const vault = new Vault(dataDir);
  const added = await store.add({ name: 'Mail', transport: 'http', url: `${authOrigin}/mcp`, enabled: false });
  const keys = { access: `__oauth_access_${added.id}_aaaaaaaa`, refresh: `__oauth_refresh_${added.id}_aaaaaaaa` };
  await vault.set(keys.access, ACCESS);
  await vault.set(keys.refresh, REFRESH);
  await store.update(added.id, {
    oauth: {
      grantId: 'aaaaaaaa-0000-4000-8000-000000000001',
      clientId: 'client-1',
      clientOrigin: 'dcr',
      issuer: authOrigin,
      tokenEndpoint: `${authOrigin}/token`,
      revocationEndpoint: `${authOrigin}/revoke`,
      boundOrigin: authOrigin,
      accessTokenVaultKey: keys.access,
      refreshTokenVaultKey: keys.refresh,
    },
  });

  srv = await startServer({ port: 0, dataDir, authMode: 'local-test', detectLocalAgents: false });
  const base = `http://127.0.0.1:${srv.port}`;
  const setup = await fetch(`${base}/api/auth/setup`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: 'test-password-123' }) });
  assert.equal(setup.status, 200);
  const cookie = (setup.headers.get('set-cookie') || '').split(';')[0];
  const owner = async (route, method = 'GET') => {
    const r = await fetch(`${base}${route}`, { method, headers: { 'Content-Type': 'application/json', Cookie: cookie }, ...(method === 'POST' ? { body: '{}' } : {}) });
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* text */ }
    return { status: r.status, json, text };
  };
  return { owner, id: added.id, keys, dataDir };
}

test('route: POST /api/mcps/:id/oauth/disconnect revokes upstream, records the outcome and keeps the connection', async (t) => {
  const auth = await startRevocationServer(t, (req, res) => { res.writeHead(200); res.end(); });
  const { owner, id, keys, dataDir } = await loopWithGrant(t, 'route-disconnect', auth.origin);

  const res = await owner(`/api/mcps/${id}/oauth/disconnect`, 'POST');
  assert.equal(res.status, 200, res.text);
  assert.equal(res.json.disconnected, true);
  assert.equal(res.json.revocation.status, 'revoked');
  assert.equal(res.json.revocation.endpointHost, new URL(auth.origin).host);
  assert.equal(res.json.revocation.tokens, undefined, 'the answer has no detail of each token');
  assert.equal(res.text.includes(ACCESS) || res.text.includes(REFRESH), false);
  assert.equal(res.json.mcp.id, id);

  const revokes = auth.hits.filter((h) => h.url === '/revoke');
  assert.deepEqual(revokes.map((h) => h.body.get('token')), [REFRESH, ACCESS]);
  assert.deepEqual(revokes.map((h) => h.body.get('token_type_hint')), ['refresh_token', 'access_token']);

  const vault = new Vault(dataDir);
  assert.equal(await vault.get(keys.access), null);
  assert.equal(await vault.get(keys.refresh), null);
  const list = await owner('/api/mcps');
  const mcp = (list.json.mcps || list.json).find((m) => m.id === id);
  assert.ok(mcp, 'the connection stays');
  assert.equal(mcp.authRequired, true);

  // The second request has no sign-in to end.
  const again = await owner(`/api/mcps/${id}/oauth/disconnect`, 'POST');
  assert.equal(again.status, 409);
  assert.equal(again.json.code, 'NO_OAUTH_GRANT');
  assert.equal((await owner('/api/mcps/conn_none/oauth/disconnect', 'POST')).status, 404);
});

test('route: DELETE /api/mcps/:id removes the connection when the provider refuses the revocation', async (t) => {
  const auth = await startRevocationServer(t, (req, res) => {
    res.writeHead(503, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'temporarily_unavailable' }));
  });
  const { owner, id, keys, dataDir } = await loopWithGrant(t, 'route-delete', auth.origin);

  const res = await owner(`/api/mcps/${id}`, 'DELETE');
  assert.equal(res.status, 200, res.text);
  assert.equal(res.json.removed, true);
  assert.equal(res.json.revocation.status, 'failed');
  assert.equal(res.json.revocation.reason, 'temporarily_unavailable');
  assert.equal(auth.hits.filter((h) => h.url === '/revoke').length, 2);

  const vault = new Vault(dataDir);
  assert.equal(await vault.get(keys.access), null);
  assert.equal(await vault.get(keys.refresh), null);
  const list = await owner('/api/mcps');
  assert.equal((list.json.mcps || list.json).some((m) => m.id === id), false);
});

test('replay cutoffs survive cleanup failure and restart, and are scoped to the workspace', async t => {
  const root = await tempDir(t, 'replay-cutoff');
  const workspaceId = 'a'.repeat(64);
  const dir = path.join(root, 'user-workspaces', workspaceId);
  const store = new LoopStore(dir);
  const token = generateAgentToken();
  const clientId = 'test-client';
  const agent = await store.bindOAuthAgent({ clientId, name: 'Test', tokenHash: hashAgentToken(token) }, async () => {});
  const oauth = new McpOAuthServer(root);
  const first = oauth.issueRefreshToken({ clientId, agentId: agent.id, workspaceId, now: Date.now() - 1000 });
  const params = { refresh_token: first.refreshToken, client_id: clientId };
  oauth.exchangeRefreshToken(params);
  assert.equal(oauth.exchangeRefreshToken(params).graceHit, true);
  assert.deepEqual(workspaceRevocations(dir), []);
  const rotated = oauth.exchangeRefreshToken(params);
  oauth.exchangeRefreshToken({ refresh_token: rotated.refreshToken, client_id: clientId });
  assert.throws(() => oauth.exchangeRefreshToken(params), { replay: true });
  assert.deepEqual(workspaceRevocations(root), []);
  const restarted = new LoopStore(dir);
  const cleanup = restarted.revokeAllOAuthAgentTokens.bind(restarted);
  restarted.revokeAllOAuthAgentTokens = async () => { throw Error('disk unavailable'); };
  assert.equal(await findAgentByToken(restarted, token), null);
  assert.equal(workspaceRevocations(dir)[0].pending, 1);
  // P1-24: getAgent() and listAgents() also enforce replay cutoffs even while disk cleanup fails.
  assert.equal((await restarted.getAgent(agent.id)).tokenHash, null);
  assert.deepEqual((await restarted.getAgent(agent.id)).tokenHashes, []);
  assert.equal((await restarted.listAgents())[0].tokenHash, null);
  await assert.rejects(restarted.renewOAuthAgentToken({
    clientId, agentId: agent.id, tokenHash: hashAgentToken(generateAgentToken()),
  }, async () => {}), { oauthError: 'invalid_grant' });
  const fresh = generateAgentToken();
  await restarted.bindOAuthAgent({ clientId, name: 'Test', tokenHash: hashAgentToken(fresh) }, async () => {});
  restarted.revokeAllOAuthAgentTokens = cleanup;
  assert.equal(await findAgentByToken(restarted, token), null);
  assert.equal(workspaceRevocations(dir)[0].pending, 0);
  assert.equal((await restarted.listAgents())[0].tokenHash, hashAgentToken(fresh));
  assert.ok(await findAgentByToken(restarted, fresh));
});

test('P1-24: same-millisecond re-auth clamps tokenIssuedAt strictly past the replay cutoff', async (t) => {
  const root = await tempDir(t, 'replay-same-ms');
  const workspaceId = 'b'.repeat(64);
  const dir = path.join(root, 'user-workspaces', workspaceId);
  const store = new LoopStore(dir);
  const clientId = 'same-ms-client';
  const oldTok = generateAgentToken();
  const agent = await store.bindOAuthAgent({ clientId, name: 'SameMs', tokenHash: hashAgentToken(oldTok) }, async () => {});
  const oauth = new McpOAuthServer(root);
  const futureCutoff = Date.now() + 60_000;
  const first = oauth.issueRefreshToken({ clientId, agentId: agent.id, workspaceId, now: futureCutoff - 2000 });
  const params = { refresh_token: first.refreshToken, client_id: clientId };
  const rotated = oauth.exchangeRefreshToken(params, { now: futureCutoff - 1000 });
  oauth.exchangeRefreshToken({ refresh_token: rotated.refreshToken, client_id: clientId }, { now: futureCutoff - 500 });
  assert.throws(() => oauth.exchangeRefreshToken(params, { now: futureCutoff }), { replay: true });

  // Issue a new token while Date.now() < futureCutoff: tokenIssuedAt must clamp to cutoff + 1.
  const freshTok = generateAgentToken();
  const bound = await store.bindOAuthAgent({ clientId, name: 'SameMs', tokenHash: hashAgentToken(freshTok) }, async () => {});
  assert.ok(bound.tokenIssuedAt[hashAgentToken(freshTok)] > futureCutoff);
  assert.ok(await findAgentByToken(store, freshTok));
  assert.equal((await store.getAgent(agent.id)).tokenHash, hashAgentToken(freshTok));
});

test('P1-23: failed or raced refresh exchange revokes the newly minted access token and cleans Vault', async (t) => {
  const dir = await tempDir(t, 'refresh-rollback');
  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  const oauth = new McpOAuthServer(dir);
  const client = oauth.registerClient({ client_name: 'RollbackClient', redirect_uris: ['http://127.0.0.1:9999/cb'], token_endpoint_auth_method: 'none' });
  const initialTok = generateAgentToken();
  const agent = await store.bindOAuthAgent(
    { clientId: client.client_id, name: 'RollbackClient', tokenHash: hashAgentToken(initialTok) },
    (id) => vault.set(agentTokenVaultKey(id), initialTok, 'Loop agent token'),
  );
  const rt = oauth.issueRefreshToken({ clientId: client.client_id, agentId: agent.id, accessTokenHash: hashAgentToken(initialTok) });
  let mintedToken = null;
  const ws = {
    store,
    vault,
    async renewOAuthAgentToken(cid, opts) {
      mintedToken = generateAgentToken();
      const updated = await store.renewOAuthAgentToken(
        { clientId: cid, agentId: opts.agentId, tokenHash: hashAgentToken(mintedToken), accessTtlMs: opts.accessTtlMs },
        (id) => vault.set(agentTokenVaultKey(id), mintedToken, 'Loop agent token'),
      );
      return { agent: updated, token: mintedToken };
    },
  };
  const postToken = async (mcpOAuthObj) => {
    const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: rt.refreshToken, client_id: client.client_id }).toString();
    const req = Readable.from([Buffer.from(body)]);
    req.method = 'POST';
    req.headers = { 'content-type': 'application/x-www-form-urlencoded' };
    const out = { status: 0, json: null };
    const res = {
      writeHead(s) { out.status = s; },
      end(txt) { out.json = txt ? JSON.parse(txt) : null; },
    };
    await handleMcpOAuthPublicRoutes(req, res, {
      pathname: '/oauth/token',
      url: new URL('http://127.0.0.1/oauth/token'),
      origin: 'http://127.0.0.1',
      clientIp: '127.0.0.1',
      hosted: false,
      mcpOAuth: mcpOAuthObj,
      workspaces: { local: ws, personal: () => null },
      tokenRouter: { remember() {} },
      inFlightRefreshes: new Map(),
    });
    return out;
  };

  // Case 1: exchangeRefreshToken throws after renewOAuthAgentToken minted a new token.
  const throwingOAuth = Object.create(oauth);
  throwingOAuth.exchangeRefreshToken = () => {
    throw Object.assign(new Error('Refresh rotation conflicted.'), { status: 400, oauthError: 'invalid_grant', oauthDescription: 'Refresh rotation conflicted.' });
  };
  const errRes = await postToken(throwingOAuth);
  assert.equal(errRes.status, 400);
  assert.ok(mintedToken);
  assert.equal(await findAgentByToken(store, mintedToken), null, 'orphaned access token must be revoked on throw');
  assert.equal(await vault.get(agentTokenVaultKey(agent.id)), null, 'Vault must not retain orphaned minted token');

  // Case 2: exchangeRefreshToken returns a different rotated access_token (multi-process grace race).
  const racedToken = generateAgentToken();
  const racingOAuth = Object.create(oauth);
  racingOAuth.exchangeRefreshToken = () => ({
    clientId: client.client_id,
    graceHit: true,
    rotatedToPayload: { access_token: racedToken, refresh_token: 'loop_rt_other', token_type: 'Bearer', expires_in: 3600 },
  });
  mintedToken = null;
  const raceRes = await postToken(racingOAuth);
  assert.equal(raceRes.status, 200);
  assert.equal(raceRes.json.access_token, racedToken);
  assert.ok(mintedToken && mintedToken !== racedToken);
  assert.equal(await findAgentByToken(store, mintedToken), null, 'unused minted token must be revoked on race');
  assert.equal(await vault.get(agentTokenVaultKey(agent.id)), null, 'Vault must drop unused minted token');
});

test('applyConnectionPatch clears stale programPath when CLI_TOOL_COMMAND args change', async (t) => {
  const store = new LoopStore(await tempDir(t, 'cli-program-path'));
  const conn = await store.add({
    name: 'GitHub CLI',
    transport: 'stdio',
    command: CLI_TOOL_COMMAND,
    args: ['--program', 'gh'],
    programPath: '/usr/local/bin/gh',
  });
  assert.equal(conn.programPath, '/usr/local/bin/gh');
  const updated = await store.update(conn.id, { args: ['--program', 'glab'] });
  assert.equal(updated.programPath, undefined);
});

test('rotation clamps only the replaced hash in the same write as renewal', async t => {
  const store = new LoopStore(await tempDir(t, 'atomic-clamp'));
  const clientId = 'test-client';
  const [first, sibling, next] = Array.from({ length: 3 }, () => hashAgentToken(generateAgentToken()));
  const bind = tokenHash => store.bindOAuthAgent({ clientId, name: 'Test', tokenHash }, async () => {});
  await bind(first);
  const agent = await bind(sibling);
  const before = Date.now();
  const fresh = await oauthRotation.run(first, () => store.renewOAuthAgentToken({
    clientId, agentId: agent.id, tokenHash: next,
  }, async () => {}));
  assert.ok(fresh.tokenExpiries[first] >= before + 60_000 && fresh.tokenExpiries[first] <= Date.now() + 60_000);
  assert.equal(fresh.tokenExpiries[sibling], agent.tokenExpiries[sibling]);
  assert.ok(fresh.tokenHashes.includes(next));
});
