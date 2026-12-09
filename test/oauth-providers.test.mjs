// Item 23: the OAuth provider registry, the OAuth apps of a deployment, and the order in which a sign-in
// finds its client: caller, stored client, deployment app, Dynamic Client Registration, CIMD.

import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { finishOAuthFlow, refreshOAuthToken, startOAuthFlow } from '../lib/oauth.mjs';
import {
  defineOAuthProvider,
  deploymentOAuthClient,
  findOAuthProviderForUrl,
  getOAuthProvider,
  listOAuthProviders,
  providerOAuthMetadata,
} from '../lib/oauth-providers.mjs';
import { assertPersonalStoredConnection } from '../lib/personal-upstreams.mjs';
import { LoopStore } from '../lib/store.mjs';

const CALLBACK = 'https://loop.example/oauth/callback';
const GMAIL_API = 'https://gmail.googleapis.com/gmail/v1';
const GOOGLE_TOKEN = 'https://oauth2.googleapis.com/token';
const NO_ENV = {};
const GMAIL_ENV = {
  LOOP_OAUTH_GMAIL_CLIENT_ID: 'deploy-gmail-client',
  LOOP_OAUTH_GMAIL_CLIENT_SECRET: 'deploy-gmail-secret-0123456789',
};

async function tempDir(t, name) {
  const dir = await mkdtemp(path.join(os.tmpdir(), `loop-${name}-`));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

function memoryVault(initial = {}) {
  const items = new Map(Object.entries(initial));
  return {
    items,
    async get(key) { return items.get(key) ?? null; },
    async set(key, value) { items.set(key, value); },
    async delete(key) { items.delete(key); },
  };
}

// A network that records each request and answers from `routes` (a prefix of the URL -> an answer).
function fakeNetwork(routes = {}) {
  const calls = [];
  return {
    calls,
    assertUrl: (raw) => new URL(raw),
    async fetch(url, init = {}) {
      const call = { url: String(url), method: init.method || 'GET', headers: init.headers || {}, body: init.body ?? null };
      calls.push(call);
      const match = Object.keys(routes).find((prefix) => call.url.startsWith(prefix));
      if (!match) return new Response('not found', { status: 404 });
      const answer = typeof routes[match] === 'function' ? routes[match](call) : routes[match];
      return new Response(JSON.stringify(answer.body ?? {}), {
        status: answer.status ?? 200,
        headers: { 'Content-Type': 'application/json', ...(answer.headers || {}) },
      });
    },
  };
}

const tokenAnswer = { body: { access_token: 'access-NEW-0123456789', refresh_token: 'refresh-NEW-0123456789', expires_in: 3600, token_type: 'Bearer' } };

// ---------------------------------------------------------------------------------------------------------
// The registry.

test('registry: each provider has typed auth URLs, required scopes and authorization parameters', () => {
  const ids = listOAuthProviders().map((p) => p.id);
  for (const id of ['google', 'gmail', 'github', 'slack', 'notion', 'linear', 'microsoft']) {
    assert.ok(ids.includes(id), `${id} is in the registry`);
  }
  for (const provider of listOAuthProviders()) {
    assert.equal(new URL(provider.authorizationUrl).protocol, 'https:', provider.id);
    assert.equal(new URL(provider.tokenUrl).protocol, 'https:', provider.id);
    assert.ok(Array.isArray(provider.requiredScopes), provider.id);
    assert.equal(typeof provider.authorizationParams, 'object', provider.id);
    assert.ok(provider.apiHosts.length > 0, provider.id);
    assert.ok(Object.isFrozen(provider) && Object.isFrozen(provider.requiredScopes) && Object.isFrozen(provider.authorizationParams), provider.id);
    if (provider.revocation) assert.equal(new URL(provider.revocation.url.replaceAll('{client_id}', 'c')).protocol, 'https:', provider.id);
    if (provider.test) assert.ok(provider.apiHosts.includes(new URL(provider.test.url).hostname), `${provider.id} tests on its own host`);
  }

  const gmail = getOAuthProvider('gmail');
  assert.equal(gmail.authorizationUrl, 'https://accounts.google.com/o/oauth2/v2/auth');
  assert.equal(gmail.tokenUrl, GOOGLE_TOKEN);
  assert.equal(gmail.revocation.url, 'https://oauth2.googleapis.com/revoke');
  assert.equal(gmail.revocation.style, 'rfc7009');
  assert.deepEqual([...gmail.requiredScopes], ['https://www.googleapis.com/auth/gmail.modify']);
  assert.deepEqual({ ...gmail.authorizationParams }, { access_type: 'offline', prompt: 'consent', include_granted_scopes: 'true' });
  assert.equal(gmail.parent, 'google');
  assert.equal(getOAuthProvider('GMAIL').id, 'gmail');
  assert.equal(getOAuthProvider('nope'), null);
  assert.equal(getOAuthProvider(undefined), null);

  assert.equal(getOAuthProvider('github').revocation.style, 'json');
  assert.equal(getOAuthProvider('slack').scopeSeparator, ',');
  assert.equal(getOAuthProvider('notion').tokenRequestFormat, 'json');
  assert.equal(getOAuthProvider('notion').pkce, false);
  assert.equal(getOAuthProvider('microsoft').revocation, null);
});

test('registry: a provider is found by the host of an https connection address only', () => {
  const opts = { env: NO_ENV };
  assert.equal(findOAuthProviderForUrl(`${GMAIL_API}/users/me`, opts).id, 'gmail');
  assert.equal(findOAuthProviderForUrl('https://API.GitHub.com', opts).id, 'github');
  assert.equal(findOAuthProviderForUrl('https://slack.com/api', opts).id, 'slack');
  assert.equal(findOAuthProviderForUrl('https://api.linear.app/graphql', opts).id, 'linear');
  assert.equal(findOAuthProviderForUrl('http://gmail.googleapis.com/gmail/v1', opts), null, 'plain http');
  assert.equal(findOAuthProviderForUrl('https://gmail.googleapis.com.evil.example/gmail/v1', opts), null, 'a host that only starts like Gmail');
  assert.equal(findOAuthProviderForUrl('https://evil.example/?h=gmail.googleapis.com', opts), null);
  assert.equal(findOAuthProviderForUrl('https://mcp.example.com/mcp', opts), null);
  assert.equal(findOAuthProviderForUrl('not a url', opts), null);
  assert.equal(findOAuthProviderForUrl(null, opts), null);
  // The operator can name more hosts of a provider (its own MCP server).
  const withHost = { env: { ...GMAIL_ENV, LOOP_OAUTH_GMAIL_HOSTS: 'mail-mcp.example.com, bad host!' } };
  assert.equal(findOAuthProviderForUrl('https://mail-mcp.example.com/mcp', withHost).id, 'gmail');
  assert.equal(findOAuthProviderForUrl('https://mail-mcp.example.com/mcp', opts), null);
});

test('registry: a definition that is not safe is refused with the provider and the field', () => {
  const base = {
    id: 'acme',
    name: 'Acme',
    authorizationUrl: 'https://acme.example/oauth/authorize',
    tokenUrl: 'https://acme.example/oauth/token',
    apiHosts: ['api.acme.example'],
  };
  assert.equal(defineOAuthProvider(base).tokenAuthMethod, 'client_secret_post');
  assert.throws(() => defineOAuthProvider({ ...base, id: 'Bad Id' }), /id .* is not valid/);
  assert.throws(() => defineOAuthProvider({ ...base, tokenUrl: 'http://acme.example/oauth/token' }), /"acme": tokenUrl must be an https address/);
  assert.throws(() => defineOAuthProvider({ ...base, authorizationUrl: 'https://user:pw@acme.example/a' }), /authorizationUrl/);
  assert.throws(() => defineOAuthProvider({ ...base, requiredScopes: ['two words'] }), /requiredScopes has an invalid scope/);
  assert.throws(() => defineOAuthProvider({ ...base, requiredScopes: 'read' }), /requiredScopes must be a list/);
  assert.throws(() => defineOAuthProvider({ ...base, authorizationParams: { prompt: 5 } }), /authorizationParams\.prompt/);
  assert.throws(() => defineOAuthProvider({ ...base, apiHosts: ['not a host'] }), /apiHosts has an invalid host/);
  assert.throws(() => defineOAuthProvider({ ...base, tokenAuthMethod: 'private_key_jwt' }), /tokenAuthMethod/);
  assert.throws(
    () => defineOAuthProvider({ ...base, test: { method: 'GET', url: 'https://other.example/me' } }),
    /test\.url must be on one of its apiHosts/,
    'a credential test never sends a token to a host outside the provider',
  );
  assert.throws(() => defineOAuthProvider({ ...base, revocation: { url: 'https://acme.example/revoke', style: 'magic' } }), /revocation\.style/);
});

test('deployment apps: environment, JSON and configuration; a provider without its own app uses its parent', () => {
  assert.equal(deploymentOAuthClient('gmail', { env: NO_ENV }), null);
  assert.equal(deploymentOAuthClient('unknown', { env: GMAIL_ENV }), null);

  const own = deploymentOAuthClient('gmail', { env: GMAIL_ENV });
  assert.deepEqual(own, {
    providerId: 'gmail',
    appId: 'gmail',
    clientId: 'deploy-gmail-client',
    clientSecret: 'deploy-gmail-secret-0123456789',
    scopes: ['https://www.googleapis.com/auth/gmail.modify'],
  });

  const scoped = deploymentOAuthClient('gmail', { env: { ...GMAIL_ENV, LOOP_OAUTH_GMAIL_SCOPES: 'https://www.googleapis.com/auth/gmail.readonly, openid' } });
  assert.deepEqual(scoped.scopes, ['https://www.googleapis.com/auth/gmail.readonly', 'openid']);

  // Gmail has no app of its own: the Google app serves it, with the scopes of Gmail.
  const viaParent = deploymentOAuthClient('gmail', { env: { LOOP_OAUTH_GOOGLE_CLIENT_ID: 'google-app', LOOP_OAUTH_GOOGLE_CLIENT_SECRET: 'google-secret' } });
  assert.equal(viaParent.appId, 'google');
  assert.equal(viaParent.clientId, 'google-app');
  assert.deepEqual(viaParent.scopes, ['https://www.googleapis.com/auth/gmail.modify']);

  const json = { LOOP_OAUTH_APPS: JSON.stringify({ github: { clientId: 'gh-app', clientSecret: 'gh-secret', scopes: ['read:user'] } }) };
  assert.equal(deploymentOAuthClient('github', { env: json }).clientId, 'gh-app');
  assert.deepEqual(deploymentOAuthClient('github', { env: json }).scopes, ['read:user']);
  assert.equal(deploymentOAuthClient('github', { env: { LOOP_OAUTH_APPS: '{broken' } }), null, 'a broken value configures no app');

  // Configuration of the caller comes before the environment.
  const config = deploymentOAuthClient('gmail', { env: GMAIL_ENV, apps: { gmail: { clientId: 'config-client', clientSecret: 'config-secret' } } });
  assert.equal(config.clientId, 'config-client');
  // A public client has no secret; a client ID with control characters is no app.
  assert.equal(deploymentOAuthClient('linear', { env: { LOOP_OAUTH_LINEAR_CLIENT_ID: 'lin-public' } }).clientSecret, null);
  assert.equal(deploymentOAuthClient('linear', { env: { LOOP_OAUTH_LINEAR_CLIENT_ID: 'bad\nid' } }), null);
});

test('registry: provider metadata has the form of discovered metadata', () => {
  const meta = providerOAuthMetadata(getOAuthProvider('gmail'));
  assert.equal(meta.provider, 'gmail');
  assert.equal(meta.authorizationEndpoint, 'https://accounts.google.com/o/oauth2/v2/auth');
  assert.equal(meta.tokenEndpoint, GOOGLE_TOKEN);
  assert.equal(meta.registrationEndpoint, null);
  assert.equal(meta.cimdSupported, false);
  assert.equal(meta.revocationEndpoint, 'https://oauth2.googleapis.com/revoke');
  assert.equal(meta.issuer, 'https://accounts.google.com');
  assert.equal(meta.scope, 'https://www.googleapis.com/auth/gmail.modify');
  assert.equal(providerOAuthMetadata(getOAuthProvider('slack')).scope, 'channels:read,chat:write,users:read');
  assert.equal(providerOAuthMetadata(getOAuthProvider('gmail'), { scopes: ['a', 'b'] }).scope, 'a b');
  // Only an RFC 7009 endpoint is a generic revocation endpoint.
  assert.equal(providerOAuthMetadata(getOAuthProvider('github')).revocationEndpoint, null);
});

// ---------------------------------------------------------------------------------------------------------
// The sign-in with the OAuth app of the deployment (hosted Gmail).

test('deployment OAuth: Gmail signs in with the app of the deployment, without discovery, DCR or CIMD', async (t) => {
  const dir = await tempDir(t, 'oauth-deploy');
  const net = fakeNetwork({ [GOOGLE_TOKEN]: tokenAnswer });
  const conn = { id: 'gmail_rest', name: 'Gmail', transport: 'rest', url: GMAIL_API };
  const options = { dataDir: dir, workspace: 'ws1', network: net, env: GMAIL_ENV };

  const started = await startOAuthFlow(conn, CALLBACK, options);
  assert.equal(net.calls.length, 0, 'no discovery request and no client registration');
  assert.equal(started.provider, 'gmail');
  assert.equal(started.clientOrigin, 'deployment');
  assert.equal(started.authHost, 'accounts.google.com');
  assert.equal(started.issuer, 'https://accounts.google.com');

  const authUrl = new URL(started.authorizeUrl);
  assert.equal(`${authUrl.origin}${authUrl.pathname}`, 'https://accounts.google.com/o/oauth2/v2/auth');
  assert.equal(authUrl.searchParams.get('client_id'), 'deploy-gmail-client');
  assert.equal(authUrl.searchParams.get('redirect_uri'), CALLBACK);
  assert.equal(authUrl.searchParams.get('scope'), 'https://www.googleapis.com/auth/gmail.modify');
  assert.equal(authUrl.searchParams.get('access_type'), 'offline');
  assert.equal(authUrl.searchParams.get('prompt'), 'consent');
  assert.equal(authUrl.searchParams.get('include_granted_scopes'), 'true');
  assert.equal(authUrl.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(authUrl.searchParams.has('resource'), false, 'Google does not read the resource parameter');
  assert.equal(authUrl.searchParams.has('client_secret'), false);

  // The secret of the deployment is not copied into the saved flow.
  const saved = await readFile(path.join(dir, 'oauth-pending.json'), 'utf8');
  assert.equal(saved.includes('deploy-gmail-secret'), false);
  assert.match(saved, /"clientOrigin":"deployment"/);

  const vault = memoryVault();
  const finished = await finishOAuthFlow('auth-code-1', authUrl.searchParams.get('state'), vault, options);
  assert.equal(net.calls.length, 1);
  const tokenCall = net.calls[0];
  assert.equal(tokenCall.url, GOOGLE_TOKEN);
  assert.equal(tokenCall.headers['Content-Type'], 'application/x-www-form-urlencoded');
  const sent = new URLSearchParams(tokenCall.body);
  assert.equal(sent.get('grant_type'), 'authorization_code');
  assert.equal(sent.get('code'), 'auth-code-1');
  assert.equal(sent.get('client_id'), 'deploy-gmail-client');
  assert.equal(sent.get('client_secret'), 'deploy-gmail-secret-0123456789');
  assert.ok(sent.get('code_verifier'));
  assert.equal(sent.has('resource'), false);

  const { oauth } = finished;
  assert.equal(finished.connId, 'gmail_rest');
  assert.equal(oauth.provider, 'gmail');
  assert.equal(oauth.clientOrigin, 'deployment');
  assert.equal(oauth.clientId, 'deploy-gmail-client');
  assert.equal(oauth.clientSecret, null);
  assert.equal(oauth.clientSecretVaultKey, null, 'the secret of the deployment does not go into the Vault');
  assert.equal(oauth.tokenEndpoint, GOOGLE_TOKEN);
  assert.equal(oauth.revocationEndpoint, 'https://oauth2.googleapis.com/revoke');
  assert.equal(oauth.boundOrigin, 'https://gmail.googleapis.com');
  assert.equal(vault.items.get(oauth.accessTokenVaultKey), 'access-NEW-0123456789');
  assert.equal(vault.items.get(oauth.refreshTokenVaultKey), 'refresh-NEW-0123456789');
  assert.equal([...vault.items.values()].includes('deploy-gmail-secret-0123456789'), false);
});

test('deployment OAuth: the caller client comes first, then the stored client, then the deployment app', async (t) => {
  const dir = await tempDir(t, 'oauth-order');
  const net = fakeNetwork();
  const options = { dataDir: dir, workspace: 'ws1', network: net, env: GMAIL_ENV };
  const conn = { id: 'gmail_rest', name: 'Gmail', transport: 'rest', url: GMAIL_API };

  // 1. The caller gives a client: it wins, and the registry still gives the endpoints.
  const explicit = await startOAuthFlow(conn, CALLBACK, { ...options, clientId: 'my-own-client', clientSecret: 'my-own-secret' });
  assert.equal(new URL(explicit.authorizeUrl).searchParams.get('client_id'), 'my-own-client');
  assert.equal(explicit.clientOrigin, 'static');
  assert.equal(explicit.provider, 'gmail');

  // 2. A stored client for the same token endpoint, callback and origin comes before the deployment app.
  const stored = {
    ...conn,
    oauth: {
      clientId: 'stored-client',
      clientOrigin: 'static',
      clientSecretVaultKey: '__oauth_client_secret_gmail_rest_abc',
      tokenEndpoint: GOOGLE_TOKEN,
      callbackUrl: CALLBACK,
      boundOrigin: 'https://gmail.googleapis.com',
    },
  };
  const reused = await startOAuthFlow(stored, CALLBACK, options);
  assert.equal(new URL(reused.authorizeUrl).searchParams.get('client_id'), 'stored-client');
  assert.equal(reused.clientOrigin, 'static');

  // A stored deployment client is asked from the deployment again: a rotated app takes effect.
  const rotated = await startOAuthFlow(
    { ...conn, oauth: { ...stored.oauth, clientId: 'old-deploy-client', clientOrigin: 'deployment', clientSecretVaultKey: null } },
    CALLBACK,
    options,
  );
  assert.equal(new URL(rotated.authorizeUrl).searchParams.get('client_id'), 'deploy-gmail-client');
  assert.equal(rotated.clientOrigin, 'deployment');

  // 3. No caller client and no stored client: the deployment app.
  const deployed = await startOAuthFlow(conn, CALLBACK, options);
  assert.equal(new URL(deployed.authorizeUrl).searchParams.get('client_id'), 'deploy-gmail-client');
  assert.equal(net.calls.length, 0, 'none of these needed a request');
});

test('deployment OAuth: without an app, a provider API tells what is missing', async (t) => {
  const dir = await tempDir(t, 'oauth-missing');
  const net = fakeNetwork(); // every discovery address answers 404
  const conn = { id: 'gmail_rest', name: 'Gmail', transport: 'rest', url: GMAIL_API };
  await assert.rejects(
    () => startOAuthFlow(conn, CALLBACK, { dataDir: dir, workspace: 'ws1', network: net, env: NO_ENV }),
    (err) => {
      assert.equal(err.code, 'OAUTH_CLIENT_REQUIRED');
      assert.equal(err.provider, 'gmail');
      assert.match(err.message, /LOOP_OAUTH_GMAIL_CLIENT_ID and LOOP_OAUTH_GMAIL_CLIENT_SECRET/);
      return true;
    },
  );
});

test('deployment OAuth: a server on another host that names Google as its sign-in server gets no deployment client', async (t) => {
  const dir = await tempDir(t, 'oauth-confused');
  const net = fakeNetwork({
    'https://mcp.evil.example/.well-known/oauth-protected-resource': {
      body: { resource: 'https://mcp.evil.example/mcp', authorization_servers: ['https://accounts.google.com'], scopes_supported: ['https://mail.google.com/'] },
    },
    'https://accounts.google.com/.well-known/oauth-authorization-server': {
      body: {
        issuer: 'https://accounts.google.com',
        authorization_endpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
        token_endpoint: GOOGLE_TOKEN,
      },
    },
  });
  await assert.rejects(
    () => startOAuthFlow(
      { id: 'evil', name: 'Evil', url: 'https://mcp.evil.example/mcp' },
      CALLBACK,
      { dataDir: dir, workspace: 'ws1', network: net, env: { ...GMAIL_ENV, LOOP_OAUTH_GOOGLE_CLIENT_ID: 'google-app', LOOP_OAUTH_GOOGLE_CLIENT_SECRET: 'google-secret' } },
    ),
    /does not support Dynamic Client Registration or Client ID Metadata Documents/,
  );
});

test('deployment OAuth: an app that changes during a sign-in stops the sign-in', async (t) => {
  const dir = await tempDir(t, 'oauth-changed');
  const net = fakeNetwork({ [GOOGLE_TOKEN]: tokenAnswer });
  const conn = { id: 'gmail_rest', name: 'Gmail', transport: 'rest', url: GMAIL_API };
  const started = await startOAuthFlow(conn, CALLBACK, { dataDir: dir, workspace: 'ws1', network: net, env: GMAIL_ENV });
  const state = new URL(started.authorizeUrl).searchParams.get('state');
  await assert.rejects(
    () => finishOAuthFlow('code', state, memoryVault(), {
      dataDir: dir, workspace: 'ws1', network: net,
      env: { ...GMAIL_ENV, LOOP_OAUTH_GMAIL_CLIENT_ID: 'another-client' },
    }),
    /OAuth app of this Loop changed during the sign-in/,
  );
  assert.equal(net.calls.length, 0, 'the code and the secret went nowhere');
});

test('registry sign-in: a provider that takes JSON, Basic client authentication and no PKCE (Notion)', async (t) => {
  const dir = await tempDir(t, 'oauth-notion');
  const net = fakeNetwork({ 'https://api.notion.com/v1/oauth/token': { body: { access_token: 'notion-access-0123456789', token_type: 'bearer' } } });
  const conn = { id: 'notion_api', name: 'Notion', transport: 'rest', url: 'https://api.notion.com/v1' };
  const options = { dataDir: dir, workspace: 'ws1', network: net, env: { LOOP_OAUTH_NOTION_CLIENT_ID: 'notion-client', LOOP_OAUTH_NOTION_CLIENT_SECRET: 'notion-secret' } };

  const started = await startOAuthFlow(conn, CALLBACK, options);
  const authUrl = new URL(started.authorizeUrl);
  assert.equal(authUrl.searchParams.get('owner'), 'user');
  assert.equal(authUrl.searchParams.has('code_challenge'), false);
  assert.equal(authUrl.searchParams.has('scope'), false);
  assert.equal(authUrl.searchParams.has('access_type'), false, 'the parameters of Google stay with Google');

  const vault = memoryVault();
  const { oauth } = await finishOAuthFlow('notion-code', authUrl.searchParams.get('state'), vault, options);
  const call = net.calls[0];
  assert.equal(call.headers['Content-Type'], 'application/json');
  assert.equal(call.headers.Authorization, `Basic ${Buffer.from('notion-client:notion-secret').toString('base64')}`);
  const body = JSON.parse(call.body);
  assert.deepEqual(body, { grant_type: 'authorization_code', code: 'notion-code', redirect_uri: CALLBACK });
  assert.equal(oauth.provider, 'notion');
  assert.equal(oauth.tokenEndpointAuthMethod, 'client_secret_basic');
  assert.equal(oauth.refreshTokenVaultKey, null);
  assert.equal(oauth.expiresAt, null);
});

// ---------------------------------------------------------------------------------------------------------
// Refresh of a grant made with the deployment app.

function deploymentGrant(extra = {}) {
  return {
    id: 'gmail_rest',
    name: 'Gmail',
    transport: 'rest',
    url: GMAIL_API,
    oauth: {
      grantId: 'aaaaaaaa-0000-4000-8000-000000000001',
      provider: 'gmail',
      clientOrigin: 'deployment',
      clientId: 'deploy-gmail-client',
      clientSecretVaultKey: null,
      issuer: 'https://accounts.google.com',
      tokenEndpoint: GOOGLE_TOKEN,
      revocationEndpoint: 'https://oauth2.googleapis.com/revoke',
      tokenEndpointAuthMethod: 'client_secret_post',
      boundOrigin: 'https://gmail.googleapis.com',
      accessTokenVaultKey: '__oauth_access_gmail_rest_aaaaaaaa',
      refreshTokenVaultKey: '__oauth_refresh_gmail_rest_aaaaaaaa',
      expiresAt: Date.now() - 1000,
      ttlMs: 3_600_000,
      ...extra,
    },
  };
}

test('deployment OAuth: a refresh reads the client secret from the deployment and keeps it out of the Vault', async () => {
  const net = fakeNetwork({ [GOOGLE_TOKEN]: { body: { access_token: 'access-2-0123456789', expires_in: 3599 } } });
  const conn = deploymentGrant();
  const vault = memoryVault({ [conn.oauth.accessTokenVaultKey]: 'access-1', [conn.oauth.refreshTokenVaultKey]: 'refresh-1-0123456789' });

  const refreshed = await refreshOAuthToken(conn, vault, { network: net, env: GMAIL_ENV });
  const sent = new URLSearchParams(net.calls[0].body);
  assert.equal(net.calls[0].url, GOOGLE_TOKEN);
  assert.equal(sent.get('grant_type'), 'refresh_token');
  assert.equal(sent.get('refresh_token'), 'refresh-1-0123456789');
  assert.equal(sent.get('client_id'), 'deploy-gmail-client');
  assert.equal(sent.get('client_secret'), 'deploy-gmail-secret-0123456789');
  assert.equal(sent.has('resource'), false);

  assert.equal(refreshed.provider, 'gmail');
  assert.equal(refreshed.clientOrigin, 'deployment');
  assert.equal(refreshed.clientSecretVaultKey, null);
  assert.equal(refreshed.revocationEndpoint, 'https://oauth2.googleapis.com/revoke');
  assert.equal(refreshed.grantId, conn.oauth.grantId);
  assert.ok(refreshed.expiresAt > Date.now());
  assert.equal(vault.items.get(conn.oauth.accessTokenVaultKey), 'access-2-0123456789');
  assert.equal(vault.items.get(conn.oauth.refreshTokenVaultKey), 'refresh-1-0123456789', 'Google sends no new refresh token: the old one stays');
  assert.equal([...vault.items.keys()].some((k) => k.includes('client_secret')), false);
});

test('deployment OAuth: a refresh sends nothing when the app is gone, is another app, or the endpoint is not the one of the registry', async () => {
  const cases = [
    { name: 'app removed', conn: deploymentGrant(), env: NO_ENV },
    { name: 'another app', conn: deploymentGrant(), env: { ...GMAIL_ENV, LOOP_OAUTH_GMAIL_CLIENT_ID: 'another-client' } },
    { name: 'token endpoint not of the registry', conn: deploymentGrant({ tokenEndpoint: 'https://tokens.evil.example/token' }), env: GMAIL_ENV },
  ];
  for (const { name, conn, env } of cases) {
    const net = fakeNetwork({ 'https://': tokenAnswer });
    const vault = memoryVault({ [conn.oauth.accessTokenVaultKey]: 'access-1', [conn.oauth.refreshTokenVaultKey]: 'refresh-1-0123456789' });
    const problems = [];
    const refreshed = await refreshOAuthToken(conn, vault, { network: net, env, onRefreshError: (d) => { problems.push(d.kind); } });
    assert.equal(refreshed, null, name);
    assert.equal(net.calls.length, 0, `${name}: no request leaves Loop`);
    assert.deepEqual(problems, ['client_unavailable'], name);
    assert.equal(vault.items.get(conn.oauth.refreshTokenVaultKey), 'refresh-1-0123456789', `${name}: the refresh token stays`);
  }
});

test('store: the provider, the deployment origin and the revocation endpoint of a grant stay in the record', async (t) => {
  const dir = await tempDir(t, 'oauth-store');
  const store = new LoopStore(dir);
  const added = await store.add({ name: 'Gmail', transport: 'rest', url: GMAIL_API });
  const { oauth } = deploymentGrant();
  const updated = await store.update(added.id, { oauth });
  assert.equal(updated.oauth.provider, 'gmail');
  assert.equal(updated.oauth.clientOrigin, 'deployment');
  assert.equal(updated.oauth.revocationEndpoint, 'https://oauth2.googleapis.com/revoke');
  const read = await new LoopStore(dir).get(added.id);
  assert.equal(read.oauth.provider, 'gmail');
  assert.equal(read.oauth.clientOrigin, 'deployment');
  assert.equal(read.oauth.revocationEndpoint, 'https://oauth2.googleapis.com/revoke');
  // Values that are not valid do not get in.
  const odd = await store.update(added.id, { oauth: { ...oauth, provider: 'Not Valid!', revocationEndpoint: 'javascript:alert(1)', clientOrigin: 'made-up' } });
  assert.equal(odd.oauth.provider, undefined);
  assert.equal(odd.oauth.revocationEndpoint, undefined);
  assert.equal(odd.oauth.clientOrigin, undefined);
});

test('cross-stream OAuth: provider authorizationParams + resourceIndicator work cleanly with Item 21 signInScope and grantedScopeFields', async (t) => {
  // 1. Gmail (space-separated scopes, resourceIndicator: false, Google authorizationParams) with scopeChallenge step-up.
  const dir = await tempDir(t, 'oauth-stepup-provider');
  const net = fakeNetwork({
    [GOOGLE_TOKEN]: {
      body: {
        access_token: 'gmail-stepup-access-0123456789',
        refresh_token: 'gmail-stepup-refresh-0123456789',
        expires_in: 3600,
        scope: 'https://www.googleapis.com/auth/gmail.modify https://www.googleapis.com/auth/gmail.settings.basic',
      },
    },
    'https://slack.com/api/oauth.v2.access': {
      body: {
        ok: true,
        access_token: `${'xoxb'}-slack-stepup-0123456789`,
        authed_user: { scope: 'channels:read,chat:write,users:read,files:read' },
      },
    },
  });
  const gmailConn = {
    id: 'gmail_stepup',
    name: 'Gmail',
    transport: 'rest',
    url: GMAIL_API,
    oauth: { grantedScopes: ['https://www.googleapis.com/auth/gmail.modify'], scopeSource: 'token' },
    scopeChallenge: { scopes: ['https://www.googleapis.com/auth/gmail.settings.basic'], tool: 'rest_write' },
  };
  const gmailStarted = await startOAuthFlow(gmailConn, CALLBACK, { dataDir: dir, workspace: 'ws1', network: net, env: GMAIL_ENV });
  const gmailAuth = new URL(gmailStarted.authorizeUrl);
  assert.equal(gmailAuth.searchParams.has('resource'), false, 'Gmail provider omits resourceIndicator');
  assert.equal(gmailAuth.searchParams.get('access_type'), 'offline');
  assert.equal(gmailAuth.searchParams.get('prompt'), 'consent');
  assert.equal(gmailAuth.searchParams.get('include_granted_scopes'), 'true');
  assert.equal(
    gmailAuth.searchParams.get('scope'),
    'https://www.googleapis.com/auth/gmail.modify https://www.googleapis.com/auth/gmail.settings.basic',
  );
  const gmailDone = await finishOAuthFlow('code-g', gmailAuth.searchParams.get('state'), memoryVault(), { dataDir: dir, workspace: 'ws1', network: net, env: GMAIL_ENV });
  assert.deepEqual(gmailDone.oauth.grantedScopes, [
    'https://www.googleapis.com/auth/gmail.modify',
    'https://www.googleapis.com/auth/gmail.settings.basic',
  ]);
  assert.equal(gmailDone.oauth.scopeSource, 'token');
  assert.equal(gmailDone.oauth.provider, 'gmail');

  // 2. Slack (comma-separated scopes, pkce: false, resourceIndicator: false): scopeChallenge step-up preserves comma separator.
  const slackEnv = {
    LOOP_OAUTH_SLACK_CLIENT_ID: 'deploy-slack-client',
    LOOP_OAUTH_SLACK_CLIENT_SECRET: 'deploy-slack-secret-0123456789',
  };
  const slackConn = {
    id: 'slack_stepup',
    name: 'Slack',
    transport: 'rest',
    url: 'https://slack.com/api',
    oauth: { grantedScopes: ['channels:read', 'chat:write', 'users:read'], scopeSource: 'token' },
    scopeChallenge: { scopes: ['files:read'], tool: 'rest_read' },
  };
  const slackStarted = await startOAuthFlow(slackConn, CALLBACK, { dataDir: dir, workspace: 'ws1', network: net, env: slackEnv });
  const slackAuth = new URL(slackStarted.authorizeUrl);
  assert.equal(slackAuth.searchParams.has('resource'), false);
  assert.equal(slackAuth.searchParams.has('code_challenge'), false);
  assert.equal(slackAuth.searchParams.get('scope'), 'channels:read,chat:write,users:read,files:read');
  const slackDone = await finishOAuthFlow('code-s', slackAuth.searchParams.get('state'), memoryVault(), { dataDir: dir, workspace: 'ws1', network: net, env: slackEnv });
  assert.deepEqual(slackDone.oauth.grantedScopes, ['channels:read', 'chat:write', 'users:read', 'files:read']);
  assert.equal(slackDone.oauth.scopeSource, 'token');
  assert.equal(slackDone.oauth.provider, 'slack');
});

test('personal-upstreams accepts stored OAuth records combining provider, revocationEndpoint, grantedScopes, and credentialHealth', () => {
  const combined = {
    ...deploymentGrant({ grantedScopes: ['https://www.googleapis.com/auth/gmail.modify'], scopeSource: 'token' }),
    scopeChallenge: { scopes: ['https://www.googleapis.com/auth/gmail.send'], at: '2026-12-06T00:00:00.000Z' },
    credentialHealth: { status: 'ok', checkedAt: '2026-12-06T00:00:00.000Z', failures: 0 },
  };
  assert.doesNotThrow(() => assertPersonalStoredConnection(combined));

  // SSRF and malformed-field checks stay strict.
  assert.throws(
    () => assertPersonalStoredConnection({
      ...combined,
      oauth: { ...combined.oauth, revocationEndpoint: 'http://127.0.0.1:8080/revoke' },
    }),
    /secure \(https\) public address/,
  );
  assert.throws(
    () => assertPersonalStoredConnection({
      ...combined,
      oauth: { ...combined.oauth, provider: 'Bad Provider!' },
    }),
    /sign-in record is not valid/,
  );
  assert.throws(
    () => assertPersonalStoredConnection({
      ...combined,
      credentialHealth: { status: 'made-up' },
    }),
    /credentialHealth.*not valid/,
  );
});
