// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The OAuth provider registry: the sign-in facts of the services that have no Dynamic Client
// Registration and no Client ID Metadata Document (Gmail, GitHub, Slack, Notion, Linear...), and the
// OAuth apps of this deployment (a client ID and a client secret that the operator registered with a
// provider). lib/oauth.mjs reads both; this module has no imports from Loop and does no network work.
//
// A provider is found by the host of a connection only (`apiHosts`), never by what a server says about
// itself: a deployment client and the scopes of a provider must not serve a sign-in whose token then
// goes to another host.

/**
 * @typedef {object} OAuthRevocation
 * @property {string} url                Revocation endpoint. "{client_id}" is filled with the client ID.
 * @property {'POST'|'DELETE'} method
 * @property {'rfc7009'|'bearer'|'json'} style
 *   rfc7009: form body `token` + `token_type_hint` with the client authentication of the token endpoint.
 *   bearer:  the token itself is the Bearer credential of the request; no body.
 *   json:    JSON body `{ [tokenParam]: token }` with HTTP Basic client authentication.
 * @property {string} [tokenParam]       Name of the token field (default "token").
 * @property {Array<'refresh_token'|'access_token'>} tokenTypes  The token types the endpoint takes.
 * @property {Record<string,string>} [headers]
 *
 * @typedef {object} CredentialTest
 * @property {'GET'|'POST'} method
 * @property {string} url                Absolute https address on one of the hosts of the provider.
 * @property {Record<string,string>} [headers]
 * @property {object} [body]             JSON body of a POST.
 * @property {{ status?: number[], jsonEquals?: { path: string, value: unknown }, jsonAbsent?: string }} expect
 *
 * @typedef {object} OAuthProvider
 * @property {string} id
 * @property {string} name
 * @property {string|null} parent        Provider whose deployment app serves this one when it has none.
 * @property {string} authorizationUrl
 * @property {string} tokenUrl
 * @property {string|null} issuer
 * @property {'client_secret_post'|'client_secret_basic'|'none'} tokenAuthMethod
 * @property {'form'|'json'} tokenRequestFormat
 * @property {boolean} pkce
 * @property {boolean} resourceIndicator Send the RFC 8707 `resource` parameter.
 * @property {string[]} requiredScopes
 * @property {string} scopeSeparator
 * @property {Record<string,string>} authorizationParams
 * @property {string[]} apiHosts
 * @property {OAuthRevocation|null} revocation
 * @property {CredentialTest|null} test
 */

const ID_RE = /^[a-z][a-z0-9-]{0,39}$/;
const HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const TOKEN_AUTH_METHODS = new Set(['client_secret_post', 'client_secret_basic', 'none']);
const REVOCATION_STYLES = new Set(['rfc7009', 'bearer', 'json']);
const TOKEN_TYPES = new Set(['refresh_token', 'access_token']);
const MAX_SCOPES = 64;

function fail(id, problem) {
  throw new Error(`OAuth provider "${id}": ${problem}`);
}

function httpsUrl(id, field, value) {
  let parsed;
  try {
    parsed = new URL(String(value));
  } catch {
    fail(id, `${field} is not a valid address.`);
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.hash) {
    fail(id, `${field} must be an https address without a user, a password or a fragment.`);
  }
  return String(value);
}

function stringRecord(id, field, value) {
  if (value === undefined || value === null) return {};
  if (typeof value !== 'object' || Array.isArray(value)) fail(id, `${field} must be an object of strings.`);
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (typeof v !== 'string' || /[\r\n]/.test(k) || /[\r\n]/.test(v)) fail(id, `${field}.${k} must be a one-line string.`);
    out[k] = v;
  }
  return out;
}

function hostList(id, field, value) {
  if (!Array.isArray(value)) fail(id, `${field} must be a list of host names.`);
  const out = [];
  for (const raw of value) {
    const host = String(raw).trim().toLowerCase();
    if (!HOST_RE.test(host)) fail(id, `${field} has an invalid host name "${String(raw).slice(0, 80)}".`);
    if (!out.includes(host)) out.push(host);
  }
  return out;
}

function scopeList(id, field, value) {
  if (!Array.isArray(value)) fail(id, `${field} must be a list of scopes.`);
  if (value.length > MAX_SCOPES) fail(id, `${field} has more than ${MAX_SCOPES} scopes.`);
  const out = [];
  for (const raw of value) {
    if (typeof raw !== 'string' || !raw || /[\s,"\\]/.test(raw) || raw.length > 256) {
      fail(id, `${field} has an invalid scope.`);
    }
    if (!out.includes(raw)) out.push(raw);
  }
  return out;
}

function onHosts(id, field, url, hosts) {
  const host = new URL(url).hostname.toLowerCase();
  if (!hosts.includes(host)) fail(id, `${field} must be on one of its apiHosts (${hosts.join(', ') || 'none'}).`);
}

/**
 * Checks one provider definition and returns it in its complete, frozen form. Throws an Error that
 * names the provider and the field.
 * @returns {OAuthProvider}
 */
export function defineOAuthProvider(raw) {
  const id = typeof raw?.id === 'string' ? raw.id : '';
  if (!ID_RE.test(id)) throw new Error(`OAuth provider id "${String(raw?.id).slice(0, 60)}" is not valid.`);
  if (typeof raw.name !== 'string' || !raw.name.trim()) fail(id, 'name is required.');
  const parent = raw.parent === undefined || raw.parent === null ? null : String(raw.parent);
  if (parent !== null && (!ID_RE.test(parent) || parent === id)) fail(id, 'parent is not a valid provider id.');
  const tokenAuthMethod = raw.tokenAuthMethod ?? 'client_secret_post';
  if (!TOKEN_AUTH_METHODS.has(tokenAuthMethod)) fail(id, 'tokenAuthMethod is not known.');
  const tokenRequestFormat = raw.tokenRequestFormat ?? 'form';
  if (tokenRequestFormat !== 'form' && tokenRequestFormat !== 'json') fail(id, 'tokenRequestFormat must be "form" or "json".');
  const scopeSeparator = raw.scopeSeparator ?? ' ';
  if (scopeSeparator !== ' ' && scopeSeparator !== ',') fail(id, 'scopeSeparator must be a space or a comma.');
  const apiHosts = hostList(id, 'apiHosts', raw.apiHosts ?? []);

  let revocation = null;
  if (raw.revocation) {
    const r = raw.revocation;
    if (!REVOCATION_STYLES.has(r.style)) fail(id, 'revocation.style is not known.');
    const method = r.method ?? 'POST';
    if (method !== 'POST' && method !== 'DELETE') fail(id, 'revocation.method must be POST or DELETE.');
    httpsUrl(id, 'revocation.url', String(r.url).replaceAll('{client_id}', 'client'));
    const tokenTypes = Array.isArray(r.tokenTypes) && r.tokenTypes.length ? [...r.tokenTypes] : ['refresh_token', 'access_token'];
    if (!tokenTypes.every((t) => TOKEN_TYPES.has(t))) fail(id, 'revocation.tokenTypes has an unknown token type.');
    const tokenParam = r.tokenParam ?? 'token';
    if (typeof tokenParam !== 'string' || !/^[a-z_]{1,32}$/.test(tokenParam)) fail(id, 'revocation.tokenParam is not valid.');
    revocation = Object.freeze({
      url: String(r.url),
      method,
      style: r.style,
      tokenParam,
      tokenTypes: Object.freeze(tokenTypes),
      headers: Object.freeze(stringRecord(id, 'revocation.headers', r.headers)),
    });
  }

  let test = null;
  if (raw.test) {
    const t = raw.test;
    const method = t.method ?? 'GET';
    if (method !== 'GET' && method !== 'POST') fail(id, 'test.method must be GET or POST.');
    httpsUrl(id, 'test.url', t.url);
    onHosts(id, 'test.url', t.url, apiHosts);
    const expect = t.expect && typeof t.expect === 'object' ? t.expect : {};
    const status = expect.status === undefined ? [200] : expect.status;
    if (!Array.isArray(status) || !status.length || !status.every((s) => Number.isInteger(s) && s >= 100 && s <= 599)) {
      fail(id, 'test.expect.status must be a list of HTTP statuses.');
    }
    if (expect.jsonEquals !== undefined && (typeof expect.jsonEquals?.path !== 'string' || !expect.jsonEquals.path)) {
      fail(id, 'test.expect.jsonEquals needs a path.');
    }
    if (expect.jsonAbsent !== undefined && (typeof expect.jsonAbsent !== 'string' || !expect.jsonAbsent)) {
      fail(id, 'test.expect.jsonAbsent must be a path.');
    }
    if (t.body !== undefined && (method !== 'POST' || !t.body || typeof t.body !== 'object')) {
      fail(id, 'test.body must be an object, on a POST.');
    }
    test = Object.freeze({
      method,
      url: t.url,
      headers: Object.freeze(stringRecord(id, 'test.headers', t.headers)),
      ...(t.body !== undefined ? { body: Object.freeze(structuredClone(t.body)) } : {}),
      expect: Object.freeze({
        status: Object.freeze([...status]),
        ...(expect.jsonEquals !== undefined
          ? { jsonEquals: Object.freeze({ path: expect.jsonEquals.path, value: expect.jsonEquals.value }) }
          : {}),
        ...(expect.jsonAbsent !== undefined ? { jsonAbsent: expect.jsonAbsent } : {}),
      }),
    });
  }

  return Object.freeze({
    id,
    name: raw.name.trim(),
    parent,
    authorizationUrl: httpsUrl(id, 'authorizationUrl', raw.authorizationUrl),
    tokenUrl: httpsUrl(id, 'tokenUrl', raw.tokenUrl),
    issuer: raw.issuer === undefined || raw.issuer === null ? null : httpsUrl(id, 'issuer', raw.issuer).replace(/\/+$/, ''),
    tokenAuthMethod,
    tokenRequestFormat,
    pkce: raw.pkce !== false,
    resourceIndicator: raw.resourceIndicator === true,
    requiredScopes: Object.freeze(scopeList(id, 'requiredScopes', raw.requiredScopes ?? [])),
    scopeSeparator,
    authorizationParams: Object.freeze(stringRecord(id, 'authorizationParams', raw.authorizationParams)),
    apiHosts: Object.freeze(apiHosts),
    revocation,
    test,
  });
}

const GOOGLE = {
  authorizationUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
  tokenUrl: 'https://oauth2.googleapis.com/token',
  issuer: 'https://accounts.google.com',
  tokenAuthMethod: 'client_secret_post',
  // Google gives a refresh token only for offline access, and again only when it asks for consent.
  authorizationParams: { access_type: 'offline', prompt: 'consent', include_granted_scopes: 'true' },
  revocation: { url: 'https://oauth2.googleapis.com/revoke', method: 'POST', style: 'rfc7009' },
};

const BUILT_IN = [
  {
    id: 'google',
    name: 'Google',
    ...GOOGLE,
    requiredScopes: ['openid', 'email', 'profile'],
    apiHosts: ['www.googleapis.com', 'people.googleapis.com'],
    test: { method: 'GET', url: 'https://www.googleapis.com/oauth2/v3/userinfo', expect: { status: [200] } },
  },
  {
    id: 'gmail',
    name: 'Gmail',
    parent: 'google',
    ...GOOGLE,
    // Read, write and send mail, without the right to delete mail for good.
    requiredScopes: ['https://www.googleapis.com/auth/gmail.modify'],
    apiHosts: ['gmail.googleapis.com'],
    test: { method: 'GET', url: 'https://gmail.googleapis.com/gmail/v1/users/me/profile', expect: { status: [200] } },
  },
  {
    id: 'github',
    name: 'GitHub',
    authorizationUrl: 'https://github.com/login/oauth/authorize',
    tokenUrl: 'https://github.com/login/oauth/access_token',
    tokenAuthMethod: 'client_secret_post',
    requiredScopes: ['repo', 'read:user'],
    apiHosts: ['api.github.com'],
    // GitHub has no RFC 7009 endpoint: an app deletes its grant with its own Basic credentials.
    revocation: {
      url: 'https://api.github.com/applications/{client_id}/grant',
      method: 'DELETE',
      style: 'json',
      tokenParam: 'access_token',
      tokenTypes: ['access_token'],
      headers: { Accept: 'application/vnd.github+json' },
    },
    test: {
      method: 'GET',
      url: 'https://api.github.com/user',
      headers: { Accept: 'application/vnd.github+json' },
      expect: { status: [200] },
    },
  },
  {
    id: 'slack',
    name: 'Slack',
    authorizationUrl: 'https://slack.com/oauth/v2/authorize',
    tokenUrl: 'https://slack.com/api/oauth.v2.access',
    tokenAuthMethod: 'client_secret_post',
    pkce: false,
    requiredScopes: ['channels:read', 'chat:write', 'users:read'],
    scopeSeparator: ',',
    apiHosts: ['slack.com'],
    revocation: { url: 'https://slack.com/api/auth.revoke', method: 'POST', style: 'bearer', tokenTypes: ['access_token'] },
    // Slack answers HTTP 200 for a refused token too; the verdict is the "ok" field.
    test: {
      method: 'POST',
      url: 'https://slack.com/api/auth.test',
      expect: { status: [200], jsonEquals: { path: 'ok', value: true } },
    },
  },
  {
    id: 'notion',
    name: 'Notion',
    authorizationUrl: 'https://api.notion.com/v1/oauth/authorize',
    tokenUrl: 'https://api.notion.com/v1/oauth/token',
    tokenAuthMethod: 'client_secret_basic',
    tokenRequestFormat: 'json',
    pkce: false,
    requiredScopes: [],
    authorizationParams: { owner: 'user' },
    apiHosts: ['api.notion.com'],
    revocation: { url: 'https://api.notion.com/v1/oauth/revoke', method: 'POST', style: 'json', tokenTypes: ['access_token'] },
    test: {
      method: 'GET',
      url: 'https://api.notion.com/v1/users/me',
      headers: { 'Notion-Version': '2022-06-28' },
      expect: { status: [200] },
    },
  },
  {
    id: 'linear',
    name: 'Linear',
    authorizationUrl: 'https://linear.app/oauth/authorize',
    tokenUrl: 'https://api.linear.app/oauth/token',
    tokenAuthMethod: 'client_secret_post',
    requiredScopes: ['read', 'write'],
    scopeSeparator: ',',
    apiHosts: ['api.linear.app'],
    revocation: { url: 'https://api.linear.app/oauth/revoke', method: 'POST', style: 'bearer', tokenTypes: ['access_token'] },
    // A GraphQL API answers HTTP 200 with "errors" for a refused token.
    test: {
      method: 'POST',
      url: 'https://api.linear.app/graphql',
      body: { query: '{ viewer { id } }' },
      expect: { status: [200], jsonAbsent: 'errors' },
    },
  },
  {
    id: 'microsoft',
    name: 'Microsoft',
    authorizationUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
    tokenUrl: 'https://login.microsoftonline.com/common/oauth2/v2.0/token',
    tokenAuthMethod: 'client_secret_post',
    requiredScopes: ['offline_access', 'User.Read'],
    apiHosts: ['graph.microsoft.com'],
    // The Microsoft identity platform has no endpoint that revokes one grant.
    revocation: null,
    test: { method: 'GET', url: 'https://graph.microsoft.com/v1.0/me', expect: { status: [200] } },
  },
];

const PROVIDERS = new Map(BUILT_IN.map((raw) => [raw.id, defineOAuthProvider(raw)]));
for (const provider of PROVIDERS.values()) {
  if (provider.parent && !PROVIDERS.has(provider.parent)) fail(provider.id, `parent "${provider.parent}" is not in the registry.`);
}

/** @returns {OAuthProvider[]} */
export function listOAuthProviders() {
  return [...PROVIDERS.values()];
}

/** @returns {OAuthProvider|null} */
export function getOAuthProvider(id) {
  return typeof id === 'string' ? PROVIDERS.get(id.trim().toLowerCase()) || null : null;
}

function hostOf(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return null;
  try {
    const parsed = new URL(rawUrl.trim());
    return parsed.protocol === 'https:' ? parsed.hostname.toLowerCase() : null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------------------------------------
// Deployment OAuth apps.
//
// One provider: LOOP_OAUTH_<ID>_CLIENT_ID, LOOP_OAUTH_<ID>_CLIENT_SECRET, and optionally
// LOOP_OAUTH_<ID>_SCOPES (the scopes to ask for in place of requiredScopes) and LOOP_OAUTH_<ID>_HOSTS
// (more hosts of this provider that the operator trusts, such as its own MCP server). <ID> is the
// provider id in upper case with "-" as "_" (LOOP_OAUTH_GMAIL_CLIENT_ID).
// All providers at once: LOOP_OAUTH_APPS, a JSON object { "<id>": { clientId, clientSecret, scopes, hosts } }.
// A caller can pass the same object as `apps` (configuration that is not in the environment).

function envKey(id, field) {
  return `LOOP_OAUTH_${id.toUpperCase().replaceAll('-', '_')}_${field}`;
}

function cleanText(value, max) {
  return typeof value === 'string' && value.trim() && value.length <= max && !/[\u0000-\u001f\u007f]/.test(value)
    ? value.trim()
    : null;
}

function splitList(value) {
  if (Array.isArray(value)) return value.map((v) => String(v).trim()).filter(Boolean);
  if (typeof value !== 'string') return [];
  return value.split(/[\s,]+/).map((v) => v.trim()).filter(Boolean);
}

function appFromObject(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const clientId = cleanText(raw.clientId ?? raw.client_id, 512);
  if (!clientId) return null;
  return {
    clientId,
    clientSecret: cleanText(raw.clientSecret ?? raw.client_secret, 4096),
    scopes: splitList(raw.scopes),
    hosts: splitList(raw.hosts).map((h) => h.toLowerCase()).filter((h) => HOST_RE.test(h)),
  };
}

function jsonApps(env) {
  const raw = env?.LOOP_OAUTH_APPS;
  if (typeof raw !== 'string' || !raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {}; // A broken value configures no app; it never stops a sign-in that needs none.
  }
}

function ownDeploymentApp(id, { env, apps }) {
  const fromConfig = apps && Object.hasOwn(apps, id) ? appFromObject(apps[id]) : null;
  if (fromConfig) return fromConfig;
  const fromEnv = appFromObject({
    clientId: env?.[envKey(id, 'CLIENT_ID')],
    clientSecret: env?.[envKey(id, 'CLIENT_SECRET')],
    scopes: env?.[envKey(id, 'SCOPES')],
    hosts: env?.[envKey(id, 'HOSTS')],
  });
  if (fromEnv) return fromEnv;
  const json = jsonApps(env);
  return Object.hasOwn(json, id) ? appFromObject(json[id]) : null;
}

/**
 * The OAuth app of this deployment for one provider, or null. A provider without its own app uses
 * the app of its parent (Gmail uses the Google app), with its own scopes.
 * @returns {{ providerId: string, appId: string, clientId: string, clientSecret: string|null, scopes: string[] }|null}
 */
export function deploymentOAuthClient(providerId, { env = process.env, apps = null } = {}) {
  const provider = getOAuthProvider(providerId);
  if (!provider) return null;
  const own = ownDeploymentApp(provider.id, { env, apps });
  const app = own || (provider.parent ? ownDeploymentApp(provider.parent, { env, apps }) : null);
  if (!app) return null;
  const scopes = own && own.scopes.length ? own.scopes : [...provider.requiredScopes];
  return {
    providerId: provider.id,
    appId: own ? provider.id : provider.parent,
    clientId: app.clientId,
    clientSecret: app.clientSecret,
    scopes: scopes.slice(0, MAX_SCOPES),
  };
}

/**
 * The provider of a connection address: the provider whose `apiHosts` (or whose deployment
 * LOOP_OAUTH_<ID>_HOSTS) has the host of the https address. null for any other address.
 * @returns {OAuthProvider|null}
 */
export function findOAuthProviderForUrl(rawUrl, { env = process.env, apps = null } = {}) {
  const host = hostOf(rawUrl);
  if (!host) return null;
  for (const provider of PROVIDERS.values()) {
    if (provider.apiHosts.includes(host)) return provider;
  }
  for (const provider of PROVIDERS.values()) {
    if (ownDeploymentApp(provider.id, { env, apps })?.hosts.includes(host)) return provider;
  }
  return null;
}

/**
 * The sign-in metadata of a provider, in the form that discoverOAuth (lib/oauth.mjs) returns.
 * `scopes` replaces the required scopes of the provider.
 */
export function providerOAuthMetadata(provider, { scopes = null } = {}) {
  const asked = Array.isArray(scopes) && scopes.length ? scopes : provider.requiredScopes;
  const authServerOrigin = new URL(provider.issuer || provider.authorizationUrl).origin;
  return {
    provider: provider.id,
    authorizationEndpoint: provider.authorizationUrl,
    tokenEndpoint: provider.tokenUrl,
    registrationEndpoint: null,
    revocationEndpoint: provider.revocation?.style === 'rfc7009' ? provider.revocation.url : null,
    cimdSupported: false,
    tokenEndpointAuthMethods: [provider.tokenAuthMethod],
    grantTypesSupported: ['authorization_code', 'refresh_token'],
    hasPrm: false,
    scope: asked.join(provider.scopeSeparator),
    issuer: provider.issuer,
    authServerUrl: provider.issuer || authServerOrigin,
    authServerOrigin,
    issSupported: false,
  };
}
