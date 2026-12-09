// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The one list of Connection transports and what each can do. Code that branches on a transport asks
// these flags instead of keeping its own list of names, so a new transport is added in one place.
// public/transports.js is the browser copy of TRANSPORTS; test/rest-lifecycle.test.mjs keeps both equal.
//
// remote:         reached over the network at conn.url (not a local program, not a hub child).
// mcp:            speaks the MCP protocol (initialize, tools/list) — an MCP handshake can verify it.
// api:            a plain web API that Loop calls itself (REST, OpenAPI, GraphQL); its tools are compiled.
// hasSpec:        its tools come from a document that Loop can fetch again (OpenAPI spec, GraphQL schema).
// oauthPreflight: before a first save, Loop may look for MCP OAuth sign-in at its address.
// lendable:       the owner can lend it to another person, or the person can add an account of their own.
// cloudMovable:   it can move from a computer's Loop to Loop Cloud.
// label:          the short word that the dashboard and the Loop map show.

export const TRANSPORTS = Object.freeze({
  http: Object.freeze({ remote: true, mcp: true, api: false, hasSpec: false, oauthPreflight: true, lendable: true, cloudMovable: true, label: 'Web' }),
  sse: Object.freeze({ remote: true, mcp: true, api: false, hasSpec: false, oauthPreflight: true, lendable: true, cloudMovable: true, label: 'Web' }),
  stdio: Object.freeze({ remote: false, mcp: true, api: false, hasSpec: false, oauthPreflight: false, lendable: false, cloudMovable: false, label: 'On this computer' }),
  hub: Object.freeze({ remote: false, mcp: false, api: false, hasSpec: false, oauthPreflight: false, lendable: true, cloudMovable: false, label: 'Hub app' }),
  openapi: Object.freeze({ remote: true, mcp: false, api: true, hasSpec: true, oauthPreflight: false, lendable: true, cloudMovable: true, label: 'API' }),
  graphql: Object.freeze({ remote: true, mcp: false, api: true, hasSpec: true, oauthPreflight: false, lendable: true, cloudMovable: true, label: 'API' }),
  rest: Object.freeze({ remote: true, mcp: false, api: true, hasSpec: false, oauthPreflight: false, lendable: true, cloudMovable: true, label: 'API' }),
});

// The names that people and other MCP clients write for a transport.
export const TRANSPORT_ALIASES = Object.freeze({
  http: 'http',
  'streamable-http': 'http',
  streamable_http: 'http',
  streamablehttp: 'http',
  remote: 'http',
  sse: 'sse',
  stdio: 'stdio',
  local: 'stdio',
  hub: 'hub',
  openapi: 'openapi',
  graphql: 'graphql',
  rest: 'rest',
});

export const TRANSPORT_NAMES = Object.freeze(Object.keys(TRANSPORTS));
export const API_TRANSPORTS = Object.freeze(TRANSPORT_NAMES.filter((t) => TRANSPORTS[t].api));

// The transport that a written name means, or null for a name that no transport has.
export function normalizeTransport(raw) {
  if (raw === undefined || raw === null) return null;
  const key = String(raw).trim().toLowerCase();
  return Object.hasOwn(TRANSPORT_ALIASES, key) ? TRANSPORT_ALIASES[key] : null;
}

// A transport name, or a connection-like object with transport/type/command/url.
function transportOf(value) {
  if (value && typeof value === 'object') {
    const named = normalizeTransport(value.transport ?? value.type);
    if (named) return named;
    return value.command && !value.url ? 'stdio' : 'http';
  }
  return normalizeTransport(value);
}

export function transportInfo(value) {
  const t = transportOf(value);
  return t ? TRANSPORTS[t] : null;
}

export const isApiTransport = (value) => Boolean(transportInfo(value)?.api);
export const isRemoteMcpTransport = (value) => {
  const info = transportInfo(value);
  return Boolean(info?.remote && info.mcp);
};
export const isRemoteTransport = (value) => Boolean(transportInfo(value)?.remote);
export const isLendableTransport = (value) => Boolean(transportInfo(value)?.lendable);
export const isCloudMovableTransport = (value) => Boolean(transportInfo(value)?.cloudMovable);
export const wantsOAuthPreflight = (value) => Boolean(transportInfo(value)?.oauthPreflight);
export const transportLabel = (value) => transportInfo(value)?.label || 'Connection';
