// Browser copy of TRANSPORTS in lib/transports.mjs. test/rest-lifecycle.test.mjs checks that both are equal.

export const TRANSPORTS = Object.freeze({
  http: Object.freeze({ remote: true, mcp: true, api: false, hasSpec: false, oauthPreflight: true, lendable: true, cloudMovable: true, label: 'Web' }),
  sse: Object.freeze({ remote: true, mcp: true, api: false, hasSpec: false, oauthPreflight: true, lendable: true, cloudMovable: true, label: 'Web' }),
  stdio: Object.freeze({ remote: false, mcp: true, api: false, hasSpec: false, oauthPreflight: false, lendable: false, cloudMovable: false, label: 'On this computer' }),
  hub: Object.freeze({ remote: false, mcp: false, api: false, hasSpec: false, oauthPreflight: false, lendable: true, cloudMovable: false, label: 'Hub app' }),
  openapi: Object.freeze({ remote: true, mcp: false, api: true, hasSpec: true, oauthPreflight: false, lendable: true, cloudMovable: true, label: 'API' }),
  graphql: Object.freeze({ remote: true, mcp: false, api: true, hasSpec: true, oauthPreflight: false, lendable: true, cloudMovable: true, label: 'API' }),
  rest: Object.freeze({ remote: true, mcp: false, api: true, hasSpec: false, oauthPreflight: false, lendable: true, cloudMovable: true, label: 'API' }),
});

// The long name that a connection's details show.
export const TRANSPORT_DETAIL_LABELS = Object.freeze({
  http: 'Streamable HTTP (http)',
  sse: 'Server-Sent Events (sse)',
  stdio: 'Local (stdio)',
  hub: 'Hub app',
  openapi: 'OpenAPI',
  graphql: 'GraphQL API',
  rest: 'REST API',
});

export function isApiTransport(t) {
  return Boolean(TRANSPORTS[String(t || '').toLowerCase()]?.api);
}
