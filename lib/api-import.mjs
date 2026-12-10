// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The import of an API as a Loop connection: the tool lists of the REST and GraphQL transports, and
// importApiConnection, which checks an address and its credential and compiles an OpenAPI document.

import { findSecretRefs } from './secret-refs.mjs';
import { createOutboundPolicy } from './outbound-policy.mjs';
import { apiError, normalizeEncodedVaultRefs } from './api-common.mjs';
import { parseYamlOrJson } from './yaml-spec.mjs';
import { compileOpenApiSpec } from './openapi-compile.mjs';

export const GRAPHQL_INTROSPECTION_QUERY = `
  query LoopIntrospect {
    __schema {
      queryType { name fields { name args { name type { name kind ofType { name kind } } } } }
      mutationType { name fields { name args { name type { name kind ofType { name kind } } } } }
    }
  }
`.trim();

function summarizeGraphqlFields(typeObj) {
  const fields = Array.isArray(typeObj?.fields) ? typeObj.fields : [];
  return fields
    .slice(0, 40)
    .map((f) => {
      const args = Array.isArray(f.args) && f.args.length
        ? `(${f.args.map((a) => `${a.name}: ${a.type?.name || a.type?.ofType?.name || a.type?.kind || 'Any'}`).join(', ')})`
        : '';
      return `${f.name}${args}`;
    })
    .join(', ');
}

// The schema part of an introspection answer, or null when the answer has none.
function graphqlSchemaOf(schemaData) {
  return schemaData?.data?.__schema || schemaData?.__schema || null;
}

// True when the GraphQL tools of a connection name the fields of its schema (an earlier schema read gave them).
export function graphqlToolsNameFields(tools) {
  return Array.isArray(tools) && tools.some((t) => /Available (?:queries|mutations): /.test(String(t?.description || '')));
}

export function compileGraphqlTools(schemaData = null, { name = 'GraphQL API' } = {}) {
  const schema = graphqlSchemaOf(schemaData);
  const querySummary = summarizeGraphqlFields(schema?.queryType);
  const mutationSummary = summarizeGraphqlFields(schema?.mutationType);

  const tools = [
    {
      name: 'graphql_query',
      title: `Query ${name}`,
      description: querySummary
        ? `Run a read-only GraphQL query against ${name}. Available queries: ${querySummary}`.slice(0, 900)
        : `Run a read-only GraphQL query against ${name}.`,
      inputSchema: {
        type: 'object',
        properties: {
          query: { type: 'string', description: 'GraphQL query document (must be a query, not a mutation).' },
          variables: { type: 'object', description: 'Optional GraphQL variables object.' },
          operationName: { type: 'string', description: 'Optional operation name.' },
        },
        required: ['query'],
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    {
      name: 'graphql_mutation',
      title: `Mutate ${name}`,
      description: mutationSummary
        ? `Run a GraphQL mutation against ${name}. Available mutations: ${mutationSummary}`.slice(0, 900)
        : `Run a GraphQL mutation against ${name}.`,
      inputSchema: {
        type: 'object',
        properties: {
          query: { type: 'string', description: 'GraphQL mutation document.' },
          variables: { type: 'object', description: 'Optional GraphQL variables object.' },
          operationName: { type: 'string', description: 'Optional operation name.' },
        },
        required: ['query'],
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    },
  ];
  return { tools };
}

// The address that a tool description can show: origin and path only. A query, a user name and a
// password can hold a raw key, and every agent reads a tool description.
function restAddressLabel(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return '';
  try {
    const u = new URL(rawUrl.trim());
    const pathname = normalizeEncodedVaultRefs(u.pathname).replace(/\{\{vault:[^}]*\}\}/g, '…').replace(/\/+$/, '');
    return `${u.origin}${pathname}`;
  } catch {
    return '';
  }
}

export function compileRestTools({ name = 'REST API', url = '', description = '' } = {}) {
  const addressLabel = restAddressLabel(url);
  const targetLabel = addressLabel ? `${name} (${addressLabel})` : name;
  const extraHint = typeof description === 'string' && description.trim()
    ? ` ${description.trim().slice(0, 240)}`
    : '';
  const pathProp = {
    type: 'string',
    description: 'Relative path under the configured API base URL (for example "/sandboxes" or "/sandboxes/sb_123"). Must not contain a scheme, host, or "..".',
  };
  const queryProp = {
    type: 'object',
    description: 'Optional query parameters as key-value pairs (scalar or array of scalars).',
  };
  const headersProp = {
    type: 'object',
    description: 'Optional non-auth request headers (cannot override Authorization or configured connection headers).',
  };

  const tools = [
    {
      name: 'rest_read',
      title: `Read ${name}`,
      description: `Send a read-only GET or HEAD request to ${targetLabel}. Loop injects configured credentials and locks requests to the configured origin and base path.${extraHint}`.slice(0, 900),
      inputSchema: {
        type: 'object',
        properties: {
          path: pathProp,
          method: {
            type: 'string',
            enum: ['GET', 'HEAD'],
            default: 'GET',
            description: 'Read-only HTTP method (GET or HEAD).',
          },
          query: queryProp,
          headers: headersProp,
        },
        required: ['path'],
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    {
      name: 'rest_write',
      title: `Write ${name}`,
      description: `Send a POST, PUT, or PATCH request to ${targetLabel}. Loop injects configured credentials and locks requests to the configured origin and base path.${extraHint}`.slice(0, 900),
      inputSchema: {
        type: 'object',
        properties: {
          method: {
            type: 'string',
            enum: ['POST', 'PUT', 'PATCH'],
            description: 'Write HTTP method (POST, PUT, or PATCH).',
          },
          path: pathProp,
          query: queryProp,
          headers: headersProp,
          body: {
            description: 'Optional request body (JSON object, array, or string).',
          },
        },
        required: ['method', 'path'],
      },
      // PUT and PATCH can replace or overwrite what is there, so this tool says it can destroy data.
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    },
    {
      name: 'rest_delete',
      title: `Delete ${name}`,
      description: `Send a DELETE request to ${targetLabel}. Loop injects configured credentials and locks requests to the configured origin and base path.${extraHint}`.slice(0, 900),
      inputSchema: {
        type: 'object',
        properties: {
          path: pathProp,
          query: queryProp,
          headers: headersProp,
          body: {
            description: 'Optional request body (JSON object, array, or string).',
          },
        },
        required: ['path'],
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true },
    },
  ];
  return { tools };
}

// True when the value has a complete {{vault:KEY}} placeholder and no raw key beside it. A short
// scheme word such as "Bearer" or "Klaviyo-API-Key" can stay.
function isVaultOnlyAuthValue(authValue) {
  const value = String(authValue);
  if (findSecretRefs(value).length === 0) return false;
  const outside = value.replace(/\{\{vault:[A-Za-z0-9_.-]{1,100}\}\}/g, ' ');
  if (outside.includes('{{vault:')) return false;
  for (const run of outside.match(/[A-Za-z0-9_\-+/=.]+/g) || []) {
    if (run.length >= 20 || (run.length >= 12 && /\d/.test(run))) return false;
  }
  return true;
}

// The address of an API without a query or fragment and without a trailing slash.
function apiAddressOf(u) {
  const copy = new URL(u.href);
  copy.search = '';
  copy.hash = '';
  return copy.href.replace(/\/+$/, '');
}

// What the OpenAPI compiler says beside the tools: operations it left out, warnings, and the auth that
// the spec asks for. Read defensively: an older compiler returns none of these.
export function openApiNotes(compiled) {
  const omitted = Number.isInteger(compiled?.omittedOperations) && compiled.omittedOperations > 0 ? compiled.omittedOperations : 0;
  const warnings = Array.isArray(compiled?.warnings)
    ? compiled.warnings.filter((w) => typeof w === 'string' && w.trim()).map((w) => w.trim().slice(0, 300)).slice(0, 20)
    : [];
  const securityHints = Array.isArray(compiled?.securityHints)
    ? compiled.securityHints
      .filter((h) => h && typeof h === 'object' && typeof h.type === 'string')
      .map((h) => ({
        type: h.type,
        ...(typeof h.scheme === 'string' ? { scheme: h.scheme } : {}),
        ...(typeof h.in === 'string' ? { in: h.in } : {}),
        ...(typeof h.name === 'string' ? { name: h.name } : {}),
      }))
      .slice(0, 10)
    : [];
  return { omittedOperations: omitted, warnings, securityHints };
}

/** The header of its own that an API wants its key in, by its description ('' = Authorization: Bearer). */
export function keyHeaderOf(hints = []) {
  const first = hints.find((hint) => hint.type !== 'apiKey' || hint.in === 'header');
  return first?.type === 'apiKey' && /^[\w-]+$/.test(first.name) ? first.name : '';
}

export async function importApiConnection({
  kind,
  url,
  specText = null,
  name = '',
  description = '',
  authHeader = '',
  authValue = '',
  hasCredentials = Boolean(authHeader && authValue), // the caller sends a key to this API
  confirmCrossOrigin = false,
  personal = false,
  selfIdentity = null,
  fetchImpl = null,
  // GraphQL only: reads the schema with the saved credentials of a connection and gives the answer of the
  // introspection (or null). The sync of the pool gives it; an import has no saved connection yet.
  readGraphqlSchema = null,
} = {}) {
  const mode = String(kind || '').trim().toLowerCase();
  if (mode !== 'openapi' && mode !== 'graphql' && mode !== 'rest') {
    throw apiError('API import kind must be "openapi", "graphql", or "rest".', 400);
  }
  const policy = createOutboundPolicy({ personal, selfIdentity });
  const targetUrl = policy.assertConnectionUrl(url);
  if (targetUrl.username || targetUrl.password) {
    throw apiError('The API address cannot hold a user name or password. Put the credential in the auth header.', 400, 'API_URL_CREDENTIALS');
  }
  if (personal && authValue && !isVaultOnlyAuthValue(authValue)) {
    // Reject raw credentials in hosted mode unless referenced through Vault.
    throw apiError('Hosted API connections must reference secrets via {{vault:KEY}} placeholders.', 400);
  }

  const safeFetch = fetchImpl || policy.createFetchForUrl(targetUrl, { allowedOrigin: targetUrl.origin });
  const headers = {};
  if (authHeader && authValue) {
    headers[String(authHeader).trim()] = String(authValue).trim();
  }

  if (mode === 'rest') {
    const displayName = String(name || '').trim() || targetUrl.hostname;
    const cleanDesc = typeof description === 'string' ? description.trim().slice(0, 400) : '';
    const compiled = compileRestTools({ name: displayName, url: targetUrl.href, description: cleanDesc });
    return {
      name: displayName,
      description: cleanDesc || `REST API at ${targetUrl.host}${targetUrl.pathname}`,
      transport: 'rest',
      url: targetUrl.href,
      headers,
      tools: compiled.tools,
    };
  }

  if (mode === 'openapi') {
    let rawSpec = specText;
    if (!rawSpec) {
      const res = await safeFetch(targetUrl.href, {
        method: 'GET',
        headers: { Accept: 'application/json, application/yaml, text/yaml, */*' },
        signal: AbortSignal.timeout(15_000),
      });
      if (res.status >= 300 && res.status < 400) {
        // Loop does not follow the redirect: the new address did not pass the checks of this import.
        let moved = '';
        try {
          const location = String(res.headers.get('location') || '').trim();
          const next = location ? new URL(location, targetUrl.href) : null;
          if (next && (next.protocol === 'https:' || next.protocol === 'http:')) moved = `${next.origin}${next.pathname}`;
        } catch {}
        throw apiError(
          moved
            ? `The spec address redirects to ${moved} (HTTP ${res.status}). Loop did not follow it. Give that address.`
            : `The spec address redirects (HTTP ${res.status}) and gives no address that Loop can read.`,
          502,
          'OPENAPI_SPEC_REDIRECT',
        );
      }
      if (!res.ok) {
        throw apiError(`Could not fetch OpenAPI spec (HTTP ${res.status}).`, 502);
      }
      rawSpec = await res.text();
    }
    const parsed = parseYamlOrJson(rawSpec);
    // A pasted spec comes with the address of the API itself, base path included. A fetched spec comes
    // with the address of the spec document, whose path names the document, so only its origin counts.
    const pastedBase = specText ? apiAddressOf(targetUrl) : '';
    const fallbackBaseUrl = pastedBase || targetUrl.origin;
    const compiled = compileOpenApiSpec(parsed, { fallbackBaseUrl, specUrl: specText ? '' : targetUrl.href });
    const apiBase = compiled.baseUrl || fallbackBaseUrl;
    const apiBaseUrl = policy.assertConnectionUrl(apiBase);
    if (hasCredentials && confirmCrossOrigin !== true && apiBaseUrl.origin !== targetUrl.origin) {
      throw Object.assign(apiError(
        `OpenAPI spec at ${targetUrl.origin} directs requests to a different origin (${apiBaseUrl.origin}). Pass confirmCrossOrigin: true to send credentials there.`,
        400,
        'OPENAPI_CROSS_ORIGIN_CONFIRM_REQUIRED',
      ), { apiOrigin: apiBaseUrl.origin });
    }
    return {
      name: String(name || '').trim() || compiled.title,
      description: compiled.description,
      transport: 'openapi',
      url: apiBase,
      // A pasted spec has no address to fetch again: the API address is not a spec.
      ...(specText ? {} : { specUrl: targetUrl.href }),
      headers,
      tools: compiled.tools,
      apiOperations: compiled.operations,
      ...openApiNotes(compiled),
    };
  }

  // GraphQL introspection (best-effort; falls back cleanly if introspection is disabled).
  // Most APIs refuse an introspection that has no credentials. A saved connection reads its schema through
  // `readGraphqlSchema`, the same way as a tool call (Vault, destination checks, outbound policy). An import
  // has no saved connection yet: it asks with no credentials, and the sync after the import reads again.
  let schemaData = null;
  try {
    if (typeof readGraphqlSchema === 'function') {
      schemaData = await readGraphqlSchema();
    } else {
      const res = await safeFetch(targetUrl.href, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ query: GRAPHQL_INTROSPECTION_QUERY }),
        signal: AbortSignal.timeout(15_000),
      });
      if (res.ok) {
        schemaData = await res.json().catch(() => null);
      }
    }
  } catch {
    // Introspection may require auth; still register graphql_query / graphql_mutation tools.
  }
  const displayName = String(name || '').trim() || targetUrl.hostname;
  const compiled = compileGraphqlTools(schemaData, { name: displayName });
  return {
    name: displayName,
    description: `GraphQL endpoint at ${targetUrl.host}${targetUrl.pathname}`,
    transport: 'graphql',
    url: targetUrl.href,
    headers,
    tools: compiled.tools,
    // False: the API gave no schema, so the tools do not name its fields.
    schemaRead: Boolean(graphqlSchemaOf(schemaData)),
  };
}
