// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// One authority for "this address is already a connection in Loop": the MCP save (loop__save) and the
// dashboard add (POST /api/mcps) both ask it, so neither path makes an unsigned-in twin of a connection.

import { serviceEndpointKeyOf } from './services.mjs';
import { isApiTransport } from './transports.mjs';
import { resolveTransportLoose } from './sink.mjs';

export { serviceEndpointKeyOf };

export function normalizeAccountLabel(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function hasEntries(obj) {
  return Boolean(obj) && typeof obj === 'object' && !Array.isArray(obj) && Object.keys(obj).length > 0;
}

// A query parameter that the endpoint key drops is a credential in the address (?api_key=..., a Vault ref).
function urlCarriesCredentials(candidate) {
  const rawUrl = typeof candidate?.url === 'string' ? candidate.url.trim() : '';
  if (!rawUrl) return false;
  if (rawUrl.includes('{{vault:')) return true;
  let u;
  try { u = new URL(rawUrl); } catch { return false; }
  const key = serviceEndpointKeyOf(candidate);
  for (const [k, v] of u.searchParams.entries()) {
    const lk = String(k || '').trim().toLowerCase();
    if (!lk) continue;
    if (!key.includes(`${lk}=${String(v ?? '').trim()}`)) return true;
  }
  return false;
}

// Credentials that make a new connection a distinct account: headers or program variables, and with
// `includeUrl`, secrets carried in the address itself.
export function hasExplicitCredentials(candidate, { includeUrl = false } = {}) {
  if (!candidate || typeof candidate !== 'object') return false;
  if (hasEntries(candidate.headers) || hasEntries(candidate.env)) return true;
  return includeUrl ? urlCarriesCredentials(candidate) : false;
}

// A connection that never got working tools because sign-in cannot finish or was never done.
export function isUnauthenticatedShell(conn) {
  if (!conn || typeof conn !== 'object') return false;
  const tools = Array.isArray(conn.tools) ? conn.tools : [];
  return Boolean(conn.signInBroken) || (Boolean(conn.authRequired) && tools.length === 0);
}

/**
 * The existing connection that a candidate duplicates, or null.
 *
 * A candidate with distinct credentials is a new account and never a duplicate. A candidate with an
 * accountLabel only matches a connection with that label; without one it matches any account at the address.
 * Web API and MCP connections at one address are different services.
 *
 * options:
 *   accept(conn)        extra filter (access, profile, state); default: every connection
 *   rank(conn)          higher is preferred among matches; default: order of allConns
 *   includeUrlCredentials  count secrets in the address as distinct credentials
 *   requireSameAccountLabel  without a candidate label, only match connections that have no label either
 */
export function findDuplicateEndpointConnection(allConns, candidate, options = {}) {
  const {
    accept = () => true,
    rank = null,
    includeUrlCredentials = false,
    requireSameAccountLabel = false,
  } = options;
  if (!Array.isArray(allConns) || !candidate || typeof candidate !== 'object') return null;
  if (hasExplicitCredentials(candidate, { includeUrl: includeUrlCredentials })) return null;
  const candidateTransport = resolveTransportLoose(candidate);
  const normalized = { ...candidate, transport: candidateTransport };
  const key = serviceEndpointKeyOf(normalized);
  if (!key) return null;
  const label = normalizeAccountLabel(candidate.accountLabel);
  const matches = allConns.filter((c) => {
    if (!c || typeof c !== 'object') return false;
    if (!accept(c)) return false;
    const existingTransport = resolveTransportLoose(c);
    if ((isApiTransport(existingTransport) || isApiTransport(candidateTransport)) && existingTransport !== candidateTransport) {
      return false;
    }
    if (serviceEndpointKeyOf(c) !== key) return false;
    if (label || requireSameAccountLabel) return normalizeAccountLabel(c.accountLabel) === label;
    return true;
  });
  if (matches.length === 0) return null;
  if (typeof rank !== 'function') return matches[0];
  let best = matches[0];
  let bestRank = rank(best);
  for (const c of matches.slice(1)) {
    const r = rank(c);
    if (r > bestRank) { best = c; bestRank = r; }
  }
  return best;
}
