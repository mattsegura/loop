// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Gate 1 — Front Desk (Declarative Route Policy Table):
// Single source of truth for HTTP route capabilities across Loop:
//   - Paired-device write guard (409 USE_CLOUD_WORKSPACE for shared workspace mutations)
//   - Hosted local-only guard (403 for machine-local operations in hosted workspaces)
//   - Live SSE change topics (replacing ad-hoc URL prefix checks)
//   - Deleted-Loop stay-open policy (used directly by lib/deleted-loop.mjs)
//
// Routes are declared once as structured rules and consulted by both the runtime dispatcher
// (`server.mjs`, `lib/deleted-loop.mjs`) and the parity verifier (`scripts/route-marks.mjs`).

const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

// Structured route scope policies (ordered most-specific first).
// `scope`:
//   - 'device': operates on this computer even when paired with Loop Cloud
//   - 'shared': operates on the shared workspace (returns 409 USE_CLOUD_WORKSPACE on writes when paired)
//   - 'local_only': blocked in hosted workspaces unless `localProgramsAllowed` (when `ownerComputerOk`)
export const ROUTE_SCOPE_RULES = Object.freeze([
  // Device-local exceptions that remain writable on a paired computer:
  Object.freeze({ prefix: '/api/agents/install', exact: true, scope: 'device' }),
  Object.freeze({ prefix: '/api/local/', scope: 'device' }),
  Object.freeze({ prefix: '/api/auth/delete-loop', exact: true, scope: 'shared' }),
  Object.freeze({ prefix: '/api/auth/', scope: 'device' }),
  Object.freeze({ prefix: '/api/oauth/', scope: 'device' }),
  Object.freeze({ prefix: '/api/inspector/', scope: 'device' }),
  Object.freeze({ prefix: '/api/mcps/', scope: 'device' }),
  Object.freeze({ prefix: '/api/mcps', exact: true, scope: 'device' }),

  // Shared workspace mutations (must return 409 USE_CLOUD_WORKSPACE when local Loop is paired to Cloud):
  // Includes `/api/catalog/:id/add`, `/api/access-sets`, and `/api/services` which previously escaped the regex.
  Object.freeze({ prefix: '/api/catalog', scope: 'shared' }),
  Object.freeze({ prefix: '/api/access-sets', scope: 'shared' }),
  Object.freeze({ prefix: '/api/services', scope: 'shared' }),
  Object.freeze({ prefix: '/api/memory', scope: 'shared' }),
  Object.freeze({ prefix: '/api/skills', scope: 'shared' }),
  Object.freeze({ prefix: '/api/tasks', scope: 'shared' }),
  Object.freeze({ prefix: '/api/vault', scope: 'shared' }),
  Object.freeze({ prefix: '/api/profiles', scope: 'shared' }),
  Object.freeze({ prefix: '/api/defaults', scope: 'shared' }),
  Object.freeze({ prefix: '/api/agents', scope: 'shared' }),
  Object.freeze({ prefix: '/api/policies', scope: 'shared' }),
  Object.freeze({ prefix: '/api/setup', scope: 'shared' }),
  Object.freeze({ prefix: '/api/shares', scope: 'shared' }),
  Object.freeze({ prefix: '/api/share', scope: 'shared' }),
  Object.freeze({ prefix: '/api/on-this-mac', scope: 'shared' }),
  Object.freeze({ prefix: '/api/removed', scope: 'shared' }),
  Object.freeze({ prefix: '/api/settings', scope: 'shared' }),
  Object.freeze({ prefix: '/api/restore', exact: true, scope: 'shared' }),
]);

// Hosted workspace machine-local refusal rules:
export const HOSTED_LOCAL_ONLY_RULES = Object.freeze([
  Object.freeze({ match: (pathname) => pathname === '/api/import/sources' || pathname === '/api/on-this-mac' || pathname.startsWith('/api/on-this-mac/'), allowOwnerComputer: true }),
  Object.freeze({ match: (pathname) => pathname === '/api/memory/import/sources', allowOwnerComputer: false }),
  Object.freeze({ match: (pathname) => pathname.endsWith('/tools/test'), allowOwnerComputer: false }),
]);

// Live SSE topic broadcast map for mutating `/api/<segment>/...` calls.
export const LIVE_SSE_TOPICS = Object.freeze({
  mcps: 'connections',
  catalog: 'connections',
  services: 'connections',
  vault: 'vault',
  policies: 'policies',
  settings: 'settings',
});

const READ_ONLY_ACTION_SUFFIX = /\/(?:probe|test|start|reveal|code|capture)$/;

// Deleted-Loop allow-list: routes that remain reachable while a Loop is marked deleted.
const DELETED_SIGN_IN = /^\/api\/auth\/(?:status|login|logout|bring-back)$/;
const DELETED_SERVER = /^\/(?:health|ready|metrics|api\/billing\/webhook)$/;
const DELETED_PUBLIC_FILE = /^\/(?!(?:api|w|oauth|connect|share)\/)(?:[\w./-]+\.(?:html|js|mjs|css|svg|png|ico|json|webmanifest|woff2?|txt))?$/;

function matchesRule(rule, p) {
  if (rule.exact) return p === rule.prefix;
  if (rule.prefix.endsWith('/')) return p.startsWith(rule.prefix);
  return p === rule.prefix || p.startsWith(`${rule.prefix}/`);
}

/** Returns the declared scope ('shared' | 'device' | 'unclassified') for an API path. */
export function routeScopeOf(p) {
  if (typeof p !== 'string' || !p.startsWith('/api/')) return 'unclassified';
  for (const rule of ROUTE_SCOPE_RULES) {
    if (matchesRule(rule, p)) return rule.scope;
  }
  return 'unclassified';
}

/** True when a paired local Loop must refuse this request with 409 USE_CLOUD_WORKSPACE. */
export function isPairedSharedWriteBlocked(method, p) {
  if (READ_METHODS.has(method)) return false;
  return routeScopeOf(p) === 'shared';
}

/** True when a hosted workspace must refuse this machine-local operation with 403. */
export function isHostedLocalOnlyBlocked(p, { isHostedWorkspace = false, canRunLocalPrograms = false } = {}) {
  if (!isHostedWorkspace) return false;
  for (const rule of HOSTED_LOCAL_ONLY_RULES) {
    if (rule.match(p)) {
      return rule.allowOwnerComputer ? !canRunLocalPrograms : true;
    }
  }
  return false;
}

/** Returns the SSE broadcast topic for a mutating API call, or null when read-only / non-broadcast. */
export function liveTopicOf(method, p) {
  if (READ_METHODS.has(method) || typeof p !== 'string' || !p.startsWith('/api/') || READ_ONLY_ACTION_SUFFIX.test(p)) {
    return null;
  }
  const segment = p.split('/')[2];
  return Object.hasOwn(LIVE_SSE_TOPICS, segment) ? LIVE_SSE_TOPICS[segment] : null;
}

/** True when a deleted Loop still answers this route (sign-in, health/webhook, static files). */
export function staysOpenWhenDeleted(method, p) {
  return DELETED_SIGN_IN.test(p)
    || DELETED_SERVER.test(p)
    || ((method === 'GET' || method === 'HEAD') && DELETED_PUBLIC_FILE.test(p));
}
