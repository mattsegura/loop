// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Gate 1 — Front Desk (Identity & Principal):
// Single authoritative resolver for request identity and Loop agent tokens.
//
// Invariants:
// - One canonical Loop agent token grammar (`isLoopToken`) shared by token issuance, routing,
//   and every HTTP MCP / SSE / REST bridge endpoint.
// - One session verifier (`isValidAuthSession`) for owner sessions (no duplicated issuer/expiry checks).
// - One `resolveOwnerPrincipal` and one `resolveAgentPrincipal` so downstream handlers read a
//   frozen Principal instead of re-deriving auth fragments or re-testing `isLocalDeviceRequest`.
// - Never statically imports `cloud/`; accepts pluggable `authApp` adapters cleanly.

import { extractBearerToken, findAgentByToken, isLoopToken } from './agents.mjs';
import { isLocalDeviceRequest } from './security.mjs';

export { isLoopToken };

/** Symbol used to pass a resolved, frozen request Principal read-only from the front gate downstream. */
export const REQUEST_PRINCIPAL = Symbol.for('loop.requestPrincipal');

/**
 * Single boundary check for a verified owner auth session from `authApp.verifyRequest`.
 * Validates issuer, userId, sessionId, and non-expired timestamp in one place.
 */
export function isValidAuthSession(identity, authApp, now = Date.now()) {
  if (!identity || !authApp) return false;
  const expectedIssuer = authApp.origin || authApp.frontendApi;
  return Boolean(
    expectedIssuer &&
    typeof identity.userId === 'string' &&
    identity.userId &&
    typeof identity.sessionId === 'string' &&
    identity.sessionId &&
    identity.issuer === expectedIssuer &&
    Number(identity.expiresAt) > now,
  );
}

/**
 * Resolves the incoming HTTP request's local-device context and owner Principal ONCE.
 * Returns a frozen descriptor:
 *   { kind: 'owner' | 'none', mode, userId, sessionId, expiresAt, identity, isLocalDevice, device }
 */
export async function resolveOwnerPrincipal(req, {
  port,
  hosted = false,
  legacy = false,
  authApp = null,
  localOwner = null,
  onFailure = null,
  now = Date.now(),
} = {}) {
  const isLocalDevice = isLocalDeviceRequest(req, port, { hosted: false });
  const device = legacy ? true : isLocalDeviceRequest(req, port, { hosted });

  if (legacy) {
    const signedIn = Boolean(localOwner?.isSignedIn?.(req));
    return Object.freeze({
      kind: signedIn ? 'owner' : 'none',
      mode: 'legacy',
      workspaceId: null,
      userId: signedIn ? 'local' : null,
      sessionId: null,
      expiresAt: null,
      identity: null,
      isLocalDevice,
      device,
    });
  }

  if (!authApp || typeof authApp.verifyRequest !== 'function') {
    return Object.freeze({
      kind: 'none',
      mode: 'better-auth',
      workspaceId: null,
      userId: null,
      sessionId: null,
      expiresAt: null,
      identity: null,
      isLocalDevice,
      device,
    });
  }

  const identity = await authApp.verifyRequest(req, port, onFailure ? { onFailure } : undefined).catch(() => null);
  if (!isValidAuthSession(identity, authApp, now)) {
    return Object.freeze({
      kind: 'none',
      mode: 'better-auth',
      workspaceId: null,
      userId: null,
      sessionId: null,
      expiresAt: null,
      identity: null,
      isLocalDevice,
      device,
    });
  }

  return Object.freeze({
    kind: 'owner',
    mode: 'better-auth',
    workspaceId: null,
    userId: identity.userId,
    sessionId: identity.sessionId,
    expiresAt: identity.expiresAt,
    identity,
    isLocalDevice,
    device,
  });
}

/**
 * Shared builder for the common owner fields returned by `/api/auth/status` in both
 * legacy local mode and Better Auth mode so the two status endpoints never drift.
 */
export async function buildOwnerVaultStatusFields(owner) {
  if (!owner) return {};
  return {
    vaultPinSet: await owner.hasPin(),
    vaultPinDigits: await owner.pinDigits(),
    vaultPinOff: await owner.pinOff(),
  };
}

/**
 * Single authoritative agent gateway gate shared by all three Bearer-authenticated surfaces:
 * `/mcp` (+ `/mcp/whoami`), `/sse` + `/messages`, and `/api/v1/*`.
 *
 * Resolves token grammar, workspace routing (`tokenRouter`), workspace lookup, O(1) token
 * authentication (`findAgentByToken` -> `workspace.db`), and hosted Loop Connect paywall in ONE place.
 */
export async function resolveMcpGatewayGate({
  req,
  pathname,
  origin,
  scopedWorkspaceId = null,
  hosted = false,
  legacy = false,
  device = false,
  isWhoami = false,
  surface = 'mcp_http',
  pathnameGroup = '/mcp',
  mcpOAuth,
  tokenRouter,
  workspaces,
  billing,
  checkHostedLoopConnect,
  analytics = null,
  mcpUnauthorizedMessage,
}) {
  const bearerTok = extractBearerToken(req) || '';
  const wwwAuth = {
    'WWW-Authenticate': mcpOAuth.wwwAuthenticateHeader(
      origin,
      pathname,
      bearerTok ? { error: 'invalid_token', errorDescription: 'The access token is invalid or expired.' } : {},
    ),
  };

  if (!legacy && !isLoopToken(bearerTok)) {
    return {
      ok: false,
      status: 401,
      rpcCode: -32001,
      error: isWhoami ? 'Valid Loop agent token required.' : mcpUnauthorizedMessage(origin),
      headers: wwwAuth,
    };
  }

  const routedId = !scopedWorkspaceId && !device && hosted ? await tokenRouter.resolve(bearerTok) : null;
  if (!scopedWorkspaceId && !device && !routedId) {
    const error = !hosted
      ? 'The device gateway is local only.'
      : isWhoami
        ? 'This Loop key is not recognized.'
        : surface === 'mcp_http'
          ? `This Loop key is not recognized. ${mcpUnauthorizedMessage(origin)}`
          : 'This Loop key is not recognized.';
    return {
      ok: false,
      status: hosted ? 401 : 403,
      rpcCode: -32001,
      error,
      headers: hosted ? wwwAuth : {},
    };
  }

  const ws = scopedWorkspaceId
    ? workspaces.personal(scopedWorkspaceId, false)
    : routedId
      ? workspaces.personal(routedId, false)
      : workspaces.local;
  if (!ws) {
    // G1-12: Return exact same 401 status, body, and WWW-Authenticate header as an existing workspace with bad token.
    return {
      ok: false,
      status: 401,
      rpcCode: -32001,
      error: isWhoami ? 'Valid Loop agent token required.' : mcpUnauthorizedMessage(origin),
      headers: wwwAuth,
    };
  }

  // Authenticate the caller's token against the workspace BEFORE enforcing the 402 paywall so an
  // unauthenticated request to /w/<id>/* with a bogus Bearer token always gets 401 (no workspace enumeration).
  let agent = null;
  let authenticated = false;
  if (bearerTok && ws.store) {
    agent = await findAgentByToken(ws.store, bearerTok).catch(() => null);
    authenticated = Boolean(agent);
  } else if (bearerTok && routedId) {
    authenticated = true;
  }

  if (hosted && billing?.enabled && !isWhoami && authenticated) {
    const access = await checkHostedLoopConnect(ws.id || 'local');
    if (!access.active) {
      analytics?.captureThrottled(`paywall:${surface}:${ws.id || 'local'}`, 60_000, 'paywall_blocked', {
        workspaceId: ws.id || 'local',
        props: { surface, pathname_group: pathnameGroup },
      });
      const paywallError = surface === 'mcp_http'
        ? `An active Loop Connect subscription is required to use Loop Cloud (/mcp). Upgrade at ${origin}/#settings?tab=billing`
        : `An active Loop Connect subscription is required. Upgrade at ${origin}/#settings?tab=billing`;
      return {
        ok: false,
        status: 402,
        rpcCode: -32002,
        error: paywallError,
        headers: {},
      };
    }
  }

  const principal = Object.freeze({
    kind: agent ? 'agent' : (legacy && !bearerTok ? 'owner' : 'none'),
    workspaceId: ws.id || null,
    agentId: agent?.id || null,
    agent,
    bearerToken: bearerTok || '',
    routed: Boolean(routedId),
  });
  if (req && typeof req === 'object') {
    req[REQUEST_PRINCIPAL] = principal;
  }

  return { ok: true, ws, agent, principal, routed: Boolean(routedId) };
}
