// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The answer for a call that an upstream refused with `insufficient_scope` (RFC 6750): the sign-in
// of the Connection works, and it lacks a permission that this tool needs. Loop asks the user to
// sign in again with the missing scopes ("step-up") and tells the agent to repeat the same call.
//
// Nothing ran upstream, so the operation receipt of the call is released by the gateway and the
// agent repeats the call with the SAME operationId. That keeps the write safe to retry: a second
// attempt after consent is still protected against running twice.

import { buildConnectionUrl, buildSignInUrl } from './access-control.mjs';
import { mayHandOutSignIn } from './sign-in.mjs';
import { tagLoopPause, textResult } from './tool-naming.mjs';
import { grantedScopesOf, normalizeScopeList, unionScopes } from './tool-scopes.mjs';
import { isApiTransport } from '../transports.mjs';

export const SCOPE_STEP_UP_STATUS = 'scope_step_up_required';

// What to store on the Connection so that the next sign-in asks for the scopes too.
export function scopeChallengePatch(conn, challenge, toolName, now = Date.now()) {
  return {
    scopeChallenge: {
      scopes: unionScopes(conn?.scopeChallenge?.scopes || [], challenge?.scopes || []),
      tool: toolName,
      at: new Date(now).toISOString(),
    },
  };
}

function canSignInAgain(conn) {
  if (!conn || conn.enabled === false || isApiTransport(conn.transport)) return false;
  const transport = conn.transport || (conn.command ? 'stdio' : 'http');
  if (transport === 'stdio' || transport === 'hub') return false;
  return Boolean(conn.oauth?.accessTokenVaultKey || conn.oauth?.refreshTokenVaultKey || conn.oauth?.grantId);
}

export function scopeStepUpResult(conn, challenge, access, { operationId, toolName, operationReleased = true } = {}) {
  const requiredScopes = normalizeScopeList(challenge?.scopes);
  const grantedScopes = grantedScopesOf(conn);
  const missingScopes = grantedScopes ? requiredScopes.filter((scope) => !grantedScopes.includes(scope)) : requiredScopes;
  const released = operationReleased !== false;
  const repeat = operationId !== undefined
    ? (released
        ? `repeat the same loop__run call with the same operationId ("${operationId}")`
        : 'check upstream first, then repeat the loop__run call with a new operationId')
    : 'repeat the same loop__run call';
  const what = requiredScopes.length > 0 ? `the permission${requiredScopes.length === 1 ? '' : 's'} ${requiredScopes.join(', ')}` : 'more permissions';
  const link = mayHandOutSignIn(access)
    ? (canSignInAgain(conn)
        ? { signInUrl: buildSignInUrl(access, conn.id) }
        : { connectionUrl: buildConnectionUrl(access, conn.id) })
    : {};
  const nextStep = link.signInUrl
    ? `Tell the user in one line that ${conn.name} needs ${what} for this action, and give signInUrl on its own line so that they sign in again and allow it. ` +
      `Ask them to tell you when they are done, then ${repeat}. Do not try another tool to get around it.`
    : mayHandOutSignIn(access)
      ? `Tell the user that the key or sign-in of ${conn.name} lacks ${what}. They fix it at connectionUrl. Then ${repeat}.`
      : `Only the owner of ${conn.name} can allow ${what}. Tell the user, and do not try another tool to get around it.`;
  return tagLoopPause(
    textResult(
      {
        status: SCOPE_STEP_UP_STATUS,
        code: 'insufficient_scope',
        error: `${conn.name} refused the call: the sign-in lacks ${what}.`,
        connectionId: conn.id,
        ...(toolName ? { tool: `${conn.id}__${toolName}` } : {}),
        requiredScopes,
        ...(grantedScopes ? { grantedScopes, missingScopes } : {}),
        ...link,
        ...(operationId !== undefined
          ? {
              operationId,
              operationNote: released
                ? 'Nothing ran upstream. This operationId is free again: use the same one when you repeat the call after the sign-in.'
                : 'Upstream returned an error after receiving the call; Loop cannot confirm nothing ran, so this operationId was not released. Check upstream before retrying with a new operationId.',
            }
          : {}),
        retryable: true,
        mayHaveWritten: !released,
        nextStep,
      },
      true,
    ),
    'auth_required',
  );
}
