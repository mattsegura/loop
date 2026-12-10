// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Who calls Loop: the Owner or an Agent of the Owner, in one Workspace.
// People who borrow a connection call from their own Loop (lib/people.mjs, runForPerson in
// lib/mcp/execution-gateway.mjs).

const WS_RE = /^[0-9a-f]{64}$/;

export const CALLER_KINDS = Object.freeze(['owner', 'owners_agent']);

const NO_SHARE = Object.freeze({ memberAgent: false, shareProject: null, shareMemberId: null });

export function createAccessView({ workspaceId = null } = {}) {
  const ws = typeof workspaceId === 'string' && WS_RE.test(workspaceId) ? workspaceId : null;

  async function callerOf(agent, { ownerSession = false, principal = null } = {}) {
    // When a resolved Principal is supplied, fail closed instead of elevating `!agent` to owner.
    if (principal && typeof principal === 'object') {
      if (principal.kind === 'owner' || ownerSession) {
        return { kind: 'owner', workspaceId: ws, share: null, agent: agent || null, accessOptions: NO_SHARE };
      }
      if (principal.kind === 'agent' && (agent || principal.agent)) {
        return { kind: 'owners_agent', workspaceId: ws, share: null, agent: agent || principal.agent, accessOptions: NO_SHARE };
      }
      return { kind: 'none', workspaceId: ws, share: null, agent: null, accessOptions: NO_SHARE };
    }
    if (!agent) return { kind: 'owner', workspaceId: ws, share: null, agent: null, accessOptions: NO_SHARE };
    return { kind: ownerSession ? 'owner' : 'owners_agent', workspaceId: ws, share: null, agent, accessOptions: NO_SHARE };
  }

  return { workspaceId: ws, callerOf };
}
