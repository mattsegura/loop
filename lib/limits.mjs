// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The size limits of Loop, in one place. Each limit has a safe default and an environment
// override. A limit is never removed: it keeps one runaway bot from filling a workspace, and one
// workspace from filling the server. Raise a limit with its variable, not with a code change.
//
// An override that is not a whole number, or that is outside [min, max], is ignored.

export const LIMITS = Object.freeze({
  // Agents (apps and bots with their own token) in one workspace.
  agentsPerWorkspace: Object.freeze({ env: 'LOOP_MAX_AGENTS', def: 1000, min: 1, max: 100_000 }),
  // Agent links that wait to be claimed, in one workspace (each lasts 24 hours).
  openAgentLinksPerWorkspace: Object.freeze({ env: 'LOOP_MAX_AGENT_LINKS', def: 200, min: 1, max: 20_000 }),
  // People and open invites of one Loop together.
  peoplePerLoop: Object.freeze({ env: 'LOOP_MAX_PEOPLE', def: 20, min: 1, max: 100_000 }),
  // Rows that the activity record keeps; the oldest go first.
  activityRows: Object.freeze({ env: 'LOOP_MAX_ACTIVITY_ROWS', def: 100_000, min: 1_000, max: 10_000_000 }),
  // Operation receipts (write fences) that one workspace keeps inside the 7-day window.
  operationReceipts: Object.freeze({ env: 'LOOP_MAX_OPERATION_RECEIPTS', def: 65_536, min: 256, max: 10_000_000 }),
  // The part of those receipts that one caller (an agent, or the owner, in one profile) may hold.
  operationReceiptsPerScope: Object.freeze({ env: 'LOOP_MAX_OPERATION_RECEIPTS_PER_SCOPE', def: 4_096, min: 16, max: 10_000_000 }),
  // Signed-in workspaces kept in memory before idle ones are dropped early. A soft target: a busy
  // workspace is never dropped, so more users than this are still served.
  openWorkspaces: Object.freeze({ env: 'LOOP_MAX_OPEN_WORKSPACES', def: 128, min: 1, max: 100_000 }),
  // Calls to one upstream service (one URL with one set of credentials) at the same time, and the
  // calls that can wait for a turn (lib/upstream-gate.mjs).
  upstreamCallsPerTarget: Object.freeze({ env: 'LOOP_MAX_UPSTREAM_CALLS', def: 8, min: 1, max: 1_000 }),
  upstreamQueuePerTarget: Object.freeze({ env: 'LOOP_MAX_UPSTREAM_QUEUE', def: 256, min: 0, max: 100_000 }),
  // Live refresh tokens of Loop's own OAuth server (one for each signed-in app), and used refresh
  // tokens that it keeps for replay detection (30 days at most). Above a limit, the oldest go first.
  oauthRefreshTokens: Object.freeze({ env: 'LOOP_MAX_OAUTH_REFRESH_TOKENS', def: 1_000_000, min: 1_000, max: 100_000_000 }),
  oauthUsedRefreshTokens: Object.freeze({ env: 'LOOP_MAX_OAUTH_USED_REFRESH_TOKENS', def: 1_000_000, min: 1_000, max: 100_000_000 }),
});

/** The value of a limit: the override from `env` when it is valid, else the default. */
export function limitOf(name, env = process.env) {
  const spec = LIMITS[name];
  if (!spec) throw new Error(`Unknown Loop limit "${name}".`);
  const raw = env?.[spec.env];
  if (raw === undefined || raw === null || String(raw).trim() === '') return spec.def;
  const text = String(raw).trim().replace(/_/g, '');
  if (!/^\d+$/.test(text)) return spec.def;
  const value = Number(text);
  if (!Number.isSafeInteger(value) || value < spec.min || value > spec.max) return spec.def;
  return value;
}
