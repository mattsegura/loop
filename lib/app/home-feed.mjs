// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The Home feed: what agents did lately, and today's counts. Webhooks, outbound alerts, notifications and the
// server ticker that retried them were removed in the revamp (REVAMP_PLAN.md, Stage 2A).

const OWNER_METHODS = new Set(['secret/reveal', 'approval/approve', 'approval/always-allow', 'approval/deny']);

// What Home shows besides connections: what agents did lately, and today's counts. Pending approvals reach Home live
// through /api/approvals. Owner actions are left out of the feed.
export async function buildHomeFeed({ activity, secrets }) {
  const recent = (await activity.list({ limit: 500 })).filter((e) => !OWNER_METHODS.has(e.method));
  const dayStart = new Date();
  dayStart.setHours(0, 0, 0, 0);
  const today = recent.filter((e) => Date.parse(e.at) >= dayStart.getTime() && e.ok);
  const countToday = (method) => today.filter((e) => e.method === method).length;
  const vaultByType = {};
  for (const s of secrets) vaultByType[s.type] = (vaultByType[s.type] || 0) + 1;
  return {
    activity: recent.slice(0, 8).map((e) => ({
      at: e.at,
      agentId: e.agentId || null,
      agentName: e.agentName || '',
      method: e.method,
      target: e.target || '',
      ok: e.ok !== false,
    })),
    today: {
      toolCalls: countToday('tools/call'),
      secretUses: countToday('secret/use'),
      memorySaves: countToday('memory/save'),
    },
    vaultByType,
    // Which agent used which connection in the kept 30 days, the newest first.
    uses: typeof activity.uses === 'function' ? await activity.uses() : [],
  };
}
