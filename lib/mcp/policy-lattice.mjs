// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Gate 3 — Safety Board (Monotonic Policy Lattice):
// Pure policy requirement evaluation and lattice join (`auto < always_ask < guard < deny`).
//
// Invariants:
// - Independent policy authorities emit pure requirement records instead of mutating a shared object.
// - `hostApprovalDelegation === 'low_risk_ask'` is evaluated INSIDE the generic base-rule producer
//   before the lattice join, so the cross-layer join itself is strictly monotonic and can never
//   weaken an earlier refusal, agent approval mode, remote 2FA rule, unbound secret, card cap,
//   pending app gate, or step-up credential.
// - Every contributing rule is preserved in `matched[]` and all boolean markers (`guard`,
//   `agentAsk`, `remoteApproval2fa`, `namePending`) are unioned instead of silently dropped.

const RANK_AUTO = 0;
const RANK_ASK = 1;
const RANK_GUARD = 2;
const RANK_DENY = 3;

export function policyRank(rule) {
  if (!rule || typeof rule !== 'object') return -1;
  if (rule.decision === 'deny') return RANK_DENY;
  if (rule.decision === 'always_ask') return rule.guard === true ? RANK_GUARD : RANK_ASK;
  return RANK_AUTO;
}

export function isGenericAskSource(source) {
  const s = String(source || '');
  return s === 'default' || s.startsWith('toolKind:');
}

function matchedEntriesOf(rule) {
  if (!rule || typeof rule !== 'object') return [];
  if (Array.isArray(rule.matched) && rule.matched.length > 0) {
    return rule.matched.map((m) => ({
      decision: m.decision || rule.decision,
      ...(m.guard ? { guard: true } : {}),
      ...(m.source ? { source: m.source } : {}),
      ...(m.reason ? { reason: m.reason } : {}),
    }));
  }
  if (!rule.source && !rule.reason && rule.decision === 'auto') return [];
  return [{
    decision: rule.decision,
    ...(rule.guard ? { guard: true } : {}),
    ...(rule.source ? { source: rule.source } : {}),
    ...(rule.reason ? { reason: rule.reason } : {}),
  }];
}

/**
 * Monotonic lattice join of independent policy requirements:
 *   deny (3) > guard (2) > always_ask (1) > auto (0).
 *
 * Ties at rank 1 (`always_ask`) prefer a specific rule over a generic `default`/`toolKind:*` rule.
 * All contributing requirements are collected into `matched[]` and boolean markers are preserved.
 */
export function joinPolicyRequirements(requirements = []) {
  const list = (Array.isArray(requirements) ? requirements : []).filter(Boolean);
  if (list.length === 0) {
    return { decision: 'auto', reason: '', source: 'default', matched: [] };
  }

  let winner = list[0];
  let winnerRank = policyRank(winner);
  let anyGuard = winner.guard === true;
  let anyAgentAsk = winner.agentAsk === true;
  let anyRemote2fa = winner.remoteApproval2fa === true;
  let anyNamePending = winner.namePending === true;

  const matched = [];
  const seenKey = new Set();
  const addMatched = (rule) => {
    for (const entry of matchedEntriesOf(rule)) {
      const k = `${entry.decision}|${entry.guard ? 1 : 0}|${entry.source || ''}`;
      if (seenKey.has(k)) continue;
      seenKey.add(k);
      matched.push(entry);
    }
  };
  addMatched(winner);

  for (let i = 1; i < list.length; i += 1) {
    const req = list[i];
    addMatched(req);
    if (req.guard === true) anyGuard = true;
    if (req.agentAsk === true) anyAgentAsk = true;
    if (req.remoteApproval2fa === true) anyRemote2fa = true;
    if (req.namePending === true) anyNamePending = true;

    const r = policyRank(req);
    if (r > winnerRank) {
      winner = req;
      winnerRank = r;
    } else if (
      r === winnerRank &&
      r === RANK_ASK &&
      isGenericAskSource(winner.source) &&
      !isGenericAskSource(req.source)
    ) {
      winner = req;
    } else if (
      r === winnerRank &&
      (r === RANK_ASK || r === RANK_GUARD) &&
      req.preferReasonOnTie === true &&
      !winner.preferReasonOnTie
    ) {
      winner = req;
    }
  }

  const out = {
    decision: winner.decision,
    ...(anyGuard && winner.decision === 'always_ask' ? { guard: true } : {}),
    ...(anyAgentAsk && winner.decision === 'always_ask' ? { agentAsk: true } : {}),
    ...(anyNamePending && winner.decision === 'always_ask' && winner.namePending ? { namePending: true } : {}),
    ...(winner.reason ? { reason: winner.reason } : {}),
    ...(winner.source ? { source: winner.source } : {}),
    matched,
  };
  return {
    evalRes: out,
    remoteApproval2fa: anyRemote2fa,
  };
}

/**
 * Evaluates the generic base rule with `hostApprovalDelegation === 'low_risk_ask'` resolved
 * INSIDE the base-rule producer before entering the monotonic join.
 */
export function resolveBaseRuleWithHostDelegation(baseEval, {
  access = null,
  resolvedToolKind = 'unmarked',
  providerToolKind = null,
  argRefs = [],
  referencedSecrets = [],
} = {}) {
  if (!baseEval) return { decision: 'auto', source: 'default', reason: '' };
  const canDelegateGenericBase =
    access?.agent?.hostApprovalDelegation === 'low_risk_ask' &&
    baseEval.decision === 'always_ask' &&
    baseEval.guard !== true &&
    argRefs.length === 0 &&
    resolvedToolKind !== 'destructive' &&
    providerToolKind !== 'destructive' &&
    referencedSecrets.every(
      (s) => s.type !== 'payment' && s.type !== 'login' && s.approval !== 'guard' && s.approval !== 'always_ask',
    ) &&
    isGenericAskSource(baseEval.source);

  if (!canDelegateGenericBase) return baseEval;
  // Because delegation lives inside the base producer, any stricter independent authority
  // (agent approvalMode, remoteAccess, unboundSecret, cardLimit, namePending, stepUp) still wins
  // monotonically in `joinPolicyRequirements` without needing a post-hoc 10-condition downgrade.
  return {
    decision: 'auto',
    reason: 'Delegated low-risk ask to host approval policy',
    source: 'host_delegation:low_risk_ask',
    matched: [
      ...matchedEntriesOf(baseEval),
      { decision: 'auto', source: 'host_delegation:low_risk_ask', reason: 'Delegated low-risk ask to host approval policy' },
    ],
  };
}
