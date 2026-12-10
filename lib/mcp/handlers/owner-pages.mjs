// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// One table of owner-only Loop pages (People, Plan, Computers, Approval rules, Agents, Activity) so agents never
// guess a dashboard URL or improvise an agent invite for an owner-only job. Pure data and functions only.

import { normalizeDashboardBase } from '../access-control.mjs';

const PEOPLE_SHARE_RE = /\b(?:share\s+(?:my\s+|one\s+|an?\s+|the\s+)?(?:[a-z0-9_-]+\s+){0,2}(?:account|connection|mail|email|gmail|inbox|calendar|loop|access|app|tool|key|secret|vault)s?\s+with\s+(?:a\s+|my\s+)?(?:friend|someone|person|teammate|colleague|coworker|team|partner|another\s+person)|(?:give|grant|let)\s+(?:a\s+|my\s+)?(?:friend|someone|person|teammate|colleague|coworker|another\s+person)\s+(?:access\s+to|use|share)\s+(?:my\s+|one\s+|an?\s+|the\s+)?(?:[a-z0-9_-]+\s+){0,2}(?:account|connection|mail|email|gmail|inbox|calendar|loop|app|tool|key|secret|vault)|invite\s+(?:a\s+|my\s+)?(?:friend|person|teammate|colleague|coworker)\s+to\s+(?:use|share)\s+(?:my\s+|one\s+|an?\s+|the\s+)?(?:[a-z0-9_-]+\s+){0,2}(?:account|connection|mail|email|gmail|inbox|calendar|loop|app)|(?:loop\s+)?people\s+(?:page|settings?|sharing))\b/i;

const PLAN_RE = /\b(?:my\s+(?:loop\s+)?plan|loop\s+(?:plan|billing|subscription|trial|pricing)|upgrade\s+(?:my\s+)?loop|cancel\s+(?:my\s+)?(?:loop\s+)?(?:plan|subscription)|manage\s+(?:my\s+)?(?:loop\s+)?(?:plan|billing|subscription)|change\s+(?:my\s+)?(?:loop\s+)?plan|billing\s+(?:page|settings?))\b/i;
const PLAN_BARE_RE = /^(?:my\s+)?(?:plan|billing|subscription|upgrade|trial)$/i;

const COMPUTERS_RE = /\b(?:(?:pair|add|connect|link|remove|unpair|manage|list|see|check)\s+(?:(?:a|an|my|this|new|paired|another|other)\s+){0,2}(?:computer|computers|mac|macs|laptop|laptops|machine|machines|device|devices)|(?:paired|my|loop)\s+computers?)\b/i;
const COMPUTERS_BARE_RE = /^(?:computers?|devices?|pair\s+computer|add\s+computer)$/i;
const COMPUTERS_ADD_RE = /\b(?:pair|add|connect|link)\b/i;

const APPROVAL_RULES_RE = /\b(?:approval\s+(?:rules?|policies?|policy|settings?|modes?)|always\s+ask|guard\s+(?:mode|rules?|pin|settings?)|vault\s+pin|auto[- ]?approve\s+rules?|(?:change|set|edit|update|view|manage|see|check)\s+(?:my\s+)?(?:loop\s+)?(?:approval\s+rules?|policies?|permissions?))\b/i;
const APPROVAL_RULES_BARE_RE = /^(?:approval\s+rules?|approvals?\s+settings?|policies?|guard|vault\s+pin)$/i;

const AGENTS_RE = /\b(?:my\s+other\s+agents?|other\s+agents?|all\s+(?:my\s+)?agents?|my\s+agents?|connected\s+agents?|agent\s+(?:activity|calls?|logs?|history|permissions?|access)|what\s+did\s+(?:my\s+)?(?:other\s+)?agents?\s+do)\b/i;
const AGENTS_BARE_RE = /^(?:agents?|activity|agent\s+activity|agent\s+logs?)$/i;
const ACTIVITY_WORD_RE = /\b(?:activity|calls?|logs?|history|did)\b/i;

/**
 * Exact Loop dashboard URLs for owner-only jobs. Compatible with both the current UI and loop-new-ui redirects.
 * Returns null for a guest agent (`memberAgent`), which never receives links to the owner's dashboard pages.
 */
export function ownerPagesFor(access) {
  if (!access || access.memberAgent) return null;
  const base = normalizeDashboardBase(access.dashboardUrl);
  return {
    home: `${base}#home`,
    catalog: `${base}#catalog`,
    vault: `${base}#vault`,
    memory: `${base}#memory`,
    people: `${base}#settings?tab=people`,
    plan: `${base}#settings?tab=billing`,
    computers: `${base}#settings/computers`,
    addComputer: `${base}#settings/computers/add`,
    approvalRules: `${base}#settings?tab=approvals`,
    agents: `${base}#settings?tab=agents`,
    activity: `${base}#settings/activity`,
  };
}

/**
 * Matches a search query that clearly asks for an owner-only Loop job and returns { topic, why, url, ... }.
 * Returns null when the query is a normal app/tool search or when the caller is a guest agent.
 */
export function ownerOnlyMatch(text, access) {
  const q = typeof text === 'string' ? text.trim() : '';
  if (!q) return null;
  const pages = ownerPagesFor(access);
  if (!pages) return null;

  if (PEOPLE_SHARE_RE.test(q)) {
    return {
      topic: 'people',
      why:
        'Only the owner can share their own accounts or connections with another person, on the People page of Loop. ' +
        'Never use loop__handoff({ action: "connect_my_agent" }) for another person — that connects your own AI agent. ' +
        'For a friend to connect their own account into your Loop instead, use a Connect Link: loop__handoff({ action: "connect_friend_account", ... }).',
      url: pages.people,
    };
  }
  if (PLAN_RE.test(q) || PLAN_BARE_RE.test(q)) {
    return {
      topic: 'plan',
      why: 'Only the owner can view billing details or change their Loop plan in the Loop dashboard. Call loop__search({ type: "status" }) to check whether a plan is active.',
      url: pages.plan,
    };
  }
  if (COMPUTERS_RE.test(q) || COMPUTERS_BARE_RE.test(q)) {
    const adding = COMPUTERS_ADD_RE.test(q);
    return {
      topic: 'computers',
      why: 'Only the owner can pair a computer or change what a computer shares with Loop. Call loop__search({ type: "status" }) to see paired computers and their online status.',
      url: adding ? pages.addComputer : pages.computers,
      computersUrl: pages.computers,
      addComputerUrl: pages.addComputer,
    };
  }
  if (APPROVAL_RULES_RE.test(q) || APPROVAL_RULES_BARE_RE.test(q)) {
    return {
      topic: 'approval_rules',
      why: 'Only the owner can change approval rules, Guard, and the Vault PIN in the Loop dashboard.',
      url: pages.approvalRules,
    };
  }
  if (AGENTS_RE.test(q) || AGENTS_BARE_RE.test(q)) {
    const wantsActivity = ACTIVITY_WORD_RE.test(q);
    return {
      topic: 'agents',
      why: 'Call loop__search({ type: "status" }) to see your connected agents and recent calls. The owner manages agent permissions and views all activity in the Loop dashboard.',
      url: wantsActivity ? pages.activity : pages.agents,
      agentsUrl: pages.agents,
      activityUrl: pages.activity,
    };
  }
  return null;
}
