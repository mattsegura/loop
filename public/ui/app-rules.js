// What the panel of an app works out from the overview: its tools and their rules, which account agents use first,
// and the sign-in links for other people. It draws nothing.
import { canUse, isGeneral } from './facts.js';

/* ---------- before it acts ---------- */

/** The rules, in the words that a person reads. */
export const MODES = [['auto', 'Allow'], ['always_ask', 'Ask me'], ['guard', 'Guard']];
export const modeWord = (mode) => MODES.find(([value]) => value === mode)?.[1] || '';
const RANK = { auto: 0, always_ask: 1, guard: 2 };
const stricter = (a, b) => ((RANK[b] || 0) > (RANK[a] || 0) ? b : a);
const oneOf = (modes) => (modes.length && modes.every((m) => m === modes[0]) ? modes[0] : '');

/* ---------- the tools ---------- */

/** look: it only reads. delete: it can remove things. change: all the others. */
export const GROUPS = [
  { id: 'look', name: 'Look', one: 'that only reads', many: 'that only read' },
  { id: 'change', name: 'Change', one: 'that adds or edits', many: 'that add or edit' },
  { id: 'delete', name: 'Delete', one: 'that removes things', many: 'that remove things' },
];
const groupOf = ({ annotations: a }) => (a?.destructiveHint === true ? 'delete' : a?.readOnlyHint === true ? 'look' : 'change');
// The kinds of lib/policies.mjs: a rule of Settings is for all tools of one kind.
const kindOf = ({ annotations: a }) => (a?.destructiveHint === true ? 'destructive' : a?.readOnlyHint === true ? 'read' : a?.destructiveHint === false ? 'write' : 'unmarked');

/** The tools of an app, each one time (its accounts have the same ones): { name, about, group, kind, on, accounts }. */
export function toolsOf(app) {
  const all = new Map();
  for (const account of app.accounts) {
    for (const tool of account.tools || []) {
      const has = all.get(tool.name);
      if (has) { has.accounts.push(account); has.on ||= tool.enabled !== false; }
      else all.set(tool.name, { name: tool.name, about: tool.description || '', group: groupOf(tool), kind: kindOf(tool), on: tool.enabled !== false, accounts: [account] });
    }
  }
  return [...all.values()];
}

const keyOf = (account, tool) => `${account.id}__${tool.name}`;
const fallback = (policies) => policies?.default || 'auto';
const accountRule = (account, policies) => policies?.connections?.[account.id] || fallback(policies);
const kindRule = (tool, policies) => policies?.toolKinds?.[tool.kind] || 'auto';

/** The rule of an app, or '' when its accounts have different ones. */
export const appRule = (app, policies) => oneOf(app.accounts.map((a) => accountRule(a, policies)));
/** The rule of some tools, or '' when they have different ones. A rule of Settings can only make it stricter. */
export const rulesOf = (tools, policies) => oneOf(tools.flatMap((t) => t.accounts.map((a) => stricter(policies?.tools?.[keyOf(a, t)] || accountRule(a, policies), kindRule(t, policies)))));
/** Is a rule of Settings, for all tools of this kind, stricter than `mode`? */
export const heldBySettings = (tools, mode, policies) => tools.some((t) => RANK[kindRule(t, policies)] > RANK[mode]);
/** The tools that have a rule of their own, other than the one of the app. */
export const ownRules = (tools, policies) => tools.filter((t) => t.accounts.some((a) => {
  const own = policies?.tools?.[keyOf(a, t)];
  return own && own !== accountRule(a, policies);
}));

/** What PATCH /api/policies needs to give an app this rule (null = the rule for all apps). */
export const appPatch = (app, mode, policies) => ({ connections: Object.fromEntries(app.accounts.map((a) => [a.id, mode === fallback(policies) ? null : mode])) });
/** The same for some tools of the app (null = the rule of the app). */
export function toolsPatch(tools, mode, policies) {
  const out = {};
  for (const tool of tools) {
    for (const account of tool.accounts) {
      const rule = mode === accountRule(account, policies) ? null : mode;
      if ((policies?.tools?.[keyOf(account, tool)] || null) !== rule) out[keyOf(account, tool)] = rule;
    }
  }
  return { tools: out };
}

/** The rules that one agent has for one tool of the app ("Always let Codex …"): { key, agent, account, tool, mode }. */
export function agentRules(app, ov) {
  return Object.entries(ov.policies?.agentTools || {}).flatMap(([key, mode]) => {
    const [, id, target] = /^([^/]+)\/(.+)$/.exec(key) || [];
    const agent = (ov.agentKeys || []).find((a) => a.id === id);
    const account = app.accounts.find((a) => target?.startsWith(`${a.id}__`));
    return agent && account ? [{ key, agent, account, tool: target.slice(account.id.length + 2), mode }] : [];
  });
}

/* ---------- several accounts ---------- */

/** The accounts that Loop can choose from when an agent names none: the same service, and not of another person. */
export const rivalsOf = (account, app) => app.accounts.filter((a) => a.serviceKey === account.serviceKey && !a.explicitAgentsOnly);

/** The account that agents use first, of the ones that `account` is one of; or null. */
export function firstOf(account, app, ov) {
  const list = rivalsOf(account, app);
  const votes = (a) => (ov.agentKeys || []).filter((agent) => agent.accountChoice?.[a.serviceKey] === a.id).length;
  return list.find((a) => a.defaultAccount) || list.filter(votes).sort((a, b) => votes(b) - votes(a))[0] || null;
}

/** The agents that keep to another account of this app, and that can use this one: they come to it when it is the first. */
export function followers(account, app, ov) {
  const others = new Set(rivalsOf(account, app).filter((a) => a !== account).map((a) => a.id));
  return (ov.agentKeys || []).filter((agent) => others.has(agent.accountChoice?.[account.serviceKey]) && canUse({ ...agent, enabled: true, accountChoice: null }, account));
}

/* ---------- agents ---------- */

/** Is this account on, and can this agent use it? */
export const reaches = (agent, account, sets) => account.enabled !== false && canUse(agent, account, sets);
/** Is the agent in a profile that does not have this account? */
export const outside = (agent, account) => !isGeneral(agent.profile) && !account.profiles?.includes(agent.profile);

/* ---------- the sign-in links for other people (s.links) ---------- */

export const openLinks = (s) => s.links.filter((l) => l.active);
/** The newest link of an account that nobody used yet, or null. */
export const linkOf = (s, accountId) => s.links.filter((l) => l.connectionId === accountId && !l.used && !l.revoked).sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))[0] || null;
