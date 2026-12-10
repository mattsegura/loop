// What needs the person now, in the order that Home shows it. Home (ui/home.js) draws the list; the menu counts it.
// overview = GET /api/overview, asks = GET /api/approvals (undefined until Loop has them), waits = the links of
// GET /api/connect-links/pending: another person signs in with each one, so the kind "link" only tells. billing =
// GET /api/billing, of a Loop on the web.
import { blockedAccounts } from './facts.js';

const arr = (v) => (Array.isArray(v) ? v : []);
const DAY = 86400000;
const WEEK = 7 * DAY;

/** Why the agents cannot use Loop on the web now; '' when they can, or when the plan did not begin yet. */
function planEnded(billing) {
  if (!billing?.billingEnabled || billing.loopConnectActive) return '';
  if (billing.pastDue) return 'Your payment did not work';
  if (!billing.trialUsedAt && !['canceled', 'unpaid', 'incomplete_expired'].includes(billing.status)) return '';
  return Date.parse(billing.currentPeriodEnd) - Date.parse(billing.trialUsedAt) < WEEK + DAY ? 'Your free week ended' : 'Your plan ended';
}

export function needsOf(overview, asks, { waits = [], billing = null } = {}) {
  const list = [];
  const why = planEnded(billing);
  if (why) list.push({ kind: 'plan', id: 'plan', why });
  for (const a of arr(asks?.pending)) list.push({ kind: a.guard ? 'guard' : 'ask', id: a.id, ask: a });
  for (const k of arr(asks?.keyRequests)) list.push({ kind: 'key', id: k.id, request: k });
  for (const c of arr(asks?.accountChoices)) list.push({ kind: 'account', id: c.id, choice: c });
  for (const s of arr(asks?.stoppedAgents)) list.push({ kind: 'stopped', id: s.id, stopped: s });
  // An app inside a hub (or another server): an agent called it, and it answered with the link of its sign-in page.
  // The link works for 15 minutes; the agent waits longer.
  const ended = [];
  for (const account of arr(overview?.mcps)) {
    if (account.enabled === false || account.lent || !account.readiness?.ready) continue;
    for (const s of arr(account.appSignIns)) {
      if (s.state !== 'open' || s.opened) continue;
      const need = { kind: 'signin', id: `${account.id}:${s.id}`, account, signIn: s };
      if (s.url) list.push(need);
      else if (Date.now() - Date.parse(s.askedAt) < WEEK) ended.push({ ...need, ended: true });
    }
  }
  for (const d of arr(asks?.offlineComputers)) list.push({ kind: 'computer', id: d.deviceId, computer: d });
  // An app that an agent used and that is signed out now: the agent cannot go on.
  const blocked = blockedAccounts(overview, { waits });
  for (const b of blocked) list.push({ kind: 'app', id: b.account.id, ...b });
  // The app that keeps the notes does not answer. (The line above says it when that app is signed out.)
  for (const p of arr(asks?.memoryProblems)) if (!blocked.some((b) => b.account.id === p.connectionId)) list.push({ kind: 'notes', id: `notes:${p.connectionId}`, ...p });
  list.push(...ended);
  // Another person wants to lend or give something.
  for (const giver of arr(overview?.from)) for (const item of arr(giver.items)) if (item.state === 'offer') list.push({ kind: 'offer', id: `${giver.id}:${item.id}`, giver, item });
  for (const l of arr(asks?.lentEnded)) list.push({ kind: 'lent', id: l.id, lent: l });
  for (const l of arr(waits)) if (Date.parse(l.expiresAt) > Date.now()) list.push({ kind: 'link', id: l.linkId, link: l });
  return list;
}
