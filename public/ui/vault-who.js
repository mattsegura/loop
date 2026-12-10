// "Who can use it": one check row for each agent. Every check saves at once (the Vault shows the choice, the server
// keeps it as a list of keys on each agent).
import { isGeneral } from './facts.js';
import { checks, face, h } from './kit.js';
import { withPin } from './pin.js';
import { mayUse } from './vault-words.js';

const EVERY = '*';

/** The rows. `ids` = a Set of agent ids. Each click gives data-value: an id, or '*' for every agent. */
export function whoRows(agents, ids, act) {
  if (!agents.length) return h`<p class="Q vt-none">You have no agents yet.</p>`;
  const all = agents.every((a) => ids.has(a.id));
  return checks([[EVERY, 'Every agent'], ...agents.map((a) => [a.id, a.name, '', face(a)])], new Set(all ? [EVERY, ...ids] : ids), act);
}

/** The Set after a click on one row. */
export function pick(ids, value, agents) {
  if (value === EVERY) return new Set(agents.every((a) => ids.has(a.id)) ? [] : agents.map((a) => a.id));
  const next = new Set(ids);
  if (!next.delete(value)) next.add(value);
  return next;
}

/** The profiles that a secret needs so that these agents can use it: an agent of a profile has only what is in its profile. */
export const profilesFor = (agents, ids, has = []) => [...new Set([...has, ...agents.filter((a) => ids.has(a.id)).map((a) => a.profile)])].filter((p) => p && !isGeneral(p));

/** Saves who can use these secrets. Throws a sentence for the person. → false when the person closed the PIN. */
export async function saveWho(ui, host, secrets, ids) {
  const agents = (await ui.fresh('/api/overview')).agentKeys || [];
  for (const secret of secrets) {
    const has = profilesFor([], ids, secret.profiles || []);
    const wants = profilesFor(agents, ids, has);
    if (wants.length === has.length) continue;
    const done = await withPin(host, ui, (pin) => ui.send('PATCH', `/api/vault/${encodeURIComponent(secret.key)}`, { profiles: wants, ...(pin ? { password: pin } : {}) }), { text: 'Type your PIN to let them use it' });
    if (!done) return false;
    secret.profiles = wants;
  }
  const keys = secrets.map((s) => s.key);
  for (const agent of agents) {
    const wants = ids.has(agent.id);
    const has = agent.secrets || [];
    if (secrets.every((s) => (wants ? mayUse(agent, s) : !has.includes(s.key)))) continue;
    const rest = has.filter((k) => !keys.includes(k));
    await ui.send('PATCH', `/api/agents/${encodeURIComponent(agent.id)}`, { secrets: wants ? [...rest, ...keys] : rest });
  }
  return true;
}
