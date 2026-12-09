// "Who can use it" for a Vault item or the account of a connection (lib/credential-modes.mjs on the server).
// The select holds one value: '' (everyone in this Loop), 'person_own', 'agent:<id>' or 'delegated_step_up'.
import { askPassword } from './approval-modes.js';

const LINES = {
  '': 'Each agent and person that this Loop lets reach it can use it.',
  person_own: 'You and your agents can use it. Agents of guests and people who borrow a connection cannot.',
  bot_dedicated: 'Only this agent can use it. The tool test on this page cannot.',
  delegated_step_up: 'Each use waits for your yes on this page, with your Vault PIN. Texts cannot use it.',
  guest: 'Only the agents of this guest can use it. You can delete it, but you cannot change it, show it or use it.',
  unknown: 'A newer Loop set this rule. Nobody can use it here until you pick a rule.',
};

/** The value of the select for a stored mode: null, { mode, holder }. */
export function credentialValue(credential) {
  const mode = credential?.mode || '';
  if (!mode || mode === 'org_shared') return '';
  if (mode === 'bot_dedicated') return typeof credential.holder === 'string' ? credential.holder : 'unknown';
  if (mode === 'person_own' && /^guest:[0-9a-f]{16}$/.test(String(credential.holder || ''))) return 'guest';
  if (mode === 'person_own' || mode === 'delegated_step_up') return mode;
  return 'unknown';
}

/** The mode to send for a value of the select: null for everyone in this Loop. */
export function credentialFromValue(value) {
  if (!value) return null;
  if (value.startsWith('agent:')) return { mode: 'bot_dedicated', holder: value };
  return { mode: value };
}

function agentName(agents, holder) {
  const id = String(holder || '').slice('agent:'.length);
  const agent = (Array.isArray(agents) ? agents : []).find((a) => a?.id === id);
  return agent ? agent.name || agent.id : id;
}

/** The <option>s of the select. `agents`: the agents of this Loop, for "Only <agent>". */
export function credentialOptions(credential, agents, esc) {
  const value = credentialValue(credential);
  const list = Array.isArray(agents) ? agents.filter((a) => a && typeof a.id === 'string') : [];
  const opt = (v, label, extra = '') => `<option value="${esc(v)}" ${v === value ? 'selected' : ''} ${extra}>${esc(label)}</option>`;
  const agentValues = new Set(list.map((a) => `agent:${a.id}`));
  return [
    opt('', 'Everyone in this Loop'),
    opt('person_own', 'Only me and my agents'),
    ...list.map((a) => opt(`agent:${a.id}`, `Only the agent ${a.name || a.id}`)),
    // An agent that is gone: its credential stays closed until the owner picks another rule.
    ...(value.startsWith('agent:') && !agentValues.has(value) ? [opt(value, `Only the agent ${agentName(list, value)} (removed)`)] : []),
    opt('delegated_step_up', 'Ask me each time'),
    ...(value === 'unknown' ? [opt('unknown', 'A rule of a newer Loop', 'disabled')] : []),
  ].join('');
}

/** One line that says what the rule does. `guestName`: the guest who holds a credential of a guest. */
export function credentialHint(credential, agents, guestName = '') {
  const value = credentialValue(credential);
  if (value === 'guest' && guestName) return `Only the agents of ${guestName} can use it. You can delete it, but you cannot change it, show it or use it.`;
  if (value.startsWith('agent:')) return `Only ${agentName(agents, value)} can use it. The tool test on this page cannot.`;
  return LINES[value] || LINES.unknown;
}

/**
 * Saves a rule. To stop "Ask me each time" needs the Vault PIN: the form opens under `host` (or host()).
 * Resolves what `send` returned, or null when the form was closed or there is no Vault PIN.
 */
export async function saveCredential(host, { send, what, passwordName, onNoPassword }) {
  try {
    return await send();
  } catch (err) {
    if (err?.data?.code === 'guard_no_password') {
      onNoPassword?.(err);
      return null;
    }
    if (err?.data?.code !== 'guard_password') throw err;
    return askPassword(typeof host === 'function' ? host() : host, {
      passwordName,
      send,
      message: `To stop the question for each use of ${what}, enter your ${passwordName || 'Vault PIN'}.`,
    });
  }
}
