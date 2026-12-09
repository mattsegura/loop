// The computers of this Loop and the agents on each one. Settings › Computers and agents (settings-pages.js) and
// Profiles (profiles-view.js) group agents the same way with these helpers.

import { agentRows } from '../agents-view.js';

const LOOPBACK = /^(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?)$/i;
const PAIRED = /^paired:(dev_[a-f0-9]{16}):/; // lib/routes/device-auth.mjs: the agent of a paired computer
const ALL = 'all'; // no profile: the agent reaches everything

// The page is open on the computer that runs Loop, so the browser can name that computer.
export function hostPlatform() {
  const p = String(globalThis.navigator?.userAgentData?.platform || globalThis.navigator?.platform || '').toLowerCase();
  if (p.includes('mac')) return 'Mac';
  if (p.includes('win')) return 'Windows';
  if (p.includes('linux')) return 'Linux';
  return '';
}

// Loop runs on the computer that shows this page (it answers only on that computer).
export const hostIsHere = () => LOOPBACK.test(globalThis.location?.hostname || '');

export function hostComputerName() {
  const p = hostPlatform();
  if (p === 'Mac') return 'This Mac';
  if (p === 'Windows') return 'This PC';
  return 'This computer';
}

function platformLabel(platform) {
  const p = String(platform || '').toLowerCase();
  if (p === 'darwin' || p.includes('mac')) return 'Mac';
  if (p === 'win32' || p.includes('win')) return 'Windows';
  if (p.includes('linux')) return 'Linux';
  return '';
}

// The profile of an agent: the agent reaches only what is in that profile.
export const limitOf = (agent) => (agent?.profile && agent.profile !== ALL ? String(agent.profile) : '');

// The Memory switch of an agent (lib/memory.mjs: memoryIsOff).
export const memoryOn = (agent) => Boolean(agent) && agent.memoryOff !== true && agent.memoryAccess !== 'none' && agent.modules?.memory !== false;

/**
 * The computers, each with its rows of agents.
 * - A paired computer (loop connect) holds the agents that it signed in ("paired:<device>:<app>").
 * - `hostLocal`: Loop runs on this computer and answers only on it, so every other agent is here.
 * - Else Loop does not know the computer of an agent: those go in "Other sign-ins".
 */
export function buildAgentMap({ agents = [], connected = [], devices = [], hostLocal = false, hostName = 'This computer', hostPlatform: platform = '' } = {}) {
  const rows = agentRows(Array.isArray(agents) ? agents : [], Array.isArray(connected) ? connected : []);
  const groups = [];
  const paired = new Map();
  const host = hostLocal ? { id: 'host', kind: 'host', name: hostName, platform, online: true, rows: [] } : null;
  if (host) groups.push(host);
  for (const d of Array.isArray(devices) ? devices : []) {
    if (!d?.id || paired.has(d.id)) continue;
    const g = {
      id: d.id,
      kind: 'paired',
      name: d.name || 'Computer',
      platform: platformLabel(d.platform),
      online: Boolean(d.online),
      lastSeenAt: d.lastSeenAt || null,
      createdAt: d.createdAt || null,
      isDefault: Boolean(d.isDefault),
      rows: [],
    };
    groups.push(g);
    paired.set(d.id, g);
  }
  let other = null;
  for (const row of rows) {
    const bound = PAIRED.exec(String(row.agent?.oauthClientId || ''))?.[1];
    let g = bound ? paired.get(bound) : null;
    if (!g) g = host;
    if (!g) {
      if (!other) other = { id: 'other', kind: 'other', name: 'Other sign-ins', platform: '', online: null, rows: [] };
      g = other;
    }
    g.rows.push(row);
  }
  if (other) groups.push(other);
  for (const g of groups) {
    g.keyed = g.rows.filter((r) => r.agent);
    g.loose = g.rows.filter((r) => !r.agent);
    g.general = g.keyed.filter((r) => !limitOf(r.agent));
    g.scoped = g.keyed.filter((r) => Boolean(limitOf(r.agent)));
    g.sessions = g.keyed.reduce((n, r) => n + (r.active || 0), 0);
    g.live = g.keyed.filter((r) => r.active > 0).length;
  }
  return { groups, rows };
}
