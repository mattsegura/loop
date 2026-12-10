// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The one list of addresses of the Loop dashboard (public/app.js: PAGES; public/ui/settings.js: the rows). A part of
// Loop that gives a person a link takes it from here, so a page that moves changes in one place. Pure: no state and
// no import. test/dashboard-urls.test.mjs opens each address with the router of the dashboard.

const enc = (value) => encodeURIComponent(String(value ?? '').trim());
const query = (params) => {
  const given = Object.entries(params).filter(([, value]) => value !== undefined && value !== null && value !== '' && value !== false);
  return given.length ? `?${given.map(([name, value]) => `${name}=${value === true ? 1 : enc(value)}`).join('&')}` : '';
};

/** The address of the dashboard with one "/" at the end. */
export function normalizeDashboardBase(base) {
  if (typeof base !== 'string' || !base.trim()) return 'http://127.0.0.1:8799/';
  const trimmed = base.trim();
  return trimmed.endsWith('/') ? trimmed : `${trimmed}/`;
}

/** Each page: its hash, or a function that makes the hash of one item. */
export const DASHBOARD_PAGES = Object.freeze({
  home: '#home',
  catalog: '#apps',
  activity: '#activity',
  approvals: '#approvals',
  approve: (id) => `#approvals${query({ id })}`,

  // One connection, open on Home. `repair`: the form for a new key. `forAgent`: the bar that lets one agent use it.
  connection: (id, { repair = false, forAgent = '' } = {}) => `#home${query({ app: id, repair, forAgent })}`,
  // Starts the sign-in of one connection at once (public/app.js: connectionsReturn).
  signIn: (id) => `#connections${query({ signin: id })}`,

  memory: '#memory',
  memoryPlace: '#memory/place', // where the notes are kept
  install: (link) => `#install=${link}`, // a shared Profile (lib/profile-import.mjs makes the link)

  agents: '#agents',
  agent: (id) => `#agents/${enc(id)}`,
  agentAccess: (id) => `#agents/${enc(id)}/more`, // what this agent may change
  computers: '#agents/computers',
  addComputer: '#agents/add-computer',
  computer: (id) => `#agents/computer/${enc(id)}`,

  vault: '#vault',
  vaultKey: (key) => `#vault${query({ key })}`, // not "#vault/<key>": a secret can have the name "add", the form of a new one
  vaultForAgent: (key, agent) => `#vault${query({ key, agent })}`, // "Let <agent> use <key>?"
  vaultForm: (formId) => `#vault${query({ capture: formId })}`,

  people: '#settings/people',
  plan: '#settings/plan',
  approvalRules: '#settings/rules',
  vaultPin: '#settings/pin',
});

/** The full address of a page: dashboardUrl(base, 'plan'), dashboardUrl(base, 'connection', id). */
export function dashboardUrl(base, page, ...args) {
  if (!Object.hasOwn(DASHBOARD_PAGES, page)) throw new Error(`Unknown Loop page "${page}".`);
  const hash = DASHBOARD_PAGES[page];
  return `${normalizeDashboardBase(base)}${typeof hash === 'function' ? hash(...args) : hash}`;
}
