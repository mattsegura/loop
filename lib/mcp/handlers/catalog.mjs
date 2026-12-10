// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The Catalog (lib/app-catalog.mjs) for agents:
//   searchCatalog    loop__search({ type: "catalog" }): the apps that Loop can add, and which of them the caller has
//   catalogOffer     the apps that a normal search names and that the caller does not have
//   saveCatalogApp   loop__save({ type: "connection", data: { catalogId } }): the same save as for an address
// The list is public. What is connected comes from the Connections that the caller may see, so a limited agent learns
// nothing about the others. A search calls no service, and a row of the Catalog gives no right: the save does each
// check that it does for any Connection.

import { dashboardUrl } from '../../dashboard-urls.mjs';
import {
  buildCatalogItems,
  catalogApps,
  catalogWish,
  connectionsOfApp,
  findCatalogApp,
  hubNameOf,
  hubNeededFor,
  isNameOfApp,
  memoryAddressOf,
  searchApps,
} from '../../app-catalog.mjs';
import { cloud } from '../../cloud.mjs';
import { admitConnectionWrite } from '../../connection-admission.mjs';
import {
  HUB_PROVIDER_DEFAULTS,
  detectHubParent,
  listHubAppTools,
} from '../../hubs/index.mjs';
import { createOutboundPolicy, probeAuthRequirement } from '../../outbound-policy.mjs';
import {
  buildSignInUrl,
  canAskToAdd,
  connectionAllowedForAccess,
  mcpActor,
  normalizeDashboardBase,
} from '../access-control.mjs';
import { canSignInFromLink, signInFields, summarizeConnection } from '../sign-in.mjs';
import { safeLabel, searchResult, textResult } from '../tool-naming.mjs';

// A short list says how to add each app. A long one says it once.
const ROWS_WITH_CALL = 5;
const APPS_OFFERED = 3;

// The fields of a save that say what a Connection is. The Catalog says it here.
const CATALOG_SAYS = [
  'url', 'command', 'args', 'env', 'cwd', 'transport', 'type', 'specUrl', 'headers', 'token', 'oauth', 'mcpServers',
  'hubApp', 'hubProvider', 'hubToolMap', 'hubMeta', 'remoteAccess', 'installSpec', 'toolSetupId', 'home',
];

// The sign-in probe of an address: Loop can give a link for it, or it has a sign-in that Loop cannot start.
const SIGN_IN_READY = new Set(['oauth_ready', 'oauth_ready_unauthenticated_init']);
const SIGN_IN_BLOCKED = new Set(['no_instant_oauth', 'oauth_incompatible']);

// Where the owner gets the key of an app that has no sign-in.
const KEY_PAGES = { treg: 'https://treg.to' };

function appsFor(access, policy) {
  return catalogApps(buildCatalogItems(process.env, { personal: Boolean(access?.personal), outboundPolicy: policy || null }));
}

async function connectionsSeenBy(store, access) {
  // Also one that is off or that yields to a tool of the app of the agent: it is in this Loop, so nothing is to add.
  return (await store.list({ clone: false })).filter((conn) => connectionAllowedForAccess(conn, access, { requireEnabled: false }));
}

// 'add': the caller adds an app. 'ask': Loop asks the owner first. 'none': only the owner adds one.
function rightToAdd(access) {
  if (!access || access.memberAgent || access.agent?.toolGrants != null || access.modules?.connections === false) return 'none';
  if (access.canManage) return 'add';
  return canAskToAdd(access) ? 'ask' : 'none';
}

function catalogUrl(access) {
  return access?.memberAgent ? '' : dashboardUrl(access?.dashboardUrl, 'catalog');
}

const addCall = (id) => `loop__write({ type: "connection", data: { catalogId: "${id}" } })`;
// treg has no sign-in for each app: the one key of treg reaches them all.
const addIdOf = (app) => (app.hub === 'treg' && !app.item ? 'treg' : app.id);

const isOwnWay = (app) => Boolean(app.item) && !hubNeededFor(app);

/**
 * What adding this app needs first: { hub, connected, hint? }, or null. `connected` is true when a hub Connection of
 * that provider, that the caller can see, works. `hint` says what to do first when it does not.
 */
function hubRequirement(app, connections, access) {
  const provider = hubNeededFor(app);
  if (!provider) return null;
  const hubs = connections.filter((conn) => detectHubParent(conn)?.provider === provider);
  const working = hubs.find((conn) => conn.enabled !== false && statusOf(conn, access).connected);
  if (working) return { hub: provider, connected: true };
  const name = hubNameOf(provider);
  // A treg app is added by adding treg itself: its own add call is the first step.
  if (addIdOf(app) === provider) return { hub: provider, connected: false };
  // No hub yet: the add call of the app itself adds the hub too (saveCatalogApp), so it stays the one call to send.
  // The user brings their own Composio account: Loop never runs Composio on an account of its own.
  const hint = hubs.length === 0
    ? `${app.name} comes through ${name}, with the user's own ${name} account. ${addCall(addIdOf(app))} adds ${name} first and answers with its sign-in link; after the user signs in, send the same call again.`
    : `${app.name} comes through ${name}, and ${name} does not work yet. Fix ${name} first: loop__inspect({ type: "connection", id: "${hubs[0].id}" }) says how.`;
  return { hub: provider, connected: false, hint };
}

function statusOf(conn, access) {
  return summarizeConnection(conn, { personal: Boolean(access?.personal), localPrograms: access?.localPrograms === true });
}

// The Connections that work and reach more apps: treg reaches each app of its list, and another one (Composio) each app
// that is signed in there.
function workingHubs(connections, access, pool) {
  const hubs = [];
  for (const conn of connections) {
    if (conn.enabled === false) continue;
    const treg = detectHubParent(conn)?.provider === 'treg';
    const known = pool?.signIns && typeof pool.signIns.forAgents === 'function' ? pool.signIns.forAgents(conn) : [];
    const signIns = known.length > 0 ? known : Array.isArray(conn.appSignIns) ? conn.appSignIns : [];
    const signedIn = signIns.filter((signIn) => signIn?.state === 'ready' && signIn.app).map((signIn) => signIn.app);
    if ((treg || signedIn.length > 0) && statusOf(conn, access).connected) hubs.push({ conn, treg, signedIn });
  }
  return hubs;
}

const hubWith = (app, hubs) => hubs.find((hub) => (hub.treg && app.hub === 'treg') || hub.signedIn.some((name) => isNameOfApp(app, name)))?.conn || null;

function appRow(app, connections, access, hubs) {
  // The account that works comes first, then one that only needs its sign-in.
  const nearness = (account) => (account.works ? 2 : account.row.signInUrl ? 1 : 0);
  const accounts = connectionsOfApp(app, connections).map((conn) => {
    const summary = statusOf(conn, access);
    return {
      works: summary.connected,
      row: {
        id: conn.id,
        name: safeLabel(conn.name || conn.id),
        status: summary.statusLabel,
        ...(canSignInFromLink(conn, access) ? { signInUrl: buildSignInUrl(access, conn.id) } : {}),
      },
    };
  }).sort((a, b) => nearness(b) - nearness(a));
  const inHub = accounts.some((account) => account.works) ? null : hubWith(app, hubs);
  const status = accounts.some((account) => account.works) || inHub
    ? 'connected'
    : accounts.length > 0
      ? accounts[0].row.status.toLowerCase()
      : app.available ? 'not added' : 'not available';
  const need = status === 'not added' ? hubRequirement(app, connections, access) : null;
  return {
    need,
    status,
    row: {
      id: app.id,
      name: app.name,
      ...(app.kind !== 'app' ? { kind: app.kind } : {}),
      description: app.description,
      status,
      ...(accounts.length > 0 ? { connections: accounts.map((account) => account.row) } : {}),
      ...(inHub ? { through: inHub.id } : app.hub && !app.item ? { via: hubNameOf(app.hub) } : {}),
      ...(status === 'not available' && app.reason ? { reason: app.reason } : {}),
      ...(need ? { requires: { hub: need.hub, connected: need.connected } } : {}),
      ...(need?.hint ? { hint: need.hint } : {}),
    },
  };
}

const canStillAdd = (row) => row.status === 'not added';

// How to add an app that is not in the list.
function otherWays(connections) {
  const hub = connections.find((conn) => conn.enabled !== false && detectHubParent(conn)?.provider === 'composio');
  const viaHub = hub
    ? 'Composio reaches 1,800+ more apps: use catalogId "composio/<app>", for example "composio/clickup".'
    : 'Composio (catalogId "composio") reaches 1,800+ more apps with one sign-in.';
  return `${viaHub} Or save the MCP address of the app: loop__write({ type: "connection", data: { name, url } }).`;
}

/** The answer of loop__search({ type: "catalog" }). `query` is the text of the caller; without one, the whole list. */
export async function searchCatalog({ access, store, pool = null, query = '', offset = 0, limit = 50 }) {
  if (access?.memberAgent) {
    return searchResult({ type: 'catalog', total: 0, returned: 0, apps: [], nextStep: 'Only the owner of this Loop can add an app.' });
  }
  const right = rightToAdd(access);
  const connections = await connectionsSeenBy(store, access);
  const found = searchApps(appsFor(access, pool?.outboundPolicy), query);
  const hubs = workingHubs(connections, access, pool);
  const all = found.apps
    // An app that this Loop cannot add is here only when the text names it.
    .filter((app) => app.available || found.named.includes(app))
    .map((app) => ({ app, ...appRow(app, connections, access, hubs) }));
  const page = all.slice(offset, offset + limit);
  const withCall = right !== 'none' && page.length <= ROWS_WITH_CALL;
  const one = found.named.length === 1 || all.length === 1 ? all[0] : null;
  const asks = right === 'ask' ? ' Loop asks the owner first.' : '';

  let nextStep;
  if (all.length === 0) {
    nextStep = `No app of the Catalog matches ${JSON.stringify(safeLabel(query, 80))}. ${right === 'none' ? 'Only the owner of this Loop can add an app.' : otherWays(connections)}`;
  } else if (one && one.status === 'connected') {
    const id = one.row.through || one.row.connections?.find((c) => c.status === 'Ready')?.id || one.row.connections?.[0]?.id;
    nextStep = `${one.app.name} is in this Loop${one.row.through ? `, through the connection "${id}"` : ''}. Find its tools with loop__search({ type: "tools", connection: "${id}", query }).`;
  } else if (one && one.row.connections) {
    const link = one.row.connections.some((c) => c.signInUrl);
    nextStep = `${one.app.name} is in this Loop, but it does not work yet (${one.row.connections[0].status}). ${link
      ? 'Give the user signInUrl.'
      : `loop__inspect({ type: "connection", id: "${one.row.connections[0].id}" }) says what to do.`}`;
  } else if (one && !one.app.available) {
    nextStep = `This Loop cannot add ${one.app.name}. ${right === 'none' ? '' : otherWays(connections)}`.trim();
  } else if (right === 'none') {
    nextStep = `Only the owner of this Loop can add an app. Give the user this page: ${catalogUrl(access)}`;
  } else if (one && one.need?.hint) {
    nextStep = `${one.app.name} is not in this Loop. ${one.need.hint} Then call ${addCall(addIdOf(one.app))}.${asks}`;
  } else if (one) {
    nextStep = `${one.app.name} is not in this Loop. To add it, call ${addCall(addIdOf(one.app))}. The answer has the next step for the user: a sign-in link, or a page for a key.${asks}`;
  } else {
    nextStep = `To add an app, call loop__write({ type: "connection", data: { catalogId: "<id>" } }) (use addId when present on a row). The answer has the next step for the user: a sign-in link, or a page for a key.${asks}`;
  }

  return searchResult({
    type: 'catalog',
    total: all.length,
    returned: page.length,
    ...(all.length > offset + page.length ? { truncated: true, nextOffset: offset + page.length } : {}),
    connected: all.filter((item) => item.status === 'connected').length,
    apps: page.map(({ app, row }) => {
      const targetAddId = addIdOf(app);
      return {
        ...row,
        ...(canStillAdd(row) && targetAddId !== app.id ? { addId: targetAddId } : {}),
        ...(withCall && canStillAdd(row) ? { add: addCall(targetAddId) } : {}),
      };
    }),
    nextStep,
    // The answer about several queries keeps only this line (LOOKUP_ROWS in shared.mjs).
    ...(right === 'none' ? {} : { note: `To add an app of the Catalog: loop__write({ type: "connection", data: { catalogId: "<id>" } }).${asks}` }),
  });
}

const NO_OFFER = Object.freeze({ apps: [], step: '', asked: false });

/**
 * What a normal search says about the Catalog: { apps, step, asked }. `apps` is the apps that its text names, that this
 * caller can add and that it does not have: [{ id, name, add }]. `step` is the sentence for them, for an app that only
 * needs its sign-in, or for a text that asks for the Catalog itself. `asked` is true when the text asks for the app or
 * for the Catalog and for nothing else. For a job, a connected hub can have the app already, so the hub comes first.
 */
export async function catalogOffer({ access, store, pool = null, text }) {
  if (!text || !access || access.memberAgent || access.agent?.toolGrants != null || access.modules?.connections === false) return NO_OFFER;
  const { named, add, list } = catalogWish(appsFor(access, pool?.outboundPolicy), text);
  if (list) return { apps: [], step: 'The Loop Catalog has the apps that Loop can add, and shows which ones are here: call loop__search({ type: "catalog" }).', asked: true };
  if (!named.some((app) => app.available)) return NO_OFFER;
  const connections = await connectionsSeenBy(store, access);
  const hubs = workingHubs(connections, access, pool);
  const rows = named.filter((app) => app.available).map((app) => ({ app, ...appRow(app, connections, access, hubs) }));
  const seenAddIds = new Set();
  const apps = (rightToAdd(access) === 'none' ? [] : rows.filter(canStillAdd))
    .reduce((acc, { app, need }) => {
      if (acc.length >= APPS_OFFERED) return acc;
      const id = addIdOf(app);
      if (seenAddIds.has(id)) return acc;
      seenAddIds.add(id);
      acc.push({
        id,
        name: id === app.id ? app.name : `${app.name} (through ${hubNameOf(app.hub)})`,
        add: addCall(id),
        ...(need ? { requires: { hub: need.hub, connected: need.connected } } : {}),
        ...(need?.hint ? { hint: need.hint } : {}),
      });
      return acc;
    }, []);
  // An app that is here without its sign-in has no tools yet, so a search for a tool does not find it.
  const signIn = rows.filter((row) => row.status !== 'connected').flatMap(({ app, row }) => (row.connections || [])
    .filter((conn) => conn.signInUrl)
    .map((conn) => `${app.name} is in this Loop, but it needs a sign-in. Give the user ${conn.signInUrl} for that.`))[0] || '';
  return { apps, step: [appsToAddStep(apps, access), signIn].filter(Boolean).join(' '), asked: add && apps.length > 0 };
}

/** The sentence for the apps of an offer, or ''. */
export function appsToAddStep(apps, access) {
  if (!Array.isArray(apps) || apps.length === 0) return '';
  const asks = rightToAdd(access) === 'ask' ? ' Loop asks the owner first.' : '';
  const names = apps.map((app) => app.name);
  const list = names.length === 1 ? names[0] : `${names.slice(0, -1).join(', ')} and ${names.at(-1)}`;
  if (apps.length === 1 && apps[0].hint) return `Loop can add ${list} if the user wants it. ${apps[0].hint} Then call ${apps[0].add}.${asks}`;
  const first = apps.some((app) => app.hint) ? ' A row with hint needs its hub first.' : '';
  return apps.length === 1
    ? `Loop can add ${list}: call ${apps[0].add} if the user wants it.${asks}`
    : `Loop can add ${list}: if the user wants one, use the call in its row of appsToAdd.${first}${asks}`;
}

/* ---------- add an app ---------- */

function notSaved(error, fields = {}) {
  return textResult({ saved: false, error, ...fields }, true);
}

// Why the normal save did not save: the `reason` of its JSON answer, or ''.
function reasonOf(result) {
  if (!result?.isError) return '';
  try {
    return JSON.parse(result.content[0].text).reason || '';
  } catch {
    return '';
  }
}

// More fields for the JSON answer of the normal save.
function withFields(result, fields) {
  if (!result || result.isError) return result;
  try {
    return { ...result, ...textResult({ ...JSON.parse(result.content[0].text), ...fields }) };
  } catch {
    return result;
  }
}

function cleanLabel(raw) {
  return typeof raw === 'string' ? raw.replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 60) : '';
}

// The account that is there already, when the caller asks for the app again.
function alreadyThere(app, conn, access) {
  return textResult({
    saved: true,
    alreadyExists: true,
    note: conn.enabled === false
      ? `${app.name} is already in this Loop and is turned off.`
      : `${app.name} is already in this Loop. For another account of it, also give data.accountLabel.`,
    connection: statusOf(conn, access),
    ...signInFields(conn, access),
  });
}

function bestAccount(accounts, access) {
  const on = accounts.filter((conn) => conn.enabled !== false);
  return on.find((conn) => statusOf(conn, access).connected) || on.find((conn) => canSignInFromLink(conn, access)) || on[0] || accounts[0] || null;
}

/**
 * loop__save of a Connection with data.catalogId. The id becomes the data of a normal save (`saveConnection` of
 * lib/mcp/handlers/save.mjs, with its context), and that save runs: it checks the caller, asks the owner when it must,
 * tries the sign-in and gives the link.
 */
export async function saveCatalogApp(ctx, saveConnection) {
  const { access, action, data, id, pool, store, vault, reach } = ctx;
  const policy = ctx.outboundPolicy || pool?.outboundPolicy || null;
  const { catalogId, ...rest } = data;
  const app = typeof catalogId === 'string' ? findCatalogApp(appsFor(access, policy), catalogId) : null;
  if (!app) {
    return notSaved(`The Catalog has no app ${JSON.stringify(safeLabel(catalogId, 60))}.`, {
      nextStep: `Find its id with loop__search({ type: "catalog", query }). ${otherWays(await connectionsSeenBy(store, access))}`,
    });
  }
  if (!app.available) {
    return notSaved(`This Loop cannot add ${app.name}.`, {
      ...(app.reason ? { reason: app.reason } : {}),
      nextStep: app.id === 'google'
        ? 'Use catalogId "gmail", "googlecalendar", "googledrive" or "googlesheets": Composio reaches these apps.'
        : otherWays(await connectionsSeenBy(store, access)),
    });
  }
  const extra = CATALOG_SAYS.filter((field) => rest[field] !== undefined);
  if (extra.length > 0) {
    return notSaved(`catalogId already says what ${app.name} is. Send it without ${extra.join(', ')}, or send ${extra.join(', ')} without catalogId.`);
  }
  const taken = id ? await store.get(id) : null;
  if (taken) {
    // The normal save says what a caller hears about a connection that it must not see.
    if (!connectionAllowedForAccess(taken, access, { requireEnabled: false })) return saveConnection({ ...ctx, data: rest });
    return notSaved(`The connection "${id}" is already in this Loop, and catalogId adds a new one. Leave out catalogId to change it, or leave out id to add ${app.name}.`);
  }
  if (action === 'invite') return inviteToCatalogApp(ctx, app, rest, policy);

  const connections = await connectionsSeenBy(store, access);
  const label = cleanLabel(rest.accountLabel);
  const hubAccountId = typeof rest.hubAccountId === 'string' ? rest.hubAccountId.trim() : '';
  const accounts = connectionsOfApp(app, connections);
  const same = hubAccountId
    ? accounts.find((conn) => conn.hubAccountId === hubAccountId)
    : label
      ? accounts.find((conn) => cleanLabel(conn.accountLabel).toLowerCase() === label.toLowerCase())
      : bestAccount(accounts, access);
  if (same) return alreadyThere(app, same, access);

  const named = {
    ...rest,
    name: cleanLabel(rest.name) || (label ? `${app.name} (${label})` : app.name),
    ...(rest.description || !app.description ? {} : { description: app.description }),
  };
  const save = (fields, more = {}) => saveConnection({ ...ctx, ...more, data: { ...named, ...fields } });

  if (isOwnWay(app)) {
    const url = memoryAddressOf(app.item, app.item.memory ? reach : null);
    if (app.item.auth === 'key') {
      const header = HUB_PROVIDER_DEFAULTS[app.item.hubProvider]?.keyHeader || 'Authorization';
      return save({ url }, { keyApp: { name: app.name, header, keyPage: KEY_PAGES[app.id] || '', ownerPage: catalogUrl(access) } });
    }
    // A sign-in that the server of this Loop was set up for needs no probe of the address.
    const result = await save({ url, ...(app.item.auth === 'google' ? { allowManualAuth: true } : {}) });
    if (app.item.memory) {
      return withFields(result, {
        memoryPage: `${catalogUrl(access)}?show=memory`,
        memoryNote: `${app.name} is a connection now. To keep the notes of Loop in it, the owner chooses that on memoryPage.`,
      });
    }
    // Loop cannot start the sign-in of this address (GitHub). A hub that reaches the same app is the other way.
    if (!app.hub || !SIGN_IN_BLOCKED.has(reasonOf(result))) return result;
  }

  // An app of a hub: the hub Connection that the caller can use, the one that works first.
  const hubName = hubNameOf(app.hub);
  const wanted = typeof rest.parentConnectionId === 'string' ? rest.parentConnectionId.trim() : '';
  const hubsOf = (list) => list.filter((conn) => detectHubParent(conn)?.provider === app.hub && (!wanted || conn.id === wanted));
  const pick = (list) => list.find((conn) => conn.enabled !== false && statusOf(conn, access).connected) || list.find((conn) => conn.enabled !== false) || list[0];
  let hub = pick(hubsOf(connections));
  if (!hub && !wanted) {
    // No hub yet: add it here, so that the add call of the app is the one call that works.
    const added = await addHubFor(ctx, app, saveConnection);
    if (added.result) return added.result;
    hub = pick(hubsOf(await connectionsSeenBy(store, access)));
  }
  if (!hub) {
    return notSaved(`${app.name} comes through ${hubName}, and this agent has no ${hubName} connection.`, {
      reason: 'hub_required',
      nextStep: `Add ${hubName} with ${addCall(app.hub)}. When ${hubName} works, send this call again.`,
    });
  }
  if (hub.enabled === false) {
    return notSaved(`${app.name} comes through ${hubName}, and ${hubName} is turned off.`, {
      reason: 'hub_off',
      nextStep: `Turn it on with loop__write({ type: "connection", id: "${hub.id}", data: { enabled: true } }). Then send this call again.`,
    });
  }
  if (!statusOf(hub, access).connected) {
    const link = signInFields(hub, access);
    return notSaved(`${app.name} comes through ${hubName}, and ${hubName} does not work now (${statusOf(hub, access).statusLabel}).`, {
      reason: 'hub_not_ready',
      ...link,
      nextStep: `${link.nextStep ? `${link.nextStep} ` : ''}When ${hubName} works, send this call again.`,
    });
  }
  const fields = { transport: 'hub', parentConnectionId: hub.id, hubProvider: app.hub, hubApp: app.hubApp };
  if (app.unlisted) {
    // Only the hub knows if it has this app. A wrong name must not become a Connection that never works.
    let known = null;
    try {
      known = await listHubAppTools(hub, { pool, vault, app: app.hubApp, fetchImpl: await pool.hubFetchFor(hub) });
    } catch (err) {
      return notSaved(`Loop could not ask ${hubName} for ${app.name}.`, { reason: safeLabel(err?.message || 'The hub did not answer.', 200) });
    }
    if (!known?.connected && !(known?.tools?.length > 0)) {
      return notSaved(`${hubName} has no app "${app.hubApp}".`, {
        nextStep: `Find the name of the app with the search tool of ${hubName}, for example with loop__search({ type: "tools", connection: "${hub.id}", query: "search" }).`,
      });
    }
    if (!cleanLabel(rest.name)) fields.name = label ? `${known.name} (${label})` : known.name;
    if (!rest.description && known.description) fields.description = known.description;
  }
  return save(fields);
}

/**
 * Adds the hub that an app of the Catalog comes through, for saveCatalogApp. Returns { result } when the caller
 * must stop with that answer (the hub needs its sign-in first, or it could not be added), or {} to go on to the app.
 * The hub's own sign-in (the user's own account) comes first, and the same call, sent again, adds the app.
 */
async function addHubFor(ctx, app, saveConnection) {
  const { access } = ctx;
  if (rightToAdd(access) === 'none') return {};
  const hubName = hubNameOf(app.hub);
  const again = `loop__write({ type: "connection", data: { catalogId: "${addIdOf(app)}" } })`;
  const hubApp = findCatalogApp(appsFor(access, ctx.outboundPolicy || ctx.pool?.outboundPolicy || null), app.hub);
  if (!hubApp?.available) return {};
  const result = await saveCatalogApp({ ...ctx, id: undefined, data: { catalogId: app.hub } }, saveConnection);
  if (result?.isError) return { result };
  // The hub is added. It works now (a key that was already there), or after its sign-in.
  const fresh = await connectionsSeenBy(ctx.store, access);
  const ready = fresh.some((conn) => detectHubParent(conn)?.provider === app.hub && conn.enabled !== false && statusOf(conn, access).connected);
  if (ready) return {};
  return {
    result: withFields(result, {
      appSaved: false,
      hubAdded: true,
      reason: 'hub_sign_in',
      nextStep: `${app.name} comes through ${hubName}. Loop added ${hubName}; the user signs in to ${hubName} with the link above. After that, send ${again} again to add ${app.name}.`,
    }),
  };
}

function withNote(result, nextStep) {
  try {
    return textResult({ ...JSON.parse(result.content[0].text), nextStep }, true);
  } catch {
    return result;
  }
}

// A Connect Link: another person signs in to the app with a link. Loop makes the account for the link. It has no
// credential until the person signs in, no agent uses it until the owner selects it for that agent (as for each
// account of a friend), and it goes away when the link ends unused (cloud/connect-links.mjs).
async function inviteToCatalogApp(ctx, app, rest, outboundPolicy) {
  const { access, store, vault, pool, connectLinks, record, onCatalogMutation, reach, tellAdded } = ctx;
  if (!access.canManage) return notSaved('Only an agent with "Can manage Loop items" can create Connect Links.');
  if (!connectLinks || !cloud?.connectLinks) return notSaved('Connect Links are not enabled on this Loop server.');
  const addFirst = () => notSaved(`A Connect Link cannot add ${app.name} for the first time.`, {
    nextStep: `Add it with ${addCall(app.id)}. Then call loop__handoff({ action: "connect_friend_account", connectionId: id, accountLabel }) with the id of the connection.`,
  });
  if (!isOwnWay(app) || app.item.auth === 'key') return addFirst();
  const label = cleanLabel(rest.accountLabel);
  if (!label) return notSaved('Give data.accountLabel: the person who signs in, for example "Sam".');
  // Every account of the app counts here, also one that this caller cannot see: two accounts must not have one name.
  if (connectionsOfApp(app, await store.list({ clone: false })).some((conn) => cleanLabel(conn.accountLabel).toLowerCase() === label.toLowerCase())) {
    return notSaved(`An account named ${JSON.stringify(label)} already exists on ${app.name}. Choose another accountLabel.`);
  }
  const policy = outboundPolicy && typeof outboundPolicy.assertConnectionUrl === 'function'
    ? outboundPolicy
    : createOutboundPolicy({ personal: Boolean(access.personal), selfIdentity: pool?.selfIdentity || null });
  const url = memoryAddressOf(app.item, app.item.memory ? reach : null);
  // The person must get a sign-in that works: the save of the app makes the same check.
  if (app.item.auth !== 'google') {
    const probe = await probeAuthRequirement(url, {
      policy,
      transport: 'http',
      callbackUrl: `${normalizeDashboardBase(access.dashboardUrl)}oauth/callback`,
    }).catch(() => null);
    if (SIGN_IN_BLOCKED.has(probe?.status)) return addFirst();
    if (!SIGN_IN_READY.has(probe?.status)) return notSaved(`Loop could not start a sign-in to ${app.name}.`, { reason: probe?.status || 'unreachable' });
  }
  const workspaceId = ctx.workspaceId || 'local';
  await cloud.connectLinks.cleanUnusedLinkAccounts({ connectLinks, workspaceId, store, pool }).catch(() => []);
  const profiles = reach !== 'all' ? [reach] : Array.isArray(rest.profiles) ? rest.profiles : null;
  const before = new Set((await store.list({ clone: false })).map((saved) => saved.id));
  let conn;
  try {
    const { entry } = await admitConnectionWrite({
      actor: mcpActor(access),
      policy,
      existing: null,
      input: {
        name: `${app.name} (${label})`,
        description: app.description,
        transport: 'http',
        url,
        accountLabel: label,
        ...(profiles ? { profiles } : {}),
      },
      allowVaultRefs: false,
      store,
      vault,
    });
    // The link must sign in a new account. A connection that was here before stays as it is.
    if (before.has(entry.id)) return alreadyThere(app, entry, access);
    conn = (await store.update(entry.id, { authRequired: true, explicitAgentsOnly: true })) || entry;
  } catch (err) {
    return notSaved(err?.message || `Could not add ${app.name}.`);
  }
  const settings = (typeof store.getSettings === 'function' ? await store.getSettings().catch(() => null) : null) || {};
  let made;
  try {
    made = await cloud.connectLinks.createConnectLinkForConnection({
      source: conn,
      accountLabel: '',
      ttlMinutes: rest.ttlMinutes,
      ownerName: settings.ownerName || 'Owner',
      workspaceId,
      origin: new URL(normalizeDashboardBase(access.dashboardUrl || ctx.dashboardUrl)).origin,
      store,
      vault,
      pool,
      connectLinks,
      policy,
      agentId: access.agent?.id || '',
    });
    connectLinks.markCreatedConnection(made.link.id);
  } catch (err) {
    // No link: the account that was made for it goes away again.
    await store.remove(conn.id).catch(() => {});
    return notSaved(err?.message || 'Could not create the Connect Link.');
  }
  tellAdded?.(conn);
  record({ method: 'connect_link/create', target: conn.id, connectionId: conn.id, account: label, ok: true });
  onCatalogMutation?.({ connId: conn.id, action: 'save', toolsChanged: true, resourcesChanged: true, promptsChanged: true });
  return textResult({
    ok: true,
    connectUrl: made.connectUrl,
    link: { ...made.link, createdConnection: true },
    connectionId: conn.id,
    instructions: `Send connectUrl to the person who connects ${app.name} (${label}). They need no Loop account. The link works one time, until ${made.link.expiresAt}. After the sign-in, the owner chooses the agents that use this account.`,
  });
}
