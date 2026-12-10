// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The Catalog: the apps that Loop can add. One list, for the dashboard (lib/catalog-routes.mjs) and for agents
// (lib/mcp/handlers/catalog.mjs: loop__search type "catalog", and the catalogId of loop__save).
// This file has data and pure functions only. It reads no store, calls no network and decides no access.

import { CURATED_COMPOSIO_APPS, normalizeToolkitSlug } from './hubs/composio.mjs';
import { HUB_PROVIDER_DEFAULTS, detectHubParent } from './hubs/index.mjs';
import { TREG_CURATED_PACKS } from './hubs/treg.mjs';

// `keywords`: more words for a match of a search for a catalog item.
export const VERIFIED_CATALOG = Object.freeze([
  Object.freeze({
    id: 'linear',
    keywords: Object.freeze(['issue', 'ticket', 'bug', 'tracker', 'sprint', 'roadmap', 'backlog']),
    name: 'Linear',
    logo: 'L',
    description: 'Issues, projects, cycles, and team workflows.',
    url: 'https://mcp.linear.app/mcp',
    auth: 'oauth',
  }),
  Object.freeze({
    id: 'notion',
    keywords: Object.freeze(['page', 'doc', 'document', 'wiki', 'note', 'database', 'knowledge']),
    name: 'Notion',
    logo: 'N',
    description: 'Pages, databases, and workspace knowledge.',
    url: 'https://mcp.notion.com/mcp',
    auth: 'oauth',
  }),
  Object.freeze({
    id: 'github',
    keywords: Object.freeze(['repo', 'repository', 'code', 'pull request', 'issue', 'commit', 'git', 'branch']),
    name: 'GitHub',
    logo: 'GH',
    description: 'Repositories, pull requests, issues, and code search.',
    url: 'https://api.githubcopilot.com/mcp/',
    auth: 'oauth',
    // Its MCP server offers no sign-in that Loop can start (no DCR or CIMD), so an agent adds GitHub through a hub.
    ownSignIn: false,
  }),
  Object.freeze({
    id: 'stripe',
    keywords: Object.freeze(['payment', 'invoice', 'subscription', 'customer', 'billing', 'charge', 'refund']),
    name: 'Stripe',
    logo: 'S',
    description: 'Customers, invoices, subscriptions, and payments.',
    url: 'https://mcp.stripe.com',
    auth: 'oauth',
  }),
  Object.freeze({
    id: 'supabase',
    keywords: Object.freeze(['postgres', 'database', 'sql', 'table', 'edge function', 'auth', 'storage']),
    name: 'Supabase',
    logo: 'SB',
    description: 'Postgres databases, edge functions, and project logs.',
    url: 'https://mcp.supabase.com/mcp',
    auth: 'oauth',
  }),
  Object.freeze({
    id: 'vercel',
    keywords: Object.freeze(['deploy', 'deployment', 'hosting', 'domain', 'website', 'preview', 'build']),
    name: 'Vercel',
    logo: '▲',
    description: 'Deployments, projects, domains, and runtime logs.',
    url: 'https://mcp.vercel.com',
    auth: 'oauth',
  }),
  Object.freeze({
    id: 'sentry',
    keywords: Object.freeze(['error', 'crash', 'exception', 'bug', 'performance', 'monitoring', 'alert']),
    name: 'Sentry',
    logo: 'Se',
    description: 'Error tracking, releases, and performance issues.',
    url: 'https://mcp.sentry.dev/mcp',
    auth: 'oauth',
  }),
  Object.freeze({
    id: 'cloudflare',
    keywords: Object.freeze(['dns', 'worker', 'cdn', 'domain', 'kv', 'bucket', 'firewall']),
    name: 'Cloudflare',
    logo: 'CF',
    description: 'Workers, KV, D1, R2, and DNS management.',
    url: 'https://mcp.cloudflare.com/mcp',
    auth: 'oauth',
  }),
  Object.freeze({
    id: 'composio',
    name: 'Composio',
    logo: 'C',
    description: '1,500+ apps (Gmail, Calendar, Slack, Notion, CRM) via project key or OAuth Connect.',
    url: 'https://connect.composio.dev/mcp',
    auth: 'oauth',
    hubProvider: 'composio',
  }),
  Object.freeze({
    id: 'treg',
    name: 'treg',
    logo: 't',
    description: '4,100+ live API endpoints (X, TikTok, YouTube, SEO, generative models) via API key.',
    url: 'https://treg.to',
    auth: 'key',
    hubProvider: 'treg',
  }),
  // Memory services (category "memory"): Loop can keep the notes of General or of one Profile there
  // (lib/memory.mjs externalConnectionId and externalProfileConnections). `memory.banks`: "path" = one bank for each
  // scope, chosen by the address (Hindsight /mcp/<bank>/); "account" = one memory for each account.
  Object.freeze({
    id: 'hindsight',
    category: 'memory',
    keywords: Object.freeze(['memory', 'remember', 'recall', 'retain', 'reflect', 'bank', 'long-term']),
    name: 'Hindsight',
    logo: 'H',
    description: 'Long-term memory for agents: retain, recall and reflect. One memory bank for each Profile.',
    url: 'https://api.hindsight.ai/mcp',
    auth: 'oauth',
    memory: Object.freeze({ banks: 'path' }),
  }),
  Object.freeze({
    id: 'mem0',
    category: 'memory',
    keywords: Object.freeze(['memory', 'remember', 'recall', 'memories', 'long-term']),
    name: 'Mem0',
    logo: 'M0',
    description: 'Memory layer for agents: add, search and list memories. One memory for each account.',
    // With the last "/": the address without it answers with a redirect, and Loop follows no redirect.
    url: 'https://mcp.mem0.ai/mcp/',
    auth: 'oauth',
    memory: Object.freeze({ banks: 'account' }),
  }),
  Object.freeze({
    id: 'supermemory',
    category: 'memory',
    keywords: Object.freeze(['memory', 'remember', 'recall', 'memories', 'knowledge', 'long-term']),
    name: 'Supermemory',
    logo: 'SM',
    description: 'Universal memory for agents: add and search memories. One memory for each account.',
    url: 'https://mcp.supermemory.ai/mcp',
    auth: 'oauth',
    memory: Object.freeze({ banks: 'account' }),
  }),
  Object.freeze({
    id: 'google',
    keywords: Object.freeze(['email', 'mail', 'inbox', 'gmail', 'calendar', 'event', 'meeting', 'drive', 'file', 'document', 'spreadsheet']),
    name: 'Google Workspace',
    logo: 'G',
    description: 'Gmail, Google Calendar, and Google Drive with granular read/write scopes.',
    url: 'https://accounts.google.com',
    auth: 'google',
    parts: Object.freeze([
      Object.freeze({ id: 'gmail-read', label: 'Gmail (Read)', kind: 'read', product: 'gmail', scopes: ['https://www.googleapis.com/auth/gmail.readonly'] }),
      Object.freeze({ id: 'gmail-write', label: 'Gmail (Send & Draft)', kind: 'write', product: 'gmail', scopes: ['https://www.googleapis.com/auth/gmail.compose', 'https://www.googleapis.com/auth/gmail.send'] }),
      Object.freeze({ id: 'calendar-read', label: 'Calendar (Read)', kind: 'read', product: 'calendar', scopes: ['https://www.googleapis.com/auth/calendar.readonly'] }),
      Object.freeze({ id: 'calendar-write', label: 'Calendar (Events)', kind: 'write', product: 'calendar', scopes: ['https://www.googleapis.com/auth/calendar.events'] }),
      Object.freeze({ id: 'drive-read', label: 'Drive (Read)', kind: 'read', product: 'drive', scopes: ['https://www.googleapis.com/auth/drive.readonly'] }),
    ]),
  }),
]);

export function buildCatalogItems(env = process.env, { personal = false, outboundPolicy = null } = {}) {
  const googleMcpUrl = String(env.GOOGLE_MCP_URL || '').trim();
  const googleConfigured = Boolean(
    googleMcpUrl &&
    String(env.GOOGLE_OAUTH_CLIENT_ID || '').trim() &&
    String(env.GOOGLE_OAUTH_CLIENT_SECRET || '').trim(),
  );
  return VERIFIED_CATALOG.map((item) => {
    if (item.auth === 'google') {
      return {
        ...item,
        url: googleMcpUrl || item.url,
        available: googleConfigured,
        ...(!googleConfigured
          ? { reason: 'Set GOOGLE_MCP_URL, GOOGLE_OAUTH_CLIENT_ID, and GOOGLE_OAUTH_CLIENT_SECRET on the server to enable managed Google Workspace MCP.' }
          : {}),
      };
    }
    if (personal && outboundPolicy && typeof outboundPolicy.assertConnectionUrl === 'function') {
      try {
        outboundPolicy.assertConnectionUrl(item.url);
      } catch (err) {
        return { ...item, available: false, reason: err?.message || 'Blocked by LOOP_TRUSTED_MCP_ORIGINS.' };
      }
    }
    return { ...item, available: true };
  });
}

// The bank of a memory scope ("all" = General): letters, digits and "-" only.
export function memoryBankOf(scope) {
  const clean = String(scope || 'all').toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48) || 'all';
  return clean === 'all' ? 'loop-general' : `loop-${clean}`;
}

// The address of a memory item for one scope: a bank in the path when the service has banks there.
export function memoryAddressOf(item, scope) {
  if (item?.memory?.banks !== 'path' || !scope) return item?.url;
  return `${String(item.url).replace(/\/+$/, '')}/${memoryBankOf(scope)}/`;
}

// True when a connection is an account of a Catalog item: the same origin, and its path in the item's path.
export function connectionOfCatalogItem(item, conn) {
  if (!item?.url || typeof conn?.url !== 'string') return false;
  try {
    const a = new URL(item.url);
    const b = new URL(conn.url);
    const base = a.pathname.replace(/\/+$/, '');
    return a.origin === b.origin && (b.pathname.replace(/\/+$/, '') === base || b.pathname.startsWith(`${base}/`));
  } catch {
    return false;
  }
}

/* ---------- one list of apps ---------- */

// The same app has the same id in the Catalog, in a hub and in the name of a Connection: "Google Calendar" is
// "googlecalendar".
export function appIdOf(name) {
  return String(name || '').toLowerCase().replace(/[^a-z0-9]+/g, '');
}

// The popular apps of a hub: the words that people use for a job with the app, and other names of the app. The name
// and the description are in the list of the hub.
const HUB_APP_WORDS = Object.freeze({
  gmail: { keywords: ['email', 'mail', 'inbox', 'google'], names: ['google mail'] },
  googlecalendar: { keywords: ['calendar', 'event', 'meeting', 'appointment', 'schedule'], names: ['gcal'] },
  googledrive: { keywords: ['drive', 'file', 'folder', 'document'], names: ['gdrive'] },
  googlesheets: { keywords: ['sheet', 'spreadsheet', 'excel', 'table'], names: ['gsheets'] },
  slack: { keywords: ['chat', 'message', 'channel', 'team'] },
  notion: { keywords: ['page', 'doc', 'wiki'] },
  linear: { keywords: ['issue', 'ticket', 'bug'] },
  github: { keywords: ['repo', 'repository', 'code', 'git'] },
  hubspot: { keywords: ['crm', 'sales', 'lead', 'customer', 'contact', 'deal', 'marketing'] },
  jira: { keywords: ['issue', 'ticket', 'bug', 'sprint'] },
  discord: { keywords: ['chat', 'message', 'community'] },
  airtable: { keywords: ['database', 'spreadsheet', 'table', 'record'] },
  figma: { keywords: ['design', 'drawing', 'mockup'] },
  stripe: { keywords: ['payment', 'invoice', 'billing'] },
  shopify: { keywords: ['shop', 'store', 'order', 'product', 'ecommerce'] },
  salesforce: { keywords: ['crm', 'sales', 'lead', 'customer', 'deal'] },
  asana: { keywords: ['task', 'todo', 'project'] },
  outlook: { keywords: ['email', 'mail', 'inbox', 'calendar', 'microsoft'], names: ['outlook'] },
  zoom: { keywords: ['call', 'video', 'meeting'] },
  calendly: { keywords: ['booking', 'calendar', 'meeting', 'appointment'] },
  x: { keywords: ['tweet', 'social', 'post'], names: ['twitter', 'x com'] },
  tiktok: { keywords: ['social', 'video', 'trend'] },
  instagram: { keywords: ['social', 'reel', 'post'] },
  youtube: { keywords: ['social', 'video', 'transcript'] },
  linkedin: { keywords: ['social', 'people', 'company', 'job'] },
  seo: { keywords: ['search', 'keyword', 'ranking', 'backlink', 'serp'] },
  reddit: { keywords: ['social', 'thread', 'community'] },
});

// Other names of a verified item.
const ITEM_NAMES = Object.freeze({ google: ['g suite', 'gsuite'] });

// Names that are also a plain word of a job. A text must not name the app with that word alone.
const NOT_A_NAME = new Set(['x', 'seo', 'google']);

// The words of a name, as a text has them: "SEO & SERP" is "seo serp".
function phraseOf(text) {
  return String(text || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
}

function namesOf(id, name, more = []) {
  return [...new Set([name, id, ...more].map(phraseOf))].filter((phrase) => phrase && !NOT_A_NAME.has(phrase));
}

// What a hub itself is called in a sentence.
export function hubNameOf(provider) {
  return HUB_PROVIDER_DEFAULTS[provider]?.name || String(provider || '');
}

/**
 * The apps of the Catalog, one row for each app: first the verified items (`items`: buildCatalogItems), then the
 * popular apps that a hub reaches. A row:
 *   id           the catalogId of loop__save
 *   names        how a text calls the app
 *   item         the verified item, when Loop has an address of its own for the app
 *   hub, hubApp  the hub that reaches the app ("composio" or "treg"), and the name of the app there
 *   available    false, with `reason`, when this Loop cannot add it
 */
export function catalogApps(items) {
  const apps = [];
  const byId = new Map();
  const put = (app) => {
    apps.push(app);
    byId.set(app.id, app);
  };
  for (const item of Array.isArray(items) ? items : []) {
    put({
      id: item.id,
      name: item.name,
      description: item.description || '',
      keywords: [...(item.keywords || []), ...(HUB_APP_WORDS[item.id]?.keywords || [])],
      names: namesOf(item.id, item.name, ITEM_NAMES[item.id]),
      kind: item.hubProvider ? 'hub' : item.category === 'memory' ? 'memory' : 'app',
      item,
      hub: null,
      hubApp: null,
      available: item.available !== false,
      ...(item.reason ? { reason: item.reason } : {}),
    });
  }
  const fromHub = (provider, hubApp, name, description) => {
    const id = appIdOf(hubApp);
    const same = byId.get(id);
    if (same) {
      // A verified item has an address of its own. The hub is the second way to the same app.
      if (!same.hub) Object.assign(same, { hub: provider, hubApp });
      return;
    }
    const hubItem = byId.get(provider);
    put({
      id,
      name,
      description: description || '',
      keywords: [...(HUB_APP_WORDS[id]?.keywords || [])],
      names: namesOf(id, name, HUB_APP_WORDS[id]?.names),
      kind: 'app',
      item: null,
      hub: provider,
      hubApp,
      available: hubItem ? hubItem.available : true,
      ...(hubItem?.reason ? { reason: hubItem.reason } : {}),
    });
  };
  for (const app of CURATED_COMPOSIO_APPS) fromHub('composio', app.slug, app.name, app.description);
  for (const pack of TREG_CURATED_PACKS) fromHub('treg', pack.app, pack.name, pack.description);
  return apps;
}

/**
 * The hub that an agent must have to add this app, or ''. An app with no address of its own (or asked for in a hub),
 * or whose own address has no sign-in that Loop can start, comes through its hub.
 */
export function hubNeededFor(app) {
  if (!app?.hub) return '';
  return !app.item || app.viaHub || app.item.ownSignIn === false ? app.hub : '';
}

/**
 * The app that a catalogId means, or null: the id or the name of a row. "composio/<app>" and "treg/<app>" mean the app
 * in that hub (`viaHub`), also when this list does not have it (`unlisted`: only the hub knows if it has the app).
 */
export function findCatalogApp(apps, rawId) {
  const text = String(rawId ?? '').trim().toLowerCase();
  if (!text || text.length > 120) return null;
  const inHub = /^(composio|treg)\s*[/:]\s*(.+)$/.exec(text);
  if (inHub) {
    const [, provider, name] = inHub;
    const known = apps.find((app) => app.hub === provider && (appIdOf(app.hubApp) === appIdOf(name) || app.names.includes(phraseOf(name))));
    // This way always goes through the hub: the address of a verified item does not count.
    if (known) return { ...known, item: null, viaHub: true };
    const slug = normalizeToolkitSlug(name.replace(/\s+/g, ''));
    if (!/^[a-z0-9][a-z0-9_-]{1,63}$/.test(slug)) return null;
    const hubItem = apps.find((app) => app.id === provider);
    return {
      id: `${provider}/${slug}`,
      name: slug.replace(/[_-]+/g, ' ').trim().replace(/\b[a-z]/g, (c) => c.toUpperCase()).slice(0, 60),
      description: '',
      keywords: [],
      names: namesOf(slug, name),
      kind: 'app',
      item: null,
      hub: provider,
      hubApp: slug,
      available: hubItem ? hubItem.available : true,
      ...(hubItem?.reason ? { reason: hubItem.reason } : {}),
      viaHub: true,
      unlisted: true,
    };
  }
  const id = appIdOf(text);
  const phrase = phraseOf(text);
  return apps.find((app) => app.id === text || app.id === id)
    || apps.find((app) => app.names.includes(phrase) || app.names.some((name) => appIdOf(name) === id))
    || null;
}

/* ---------- which app a text means ---------- */

// Words of a question about the Catalog that say nothing about which app it wants.
const ASK_WORDS = new Set(('a about account add adding all an and any app apps application are available can catalog connect connected '
  + 'connecting connection connections could do does for from get give have hook how i in install integrate integration integrations into is it '
  + 'link list loop loops mcp me my need new of on or our please search see server service services set setup show sign something the there '
  + 'this through to tool tools up use using via want we what which with would you your').split(' '));

const singular = (word) => (word.length > 3 && word.endsWith('s') && !word.endsWith('ss') ? word.slice(0, -1) : word);

// The apps that a text names, as whole words, and the words that are left. The longest name first: "Google Calendar"
// is not also "Google". `left` has no words that say nothing about the app.
function readNames(apps, text) {
  let left = ` ${phraseOf(text)} `;
  const phrases = apps.flatMap((app) => app.names.map((phrase) => ({ app, phrase })))
    .sort((a, b) => b.phrase.length - a.phrase.length);
  const named = new Set();
  for (const { app, phrase } of phrases) {
    const at = ` ${phrase} `;
    if (!left.includes(at)) continue;
    named.add(app);
    left = left.split(at).join(' | ');
  }
  const inOrder = apps.filter((app) => named.has(app));
  return {
    // "Gmail through Composio" wants Gmail: the hub is the way to it.
    named: [...inOrder.filter((app) => app.kind !== 'hub'), ...inOrder.filter((app) => app.kind === 'hub')],
    left: left.split(/[^a-z0-9]+/).filter((word) => word && !ASK_WORDS.has(word)),
  };
}

// A text that asks for the list itself: "what apps can I add".
const WANTS_LIST = /\b(?:catalog|apps?|applications?|integrations?|add|connect)\b/i;
// A text that asks for an app: "add Linear to Loop". With more words it is a job: "add a row to Google Sheets".
const WANTS_APP = /\b(?:add|connect|install|integrate|set\s?up|sign\s?in)\b/i;

/**
 * What a text wants of the Catalog: `named` is the apps that it names, a hub last. `add` is true when it asks for them
 * and for nothing else, and `list` when it names none and asks for the list itself.
 */
export function catalogWish(apps, text) {
  const { named, left } = readNames(apps, text);
  const alone = (wanted) => left.length === 0 && wanted.test(String(text || ''));
  return { named, add: named.length > 0 && alone(WANTS_APP), list: named.length === 0 && alone(WANTS_LIST) };
}

function wordScore(app, word) {
  const one = singular(word);
  if (app.names.some((name) => name.split(' ').includes(word)) || app.id === word) return 12;
  if (app.keywords.some((keyword) => singular(keyword) === one)) return 8;
  if (word.length >= 4 && app.id.startsWith(word)) return 6;
  if (phraseOf(app.description).split(' ').some((w) => singular(w) === one)) return 3;
  return 0;
}

/**
 * The apps that fit a question, the best first: { apps, named, browse }. `named` is the apps that the question names.
 * `browse` is true when the question wants no app in particular, so `apps` is the whole list.
 */
export function searchApps(apps, question) {
  const { named, left } = readNames(apps, question);
  if (named.length === 0 && left.length === 0) return { apps, named, browse: true };
  const scored = apps
    .filter((app) => !named.includes(app))
    .map((app) => ({ app, score: left.reduce((sum, word) => sum + wordScore(app, word), 0) }))
    .filter((row) => row.score > 0)
    .sort((a, b) => Number(b.app.available) - Number(a.app.available) || b.score - a.score);
  return { apps: [...named, ...scored.map((row) => row.app)], named, browse: false };
}

/* ---------- which Connections are an app ---------- */

// "Linear (Work)" is an account of Linear.
function bareName(conn) {
  return String(conn?.name || '').replace(/\s*\([^()]*\)\s*$/, '');
}

/** True when a name is a name of the app: "Google Calendar" and "googlecalendar" are. */
export function isNameOfApp(app, name) {
  const id = appIdOf(name);
  return Boolean(id) && (id === app.id || id === appIdOf(app.hubApp) || app.names.some((other) => appIdOf(other) === id));
}

/** The Connections of a list that are an account of an app: by address, by the app in a hub, or by name. */
export function connectionsOfApp(app, connections) {
  return (Array.isArray(connections) ? connections : []).filter((conn) => {
    if (!conn) return false;
    if (app.kind === 'hub') return detectHubParent(conn)?.provider === app.item?.hubProvider;
    if (conn.transport === 'hub') return isNameOfApp(app, conn.hubApp) && (!app.viaHub || conn.hubProvider === app.hub);
    if (app.viaHub) return false;
    return Boolean(app.item && connectionOfCatalogItem(app.item, conn)) || isNameOfApp(app, bareName(conn));
  });
}
