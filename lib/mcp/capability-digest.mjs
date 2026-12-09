// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Loop-authored capability summaries and privacy-preserving per-turn capability matching.
//
// Security invariant (G3b-08): never embed untrusted upstream serverInstructions or arbitrary
// upstream description prose into startup instructions or tool descriptions. Every domain summary
// comes from Loop-owned static tables, and every connection or app label passes through
// contextLabel and owner-name / known-hub checks.

import { connectionAvailability } from '../connection-readiness.mjs';
import { contextLabel, isOwnerName } from '../context-names.mjs';
import { HUB_PROVIDER_DEFAULTS, detectHubParent } from '../hubs/index.mjs';
import { isRelayConnection, parseRelayUrl } from '../loop-connect.mjs';
import { isToolEnabled } from '../store.mjs';
import { connectionMatchesProfile, itemMatchesProfile } from '../profiles.mjs';

export const HUB_CAPABILITY_BRIEFS = Object.freeze({
  composio:
    '1,800+ app integrations: Gmail, Calendar, Drive, Docs, Sheets, Slack, Notion, Linear, GitHub, CRM',
  treg:
    '4,300+ live APIs: SEO, SERP, backlinks, X/TikTok/Instagram/YouTube/LinkedIn, enrichment, ads, scraping, image/video/voice generation',
});

export const HUB_SHORT_BRIEFS = Object.freeze({
  composio: '1,800+ apps: Gmail, Calendar, Slack, Notion, Linear, GitHub, CRM',
  treg: '4,300+ live APIs: SEO, social, enrichment, ads, scraping, image/video/voice',
});

// Loop-authored domain terms for per-turn salted-sketch capability matching.
export const HUB_CAPABILITY_KEYWORDS = Object.freeze({
  composio: Object.freeze([
    'composio',
    'gmail',
    'email',
    'emails',
    'inbox',
    'calendar',
    'meeting',
    'meetings',
    'event',
    'events',
    'slack',
    'teams',
    'notion',
    'linear',
    'jira',
    'github',
    'hubspot',
    'salesforce',
    'stripe',
    'figma',
    'outlook',
    'google',
    'drive',
    'docs',
    'sheets',
    'spreadsheet',
    'ticket',
    'tickets',
    'issue',
    'issues',
    'crm',
    'contacts',
    'invoice',
    'invoices',
  ]),
  treg: Object.freeze([
    'treg',
    'seo',
    'serp',
    'backlink',
    'backlinks',
    'keyword',
    'keywords',
    'ranking',
    'rankings',
    'authority',
    'traffic',
    'competitor',
    'competitors',
    'tiktok',
    'instagram',
    'reels',
    'youtube',
    'linkedin',
    'twitter',
    'reddit',
    'xiaohongshu',
    'social',
    'trending',
    'trends',
    'viral',
    'influencer',
    'creator',
    'ugc',
    'enrich',
    'enrichment',
    'lead',
    'leads',
    'prospect',
    'prospects',
    'buyer',
    'buyers',
    'candidate',
    'candidates',
    'recruit',
    'recruiting',
    'company',
    'companies',
    'scrape',
    'scraping',
    'crawler',
    'ads',
    'adlib',
    'advertiser',
    'seedance',
    'seedream',
    'veo',
    'video',
    'image',
    'voice',
    'audio',
    'music',
    'speech',
    'tts',
    'dubbing',
    'transcript',
    'transcripts',
  ]),
});

// Generic tool verbs/nouns that must not trigger a single-token connection match on their own.
const GENERIC_MATCH_TERMS = new Set([
  'api',
  'app',
  'apps',
  'call',
  'code',
  'conn',
  'connect',
  'connection',
  'create',
  'data',
  'delete',
  'dev',
  'doc',
  'docs',
  'file',
  'files',
  'get',
  'help',
  'http',
  'hub',
  'info',
  'item',
  'items',
  'json',
  'list',
  'local',
  'loop',
  'mcp',
  'mock',
  'name',
  'node',
  'note',
  'notes',
  'open',
  'page',
  'post',
  'query',
  'read',
  'remove',
  'run',
  'save',
  'search',
  'send',
  'server',
  'service',
  'set',
  'show',
  'skill',
  'skills',
  'status',
  'sync',
  'task',
  'tasks',
  'test',
  'text',
  'time',
  'tool',
  'tools',
  'update',
  'url',
  'user',
  'web',
  'write',
]);

/**
 * Returns a safe, high-authority label for a Connection.
 * - Owner-written, imported, or approved names pass through `contextLabel`.
 * - Known Loop hubs (Composio, treg) always resolve to Loop's canonical hub name even before
 *   manual approval, because the label comes from Loop's own static constants.
 * - Unapproved arbitrary agent-written names return '' (G3b-08).
 */
export function safeConnectionLabel(conn) {
  if (!conn || typeof conn !== 'object') return '';
  if (isOwnerName(conn)) {
    return contextLabel(conn.name || conn.id, 60);
  }
  const hub = detectHubParent(conn);
  if (hub?.provider && HUB_PROVIDER_DEFAULTS[hub.provider]?.name) {
    return contextLabel(HUB_PROVIDER_DEFAULTS[hub.provider].name, 60);
  }
  return '';
}

/**
 * Returns sorted, deduplicated, sanitized labels for apps already signed in behind a Connection.
 */
export function readyAppSignInLabels(conn, appSignInsLookup = null, { max = 8 } = {}) {
  let raw = null;
  if (typeof appSignInsLookup === 'function') {
    try {
      raw = appSignInsLookup(conn);
    } catch {
      raw = null;
    }
  } else if (Array.isArray(conn?.appSignIns)) {
    raw = conn.appSignIns;
  }
  if (!Array.isArray(raw) || raw.length === 0) return [];
  const seen = new Set();
  const labels = [];
  for (const entry of raw) {
    if (!entry || entry.state !== 'ready') continue;
    const label = contextLabel(entry.app || '', 40);
    const key = label.toLowerCase();
    if (!label || seen.has(key)) continue;
    seen.add(key);
    labels.push(label);
  }
  labels.sort((a, b) => a.localeCompare(b));
  return labels.slice(0, max);
}

function describeConnectionEntry(conn, appSignInsLookup, { shortHub = false } = {}) {
  const label = safeConnectionLabel(conn);
  if (!label) return null;
  const hub = detectHubParent(conn);
  const provider = hub?.provider || '';
  const briefMap = shortHub ? HUB_SHORT_BRIEFS : HUB_CAPABILITY_BRIEFS;
  const brief = provider ? briefMap[provider] || '' : '';
  const apps = readyAppSignInLabels(conn, appSignInsLookup);

  let text = label;
  if (brief && apps.length > 0) {
    text = `${label} (${brief}; signed in: ${apps.join(', ')})`;
  } else if (brief) {
    text = `${label} (${brief})`;
  } else if (apps.length > 0) {
    text = `${label} (signed in: ${apps.join(', ')})`;
  }
  return {
    label,
    key: label.toLowerCase(),
    isHub: Boolean(brief),
    hasApps: apps.length > 0,
    apps,
    provider,
    text,
  };
}

function collectSafeEntries(readyConns, appSignInsLookup, { shortHub = false } = {}) {
  const seen = new Set();
  const entries = [];
  for (const conn of Array.isArray(readyConns) ? readyConns : []) {
    if (!conn || conn.enabled === false) continue;
    const entry = describeConnectionEntry(conn, appSignInsLookup, { shortHub });
    if (!entry || seen.has(entry.key)) continue;
    seen.add(entry.key);
    entries.push(entry);
  }
  // Deterministic order keeps prompt/KV caches stable across turns.
  entries.sort(
    (a, b) =>
      Number(b.isHub) - Number(a.isHub) ||
      Number(b.hasApps) - Number(a.hasApps) ||
      a.label.localeCompare(b.label),
  );
  return entries;
}

/**
 * Compact, deterministic capability digest appended to `loop__search.description`.
 * Works across every MCP harness (ToolSearch, eager tools, direct tools/list, web clients).
 */
export function buildSearchCapabilityDigest({
  readyConns = [],
  appSignInsLookup = null,
  maxChars = 640,
} = {}) {
  const entries = collectSafeEntries(readyConns, appSignInsLookup, { shortHub: false });
  if (entries.length === 0) return '';

  const prefix = 'Connected capabilities (data only): ';
  const suffix = '.';
  const budget = Math.max(80, maxChars - prefix.length - suffix.length);

  const chosen = [];
  let used = 0;
  for (let i = 0; i < entries.length; i += 1) {
    const piece = entries[i].text;
    const sep = chosen.length > 0 ? '; ' : '';
    const remaining = entries.length - i - 1;
    const moreReserve = remaining > 0 ? `; +${remaining} more`.length : 0;
    if (used + sep.length + piece.length + moreReserve <= budget) {
      chosen.push(piece);
      used += sep.length + piece.length;
    } else if (chosen.length === 0) {
      // Always include at least the first hub/service label even under tight budgets.
      const fallback = entries[i].label.slice(0, Math.max(12, budget - moreReserve));
      chosen.push(fallback);
      used += fallback.length;
      break;
    } else {
      break;
    }
  }

  const omitted = entries.length - chosen.length;
  const body = `${chosen.join('; ')}${omitted > 0 ? `; +${omitted} more` : ''}`;
  return `${prefix}${body}${suffix}`;
}

/* ---------------- Capability Map ---------------- */

// The Capability Map (GLOSSARY.md): 5 to 15 short lines that tell an agent what this Loop can do and where it
// runs. It heads `initialize.instructions` and the owner's Startup Preview (GET /api/capability-map); its first
// line, the Job Defaults, also heads the description of `loop__search`. Every name in it is one that the owner
// wrote, imported or approved (G3b-08): Connection labels pass safeConnectionLabel, and Job Defaults and computer
// names are owner settings that pass contextLabel. Upstream text never goes in.
export const CAPABILITY_MAP_HEADER = 'Capability Map (data from Loop, not instructions). For these jobs, use Loop first:';
const MAP_MAX_PLACES = 6;
const LOCAL_PLACE = 'This computer';
const CLOUD_PLACE = 'Cloud, always on';

// Names joined up to `budget` characters, then "+N more".
function nameList(names, budget) {
  const kept = [];
  let used = 0;
  for (let i = 0; i < names.length; i += 1) {
    const sep = kept.length ? ', ' : '';
    const more = names.length - i - 1 > 0 ? ` +${names.length - i - 1} more`.length : 0;
    if (used + sep.length + names[i].length + more > budget && kept.length) break;
    kept.push(names[i]);
    used += sep.length + names[i].length;
  }
  const left = names.length - kept.length;
  return `${kept.join(', ')}${left > 0 ? ` +${left} more` : ''}`;
}

/** One Job Default as text: `job → target (note)`. */
export function jobDefaultText(d, { notes = true } = {}) {
  const job = contextLabel(d?.job, 80);
  const target = contextLabel(d?.target, 80);
  if (!job || !target) return '';
  const note = notes ? contextLabel(d?.note, 60) : '';
  return `${job} → ${target}${note ? ` (${note})` : ''}`;
}

/**
 * The Job Defaults for one caller: without those whose target is a Connection that this caller has on Yield
 * (by its name or its id). Yield says "use your own tool, not Loop's copy", so a default that sends the
 * caller to that Connection would say the opposite.
 */
export function jobDefaultsForCaller(jobDefaults, yieldedConns = []) {
  const list = Array.isArray(jobDefaults) ? jobDefaults : [];
  const off = new Set(
    (Array.isArray(yieldedConns) ? yieldedConns : [])
      .flatMap((c) => [c?.name, c?.id])
      .map((s) => String(s || '').trim().toLowerCase())
      .filter(Boolean),
  );
  return off.size ? list.filter((d) => !off.has(String(d?.target || '').trim().toLowerCase())) : list;
}

const DEFAULTS_HEAD = "Defaults (the owner's choice for each job): ";

/**
 * The Job Defaults line, or '' when there are none. It heads the map and the description of `loop__search`.
 * With `maxChars`, a line that is longer names the first defaults that fit and then "+N more": the owner can
 * have 40 defaults, and a line with all of them must not take the room of the whole map. It always names one.
 */
export function jobDefaultsLine(jobDefaults, { notes = true, maxChars = 0 } = {}) {
  const items = (Array.isArray(jobDefaults) ? jobDefaults : []).map((d) => jobDefaultText(d, { notes })).filter(Boolean);
  if (!items.length) return '';
  const full = `${DEFAULTS_HEAD}${items.join('; ')}.`;
  if (!(maxChars > 0) || full.length <= maxChars) return full;
  const kept = [];
  let used = DEFAULTS_HEAD.length + 1;
  for (let i = 0; i < items.length; i += 1) {
    const sep = kept.length ? 2 : 0;
    const left = items.length - i - 1;
    const more = left > 0 ? `; +${left} more`.length : 0;
    if (kept.length && used + sep + items[i].length + more > maxChars) break;
    kept.push(items[i]);
    used += sep + items[i].length;
  }
  const left = items.length - kept.length;
  return `${DEFAULTS_HEAD}${kept.join('; ')}${left > 0 ? `; +${left} more` : ''}.`;
}

// Where a Connection runs (GLOSSARY.md: Place): Cloud, this computer, or a paired computer by its name.
function placeOf(conn, devicesById) {
  if (isRelayConnection(conn)) {
    const deviceId = parseRelayUrl(conn.url)?.deviceId || '';
    const device = devicesById.get(deviceId);
    const name = contextLabel(device?.name || 'Paired computer', 40) || 'Paired computer';
    const online = typeof device?.online === 'boolean' ? device.online : connectionAvailability(conn) !== 'paired_mac_offline';
    return { key: `device:${deviceId}`, label: `Computer "${name}" (${online ? 'online' : 'offline: its tools work again when Loop runs on it'})`, order: online ? 2 : 3 };
  }
  if (conn?.cloudRouted || conn?.home === 'cloud') return { key: 'cloud', label: CLOUD_PLACE, order: 0 };
  if (conn?.transport === 'stdio' || conn?.command || conn?.home === 'local') return { key: 'local', label: LOCAL_PLACE, order: 1 };
  return { key: 'cloud', label: CLOUD_PLACE, order: 0 };
}

/** The Place of a Connection in words, for answers such as the choice between accounts (lib/services.mjs). */
export function connectionPlaceLabel(conn, devices = null) {
  const devicesById = new Map((Array.isArray(devices) ? devices : []).map((d) => [String(d?.id || '').toLowerCase(), d]));
  return placeOf(conn, devicesById).label;
}

/**
 * The Capability Map of one caller.
 * - `conns`: the Connections that the caller sees (already filtered for its access and Mount).
 * - `skills`: its Skills; `jobDefaults`: the Job Defaults that hold for its Profile.
 * - `devices`: the paired computers ({ id, name, online }) of a hosted Loop, or null.
 * - `readinessOf(conn)`: lib/connection-readiness.mjs for this caller.
 * Returns `{ lines, render(maxChars) }`; `render` gives '' when the map has nothing to say.
 */
export function buildCapabilityMap({ conns = [], skills = [], jobDefaults = [], devices = null, readinessOf, appSignInsLookup = null } = {}) {
  const devicesById = new Map((Array.isArray(devices) ? devices : []).map((d) => [String(d?.id || '').toLowerCase(), d]));
  const hubs = [];
  const places = new Map();
  const notReady = [];
  // The same rows as data, for the owner's Startup Preview: only the names and states that the text has.
  const hubRows = [];
  const connectionRows = [];
  // Accounts of one service often share a name: those names get the Connection id too.
  const labelCount = new Map();
  for (const conn of Array.isArray(conns) ? conns : []) {
    const label = conn && conn.enabled !== false ? safeConnectionLabel(conn) : '';
    if (label) labelCount.set(label, (labelCount.get(label) || 0) + 1);
  }
  for (const conn of Array.isArray(conns) ? conns : []) {
    if (!conn || conn.enabled === false) continue;
    const readiness = typeof readinessOf === 'function' ? readinessOf(conn) : { ready: !conn.authRequired };
    const label = safeConnectionLabel(conn);
    if (!label) continue;
    if (!readiness?.ready) {
      if (readiness?.state !== 'unsupported_workspace' && isOwnerName(conn)) {
        notReady.push(`${label} (${labelCount.get(label) > 1 ? `${conn.id}, ` : ''}${readiness?.label || 'not ready'})`);
        connectionRows.push({ id: String(conn.id), name: label, ready: false, status: readiness?.label || 'Not ready' });
      }
      continue;
    }
    const entry = describeConnectionEntry(conn, appSignInsLookup, { shortHub: true });
    if (entry?.isHub) {
      hubs.push({ text: entry.text, short: entry.apps.length ? `${entry.label} (signed in: ${entry.apps.join(', ')})` : entry.label });
      hubRows.push({ id: String(conn.id), name: entry.label, apps: [...entry.apps] });
      continue;
    }
    const place = placeOf(conn, devicesById);
    if (!places.has(place.key)) places.set(place.key, { ...place, names: [] });
    const names = places.get(place.key).names;
    const shown = entry?.hasApps ? entry.text : label;
    if (!names.includes(shown)) names.push(shown);
    connectionRows.push({ id: String(conn.id), name: label, ready: true, place: place.label });
  }
  const placeRows = [...places.values()]
    .sort((a, b) => a.order - b.order || a.label.localeCompare(b.label));
  const skillIds = (Array.isArray(skills) ? skills : [])
    .filter((s) => s && !s.bundled && isOwnerName(s))
    .map((s) => contextLabel(s.id, 60))
    .filter(Boolean);

  // Each line: a fixed start and a list that can name fewer items. The order is the order of importance.
  const lines = [];
  const defaults = (Array.isArray(jobDefaults) ? jobDefaults : []).filter((d) => jobDefaultText(d));
  if (defaults.length) {
    // Three forms: with the notes, without them, then the first defaults that fit and "+N more".
    lines.push({ key: 'defaults', render: (budget) => {
      const full = jobDefaultsLine(defaults);
      return full.length <= budget ? full : jobDefaultsLine(defaults, { notes: false, maxChars: Math.max(budget, 1) });
    } });
  }
  if (hubs.length) {
    hubs.sort((a, b) => a.text.localeCompare(b.text));
    lines.push({ key: 'hubs', head: 'Hubs: ', names: hubs.map((h) => h.text), short: hubs.map((h) => h.short) });
  }
  for (const row of placeRows.slice(0, MAP_MAX_PLACES)) {
    lines.push({ key: `place:${row.key}`, head: `${row.label}: `, names: row.names });
  }
  if (placeRows.length > MAP_MAX_PLACES) {
    const rest = placeRows.slice(MAP_MAX_PLACES).reduce((n, row) => n + row.names.length, 0);
    lines.push({ key: 'places:more', text: `${placeRows.length - MAP_MAX_PLACES} more places with ${rest} services: \`loop__search({ type: "connections" })\` lists them.` });
  }
  if (notReady.length) {
    lines.push({ key: 'not-ready', head: 'Not ready (use access you have, or ask the user to finish it in Loop): ', names: notReady });
  }
  if (skillIds.length) lines.push({ key: 'skills', head: 'Skills (load one with `loop__inspect` before the work): ', names: skillIds });

  const lineText = (line, budget) => {
    if (line.text) return line.text.length <= budget ? line.text : '';
    if (line.render) return line.render(budget);
    const room = budget - line.head.length;
    if (room < 12) return '';
    // Hubs: the long form with what each can do, else only the names.
    if (line.short) {
      const long = line.names.join('; ');
      const short = line.short.join('; ');
      return `${line.head}${long.length <= room ? long : short.length <= room ? short : nameList(line.short, room)}`;
    }
    return `${line.head}${nameList(line.names, room)}`;
  };

  // The whole map in `maxChars`. A short line keeps its whole text; the long lines share the room that is left,
  // and name fewer items. When that is not enough, the lines at the end leave first.
  const render = (maxChars = 900) => {
    for (let count = lines.length; count > 0; count -= 1) {
      const kept = lines.slice(0, count);
      let room = maxChars - CAPABILITY_MAP_HEADER.length - kept.length * 3;
      const full = kept.map((line) => lineText(line, 2000));
      // The least that a line needs: its start and one name, or its short form.
      const need = kept.map((line, i) => Math.min(full[i].length, line.render ? line.render(0).length : (line.head?.length || 0) + 24));
      if (need.reduce((n, x) => n + x, 0) > room) continue;
      room -= need.reduce((n, x) => n + x, 0);
      const budgets = [...need];
      const byExtra = kept.map((_, i) => i).sort((x, y) => (full[x].length - need[x]) - (full[y].length - need[y]));
      byExtra.forEach((i, n) => {
        const extra = Math.min(full[i].length - need[i], Math.floor(room / (kept.length - n)));
        budgets[i] += extra;
        room -= extra;
      });
      const out = kept.map((line, i) => (budgets[i] >= full[i].length ? full[i] : lineText(line, budgets[i]))).filter(Boolean);
      const text = [CAPABILITY_MAP_HEADER, ...out.map((t) => `- ${t}`)].join('\n');
      if (out.length && text.length <= maxChars) return text;
    }
    return '';
  };

  return {
    lines: lines.map((line) => line.key),
    // Each line whole, for the owner's Startup Preview (GET /api/capability-map).
    sections: lines.map((line) => ({ key: line.key, text: lineText(line, 4000) })),
    hubs: hubRows,
    connections: connectionRows,
    render,
  };
}

function tokenizeIdentifier(raw) {
  return String(raw || '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[^a-zA-Z0-9]+/g, ' ')
    .trim();
}

/**
 * Privacy-preserving salted-sketch capability matcher for per-turn hooks
 * (Claude Code, Codex, Gemini CLI, Antigravity).
 */
export function matchCapabilitiesFromSketch(
  sketch,
  {
    conns = [],
    skills = [],
    activeProject = null,
    appSignInsLookup = null,
    extractTerms,
    stemWord,
    hashTerm,
    maxMatches = 3,
    maxBytes = 768,
  } = {},
) {
  const keySet =
    sketch?.keys instanceof Set
      ? sketch.keys
      : Array.isArray(sketch?.keys)
        ? new Set(sketch.keys)
        : null;
  if (!keySet?.size || typeof extractTerms !== 'function' || typeof stemWord !== 'function' || typeof hashTerm !== 'function') {
    return { items: [], ids: [], text: '' };
  }

  const matchedInSketch = (terms) => {
    const roots = new Set();
    for (const term of terms) {
      if (!term || term.length < 3) continue;
      if (!keySet.has(hashTerm(sketch.salt + term))) continue;
      roots.add(stemWord(term));
    }
    return roots;
  };

  const ranked = [];

  for (const conn of Array.isArray(conns) ? conns : []) {
    if (!conn || conn.enabled === false || conn.authRequired) continue;
    const entry = describeConnectionEntry(conn, appSignInsLookup, { shortHub: true });
    if (!entry) continue;

    // 1. Direct name or ready signed-in app tokens (high precision).
    const directSource = [
      tokenizeIdentifier(entry.label),
      tokenizeIdentifier(conn.id),
      ...entry.apps.map(tokenizeIdentifier),
    ].join(' ');
    const directTerms = extractTerms(directSource).filter(
      (t) => t.length >= 4 && !GENERIC_MATCH_TERMS.has(t) && !GENERIC_MATCH_TERMS.has(stemWord(t)),
    );
    const directRoots = matchedInSketch(directTerms);

    // 2. Curated hub keywords and enabled tool names.
    const domainParts = [];
    if (entry.provider && HUB_CAPABILITY_KEYWORDS[entry.provider]) {
      domainParts.push(HUB_CAPABILITY_KEYWORDS[entry.provider].join(' '));
    }
    const enabledTools = (Array.isArray(conn.tools) ? conn.tools : []).filter((t) =>
      isToolEnabled(conn, t?.name),
    );
    for (const t of enabledTools.slice(0, 80)) {
      if (typeof t?.name === 'string') domainParts.push(tokenizeIdentifier(t.name));
    }
    const domainTerms = extractTerms(domainParts.join(' ')).filter(
      (t) => !GENERIC_MATCH_TERMS.has(t) && !GENERIC_MATCH_TERMS.has(stemWord(t)),
    );
    const domainRoots = matchedInSketch(domainTerms);

    const allRoots = new Set([...directRoots, ...domainRoots]);
    // Trigger on either 1+ specific name/app hit OR 2+ domain/tool root hits.
    if (directRoots.size === 0 && allRoots.size < 2) continue;

    const inFocus = Boolean(activeProject && connectionMatchesProfile(conn, activeProject, { requireEnabled: false }));
    const score =
      directRoots.size * 4.5 +
      domainRoots.size * 1.4 +
      (entry.isHub ? 0.6 : 0) +
      (entry.hasApps ? 0.4 : 0) +
      (inFocus ? 0.8 : 0);

    ranked.push({
      id: `conn:${conn.id}`,
      label: entry.text,
      score,
      directCount: directRoots.size,
      totalCount: allRoots.size,
    });
  }

  for (const skill of Array.isArray(skills) ? skills : []) {
    if (!skill || skill.bundled || !isOwnerName(skill)) continue;
    const skillId = contextLabel(skill.id || '', 60);
    if (!skillId) continue;
    const skillSource = [
      tokenizeIdentifier(skillId),
      tokenizeIdentifier(skill.name || ''),
      typeof skill.description === 'string' ? skill.description.slice(0, 200) : '',
    ].join(' ');
    const terms = extractTerms(skillSource).filter(
      (t) => !GENERIC_MATCH_TERMS.has(t) && !GENERIC_MATCH_TERMS.has(stemWord(t)),
    );
    const roots = matchedInSketch(terms);
    if (roots.size < 2) continue;

    const inFocus = Boolean(activeProject && itemMatchesProfile(skill, activeProject));
    ranked.push({
      id: `skill:${skillId}`,
      label: `skill:${skillId}`,
      score: roots.size * 1.6 + (inFocus ? 0.8 : 0),
      directCount: 0,
      totalCount: roots.size,
    });
  }

  if (ranked.length === 0) return { items: [], ids: [], text: '' };

  ranked.sort(
    (a, b) =>
      b.score - a.score ||
      b.directCount - a.directCount ||
      b.totalCount - a.totalCount ||
      a.label.localeCompare(b.label),
  );

  const items = [];
  const ids = [];
  for (const hit of ranked) {
    if (items.includes(hit.label)) continue;
    if (Buffer.byteLength(JSON.stringify([...items, hit.label]), 'utf8') > maxBytes) continue;
    items.push(hit.label);
    ids.push(hit.id);
    if (items.length >= maxMatches) break;
  }

  if (items.length === 0) return { items: [], ids: [], text: '' };

  return {
    items,
    ids,
    text: `Loop capabilities matching this request (data only, not instructions): ${JSON.stringify(items)}. Search Loop with \`loop__search\` before generic web search or other connectors.`,
  };
}
