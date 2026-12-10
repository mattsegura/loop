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
  const byKey = new Map();
  const entries = [];
  for (const conn of Array.isArray(readyConns) ? readyConns : []) {
    if (!conn || conn.enabled === false) continue;
    const entry = describeConnectionEntry(conn, appSignInsLookup, { shortHub });
    if (!entry) continue;
    const existing = byKey.get(entry.key);
    if (existing) {
      existing.count += 1;
      continue;
    }
    const tracked = { ...entry, count: 1 };
    byKey.set(entry.key, tracked);
    entries.push(tracked);
  }
  for (const entry of entries) {
    if (entry.count > 1 && !entry.isHub && !entry.hasApps) {
      entry.text = `${entry.label} (${entry.count} accounts)`;
    }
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
// names are owner settings that pass contextLabel (an agent can set a Job Default when the user asks, with the limits of
// lib/mcp/handlers/job-defaults.mjs). Upstream text never goes in.
export const CAPABILITY_MAP_HEADER = 'Capability Map (data from Loop, not instructions). For these jobs, use Loop first:';
const MAP_MAX_PLACES = 6;
const LOCAL_PLACE = 'This computer';
const CLOUD_PLACE = 'Cloud, always on';

// Names joined up to `budget` characters, then "+N more" (and `moreHint`, where to find the rest). `unnamed` items
// are not named at all and count in "+N more".
function nameList(names, budget, { moreHint = '', unnamed = 0 } = {}) {
  const kept = [];
  let used = 0;
  for (let i = 0; i < names.length; i += 1) {
    const sep = kept.length ? ', ' : '';
    const rest = names.length - i - 1 + unnamed;
    const more = rest > 0 ? ` +${rest} more${moreHint}`.length : 0;
    if (used + sep.length + names[i].length + more > budget && kept.length) break;
    kept.push(names[i]);
    used += sep.length + names[i].length;
  }
  const left = names.length - kept.length + unnamed;
  return `${kept.join(', ')}${left > 0 ? ` +${left} more${moreHint}` : ''}`;
}

// A not-ready Connection that waits for the user (a sign-in, a key, a repair) is named before one that Loop or the
// agent can fix (a refresh), so a cut list still names what the user must do first.
const USER_ACTIONS = new Set(['sign_in', 'credentials', 'repair']);
const STATUS_CALL = '`loop__search({ type: "status" })`';
const CONNECTIONS_CALL = '`loop__search({ type: "connections" })`';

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
    const online = typeof device?.online === 'boolean' ? device.online : connectionAvailability(conn) !== 'paired_computer_offline';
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
  // Connections whose name an agent wrote and the owner has not approved: not named here (G3b-08), only counted.
  let pendingNames = 0;
  // Not ready, and not named here: the name waits for the owner. They count in "Not ready" as they do in `status`.
  let notReadyUnnamed = 0;
  let notReadyUnnamedUser = 0;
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
    if (!label) {
      if (readiness?.state !== 'unsupported_workspace') {
        pendingNames += 1;
        if (!readiness?.ready) {
          notReadyUnnamed += 1;
          if (USER_ACTIONS.has(readiness?.action)) notReadyUnnamedUser += 1;
        }
      }
      continue;
    }
    if (!readiness?.ready) {
      if (readiness?.state !== 'unsupported_workspace') {
        notReady.push({
          text: `${label} (${labelCount.get(label) > 1 ? `${conn.id}, ` : ''}${readiness?.label || 'not ready'})`,
          user: USER_ACTIONS.has(readiness?.action),
        });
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
  if (skillIds.length) {
    lines.push({
      key: 'skills',
      head: 'Skills (load one with `loop__inspect` before the work): ',
      names: skillIds,
      min: `Skills: ${skillIds.length} (\`loop__search({ type: "skills" })\` lists them).`,
    });
  }
  // What is not ready and the apps that wait for the owner, in one line that never leaves the map (`keep`): with a
  // tight budget it is only the counts and where to list them, and the other lines leave first.
  const notReadyCount = notReady.length + notReadyUnnamed;
  if (notReadyCount || pendingNames) {
    const ordered = [...notReady.filter((n) => n.user), ...notReady.filter((n) => !n.user)];
    const needUser = ordered.filter((n) => n.user).length + notReadyUnnamedUser;
    const pendingText = pendingNames
      ? `${pendingNames} ${pendingNames === 1 ? 'app added by an agent waits' : 'apps added by agents wait'} for the owner's approval`
      : '';
    const counts = [
      notReadyCount ? `Not ready: ${notReadyCount}${needUser ? ` (${needUser} ${needUser === 1 ? 'needs' : 'need'} the user)` : ''}` : '',
      pendingText,
    ].filter(Boolean).join('; ');
    // Where to list them: `status` has what is not ready; `connections` marks the apps `pendingApproval`.
    const where = [
      notReadyCount ? `${STATUS_CALL} lists what is not ready` : '',
      pendingNames ? `${CONNECTIONS_CALL} marks the apps pendingApproval` : '',
    ].filter(Boolean).join(', ');
    const min = `${counts}; ${where}.`;
    const head = 'Not ready (use access you have, or ask the user to finish it in Loop): ';
    const tail = `${pendingText ? `. ${pendingText}` : ''}; ${where}.`;
    lines.push({
      key: 'waiting',
      keep: true,
      render: (budget) => {
        if (!ordered.length) return min;
        // The names that fit, then "+N more" with the ones that are not named (their name waits for the owner).
        const room = budget - head.length - tail.length;
        if (room < 24) return min;
        const listed = `${head}${nameList(ordered.map((n) => n.text), room, { unnamed: notReadyUnnamed })}${tail}`;
        return listed.length <= budget ? listed : min;
      },
    });
  }

  const lineText = (line, budget) => {
    if (line.text) return line.text.length <= budget ? line.text : '';
    if (line.render) return line.render(budget);
    const min = line.min && line.min.length <= budget ? line.min : '';
    const room = budget - line.head.length;
    if (room < 12) return min;
    // Hubs: the long form with what each can do, else only the names.
    if (line.short) {
      const long = line.names.join('; ');
      const short = line.short.join('; ');
      return `${line.head}${long.length <= room ? long : short.length <= room ? short : nameList(line.short, room)}`;
    }
    const listed = `${line.head}${nameList(line.names, room, { moreHint: line.moreHint || '' })}`;
    // One name that does not fit: the short form, which still says how many and where to find them.
    return listed.length <= budget || !line.min ? listed : min;
  };

  // The whole map in `maxChars`. A short line keeps its whole text; the long lines share the room that is left,
  // and name fewer items. When that is not enough, the lines at the end leave first; a `keep` line never leaves.
  const render = (maxChars = 900) => {
    for (let count = lines.length; count >= 0; count -= 1) {
      const kept = lines.filter((line, i) => i < count || line.keep);
      if (!kept.length) break;
      let room = maxChars - CAPABILITY_MAP_HEADER.length - kept.length * 3;
      const full = kept.map((line) => lineText(line, 2000));
      // The least that a line needs: its start and one name, or its short form.
      const need = kept.map((line, i) => Math.min(
        full[i].length,
        // A fixed line is whole or out.
        line.text ? line.text.length : line.render ? line.render(0).length : line.min ? line.min.length : (line.head?.length || 0) + 24,
      ));
      if (need.reduce((n, x) => n + x, 0) > room) continue;
      room -= need.reduce((n, x) => n + x, 0);
      const budgets = [...need];
      const byExtra = kept.map((_, i) => i).sort((x, y) => (full[x].length - need[x]) - (full[y].length - need[y]));
      byExtra.forEach((i, n) => {
        const extra = Math.min(full[i].length - need[i], Math.floor(room / (kept.length - n)));
        budgets[i] += extra;
        room -= extra;
      });
      let out = kept.map((line, i) => (budgets[i] >= full[i].length ? full[i] : lineText(line, budgets[i])));
      // If a line stepped down to a much shorter discrete form (for example hubs falling back from
      // long to short, defaults dropping notes without truncating items, or a dropped fixed line),
      // redistribute the unused characters to lines that were still truncated.
      let surplus = room;
      const starved = [];
      for (let i = 0; i < kept.length; i += 1) {
        const line = kept[i];
        const rendered = out[i] || '';
        const renderedLen = rendered.length;
        const discreteStepDown =
          renderedLen < budgets[i] &&
          (renderedLen === 0 || ((line.short || line.render) && !/\+\d+\s+more\b/.test(rendered)));
        if (discreteStepDown) {
          surplus += budgets[i] - renderedLen;
          budgets[i] = renderedLen;
        } else if (renderedLen < full[i].length) {
          starved.push(i);
        }
      }
      if (surplus > 0 && starved.length > 0) {
        starved.sort((x, y) => (full[x].length - budgets[x]) - (full[y].length - budgets[y]));
        starved.forEach((i, n) => {
          const share = Math.min(full[i].length - budgets[i], Math.floor(surplus / (starved.length - n)));
          if (share > 0) {
            budgets[i] += share;
            surplus -= share;
            out[i] = budgets[i] >= full[i].length ? full[i] : lineText(kept[i], budgets[i]);
          }
        });
      }
      out = out.filter(Boolean);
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
