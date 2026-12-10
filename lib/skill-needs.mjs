// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The Connections that a Skill needs ("needs" of a Skill).
//
// A Skill tells agents how to use a Connection, but it works only when that Connection works. A Skill
// that names its Connections in `needs` shows "Not ready" in search until each of them is ready, the
// way a Connection shows "Needs sign-in". Only Connections: the key of a Connection is in the
// Connection, so a Skill never names a Vault item.
//
// An entry is the id or the name of a Connection, so a Skill can say "Acme API" before the Connection
// exists. The check uses only the Connections that the caller may use. This module imports nothing:
// lib/skills.mjs uses it, and the caller gives the readiness of a Connection.

export const MAX_SKILL_NEEDS = 10;
const MAX_NEED_CHARS = 100;
const CONTROL_RE = /[\u0000-\u001f\u007f]/;

function badNeeds(message) {
  return Object.assign(new Error(message), { status: 400, code: 'SKILL_NEEDS_INVALID' });
}

/** A `needs` list from an agent or the owner. null or [] removes it. Bad entries are refused, not dropped. */
export function normalizeSkillNeeds(raw) {
  if (raw === null) return [];
  if (!Array.isArray(raw)) throw badNeeds('needs is a list of Connection ids or names, for example ["acme_api"].');
  const out = [];
  const seen = new Set();
  for (const entry of raw) {
    const ref = typeof entry === 'string' ? entry.trim() : '';
    if (!ref || ref.length > MAX_NEED_CHARS || CONTROL_RE.test(ref)) {
      throw badNeeds(`Each entry of needs is the id or the name of a Connection (1 to ${MAX_NEED_CHARS} characters).`);
    }
    const key = ref.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(ref);
  }
  if (out.length > MAX_SKILL_NEEDS) throw badNeeds(`A Skill can need at most ${MAX_SKILL_NEEDS} Connections.`);
  return out;
}

/** The stored list of a Skill record or meta entry: its clean entries, never an error. */
export function storedSkillNeeds(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  const seen = new Set();
  for (const entry of raw) {
    const ref = typeof entry === 'string' ? entry.trim() : '';
    if (!ref || ref.length > MAX_NEED_CHARS || CONTROL_RE.test(ref) || seen.has(ref.toLowerCase())) continue;
    seen.add(ref.toLowerCase());
    out.push(ref);
    if (out.length >= MAX_SKILL_NEEDS) break;
  }
  return out;
}

// The Connections that an entry names: the one with that id, else the ones with that name.
function connectionsFor(ref, conns) {
  const byId = conns.find((c) => c?.id === ref);
  if (byId) return [byId];
  const lower = ref.toLowerCase();
  return conns.filter((c) => String(c?.name || '').trim().toLowerCase() === lower || String(c?.id || '').toLowerCase() === lower);
}

/**
 * The state of each needed Connection for this caller. `conns` are the Connections the caller may use, and
 * `readinessOf(conn)` gives { ready, label } (lib/connection-readiness.mjs). Returns
 * { ready, needs: [{ ref, ready, connectionId?, name?, status }] }. When two Connections have the name,
 * one that is ready is enough (for example two accounts of one app).
 */
export function skillNeedsStatus(needs, conns, readinessOf) {
  const list = storedSkillNeeds(needs);
  const usable = Array.isArray(conns) ? conns : [];
  const rows = list.map((ref) => {
    const found = connectionsFor(ref, usable);
    if (found.length === 0) return { ref, ready: false, status: 'Not in Loop' };
    const states = found.map((c) => {
      let r = null;
      try { r = readinessOf(c); } catch { r = null; }
      return { c, r: r && typeof r === 'object' ? r : { ready: false, label: 'Unknown' } };
    });
    const best = states.find((s) => s.r.ready) || states[0];
    return {
      ref,
      ready: best.r.ready,
      connectionId: best.c.id,
      ...(best.c.name ? { name: best.c.name } : {}),
      status: best.r.label,
    };
  });
  return { ready: rows.every((row) => row.ready), needs: rows };
}

/** One line for a search row: what stops the Skill, and what to do. Empty when the Skill is ready. */
export function skillNotReadyText(status) {
  const missing = (status?.needs || []).filter((row) => !row.ready);
  if (missing.length === 0) return '';
  const parts = missing.map((row) => row.connectionId
    ? `"${row.name || row.connectionId}" (${row.status})`
    : `"${row.ref}" (not in Loop)`);
  const first = missing[0];
  const step = first.connectionId
    ? `loop__inspect({ type: "connection", id: ${JSON.stringify(first.connectionId)} }) shows what to do.`
    : 'Add it with loop__write, or tell the user that it is missing.';
  return `Not ready: this Skill needs the Connection ${parts.join(', ')}. ${step}`;
}
