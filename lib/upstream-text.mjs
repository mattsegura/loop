// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The text that an upstream server writes about itself (tool titles and descriptions, schema text, server
// instructions) reaches agents in tools/list, loop__search and loop__inspect. Characters that a person cannot
// see there are a way to hide instructions from the user who reviews them: Unicode tag characters, zero-width
// and bidi controls, ANSI escape sequences and other C0/C1 controls. Loop removes them once, where the metadata
// enters the store (lib/store.mjs normalizeTools), for every source (sync, API import, relay, hub).
// Tool results are data and are never changed here: emoji flags and ZWJ sequences are legitimate there.

// U+E0000-U+E007F tags; U+200B-U+200F zero-width and LRM/RLM; U+202A-U+202E bidi embeddings and overrides;
// U+2060-U+2064 word joiner and invisible operators; U+2066-U+2069 bidi isolates; U+FEFF BOM / zero-width no-break.
const INVISIBLE_RE = /[\u{E0000}-\u{E007F}\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/gu;
// ANSI escapes: CSI (ESC [ ... or the 8-bit CSI U+009B), OSC (ESC ] ... BEL or ESC \), and two-byte ESC sequences.
const ANSI_RE = /(?:\u001B\[|\u009B)[0-?]*[ -/]*[@-~]|(?:\u001B\]|\u009D)[^\u0007\u001B\u009C]*(?:\u0007|\u001B\\|\u009C)?|\u001B[@-Z\\-_]/g;
// C0 controls except tab and newline, DEL, and C1 controls.
const CONTROL_RE = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F]/g;
const ANY_RE = /[\u{E0000}-\u{E007F}\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u0000-\u0008\u000B-\u001F\u007F-\u009F]/u;

/** True when `text` has a character that cleanUpstreamText removes. */
export function hasHiddenCharacters(text) {
  return typeof text === 'string' && ANY_RE.test(text);
}

/** `text` without invisible characters, ANSI sequences and control characters (tab and newline stay). */
export function cleanUpstreamText(text) {
  if (typeof text !== 'string' || !hasHiddenCharacters(text)) return text;
  return text.replace(ANSI_RE, '').replace(INVISIBLE_RE, '').replace(CONTROL_RE, '');
}

// Schema keys whose string values are prose for the reader. Property names, enum values, defaults and patterns
// are part of the contract with the upstream tool and stay as they are.
const SCHEMA_TEXT_KEYS = new Set(['description', 'title', '$comment']);
const MAX_SCHEMA_DEPTH = 64;

/** A copy of a JSON schema (or annotations object) whose description/title text is cleaned. */
export function cleanUpstreamSchema(value, depth = 0) {
  if (depth > MAX_SCHEMA_DEPTH || value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) {
    let changed = false;
    const out = value.map((item) => {
      const next = cleanUpstreamSchema(item, depth + 1);
      if (next !== item) changed = true;
      return next;
    });
    return changed ? out : value;
  }
  let out = null;
  for (const [key, item] of Object.entries(value)) {
    const next = SCHEMA_TEXT_KEYS.has(key) && typeof item === 'string' ? cleanUpstreamText(item) : cleanUpstreamSchema(item, depth + 1);
    if (next !== item) {
      if (!out) out = { ...value };
      out[key] = next;
    }
  }
  return out || value;
}
