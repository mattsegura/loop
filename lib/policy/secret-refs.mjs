// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Agents refer to Vault secrets by name as {{vault:KEY}} inside tool arguments.
// Loop swaps in the real value just before calling the upstream tool and masks
// any copy of it in what comes back, so agents never see secret values.

import { createHash } from 'node:crypto';

import { normalizeEncodedVaultRefs } from '../base/api-common.mjs';

export const VAULT_KEY_PATTERN = /^[A-Za-z0-9_.-]{1,100}$/;
export const PLACEHOLDER_RE = /\{\{vault:([A-Za-z0-9_.-]{1,100})\}\}/g;
// In the arguments of a tool, {{vault:KEY:code}} is the one-time code of a login (lib/policy/one-time-code.mjs). For each
// check it is a reference to KEY, as the password is.
const ARGUMENT_REF_RE = /\{\{vault:([A-Za-z0-9_.-]{1,100})(:code)?\}\}/g;
const MIXED_ENCODED_PLACEHOLDER_RE =
  /(?:%7[Bb]|\{)(?:%7[Bb]|\{)vault(?:%3[Aa]|:)([A-Za-z0-9_.-]{1,100})(?:%7[Dd]|\})(?:%7[Dd]|\})/g;
export const MASK = '••••';

export function isInternalVaultKey(key) {
  return typeof key === 'string' && key.startsWith('__');
}

function isPlainObject(value) {
  if (!value || typeof value !== 'object') return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function setOwnProp(obj, key, val) {
  if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
    Object.defineProperty(obj, key, {
      value: val,
      enumerable: true,
      writable: true,
      configurable: true,
    });
    return;
  }
  obj[key] = val;
}

export function findSecretRefs(value) {
  return findRefs(value, () => true);
}

/** The logins whose one-time code a tool call sends. */
export function findCodeRefs(value) {
  return findRefs(value, (m) => Boolean(m[2]));
}

function findRefs(value, counts) {
  const keys = new Set();
  const seen = new WeakSet();
  const scanString = (str) => {
    if (!str.includes('{{vault:')) return;
    for (const m of str.matchAll(ARGUMENT_REF_RE)) {
      if (counts(m)) keys.add(m[1]);
    }
  };
  const visit = (node) => {
    if (typeof node === 'string') {
      scanString(node);
      return;
    }
    if (!node || typeof node !== 'object') return;
    if (seen.has(node)) return;
    seen.add(node);

    if (Array.isArray(node)) {
      for (const item of node) visit(item);
      return;
    }
    if (node instanceof Error) {
      if (typeof node.message === 'string') scanString(node.message);
    }
    for (const [k, v] of Object.entries(node)) {
      scanString(k);
      visit(v);
    }
  };

  visit(value);
  return [...keys];
}

export function hasInternalSecretRefs(value) {
  return findSecretRefs(value).some(isInternalVaultKey);
}

const MALFORMED_PLACEHOLDER_RE = /\{\{?\s*vault\s*:[^}\n]{0,120}\}?\}/gi;

export function findMalformedSecretRefs(value) {
  const bad = new Set();
  const seen = new WeakSet();
  const scanString = (str) => {
    if (!/vault\s*:/i.test(str)) return;
    // {{vault:KEY:code}} (the one-time code of a login) is a correct reference in the arguments of a tool.
    const valid = new RegExp(`^${ARGUMENT_REF_RE.source}$`);
    for (const m of str.matchAll(new RegExp(MALFORMED_PLACEHOLDER_RE.source, 'gi'))) {
      const token = m[0];
      if (!valid.test(token)) bad.add(token.slice(0, 80));
    }
  };
  const visit = (node) => {
    if (typeof node === 'string') {
      scanString(node);
      return;
    }
    if (!node || typeof node !== 'object' || seen.has(node)) return;
    seen.add(node);
    if (Array.isArray(node)) {
      for (const item of node) visit(item);
      return;
    }
    for (const [k, v] of Object.entries(node)) {
      scanString(k);
      visit(v);
    }
  };
  visit(value);
  return [...bad];
}

export function fillSecretRefs(value, values) {
  if (!values || typeof values.has !== 'function') return value;
  const seen = new WeakMap();
  const replaceString = (str) => {
    if (!str.includes('{{vault:')) return str;
    return str.replace(ARGUMENT_REF_RE, (match, key, code = '') => {
      if (isInternalVaultKey(key) || !values.has(key + code)) return match;
      const replacement = values.get(key + code);
      return replacement !== null && replacement !== undefined ? String(replacement) : match;
    });
  };
  const visit = (node) => {
    if (typeof node === 'string') return replaceString(node);
    if (!node || typeof node !== 'object') return node;
    if (seen.has(node)) return seen.get(node);

    if (Array.isArray(node)) {
      const out = [];
      seen.set(node, out);
      for (const item of node) out.push(visit(item));
      return out;
    }
    if (isPlainObject(node)) {
      const out = Object.getPrototypeOf(node) === null ? Object.create(null) : {};
      seen.set(node, out);
      for (const [k, v] of Object.entries(node)) {
        setOwnProp(out, replaceString(k), visit(v));
      }
      return out;
    }
    return node;
  };

  return visit(value);
}

export function expandSecretVariants(secret) {
  if (typeof secret !== 'string' || secret.length < 4) return [];

  const variants = new Set();
  const add = (candidate) => {
    if (typeof candidate === 'string' && candidate.length >= 4) {
      variants.add(candidate);
    }
  };

  // 1. Raw secret
  add(secret);

  // 2. JSON string interior (\n, \r, \t, \", \\, control escapes)
  const jsonInner = JSON.stringify(secret).slice(1, -1);
  add(jsonInner);

  // 3. PHP/HTML slash-escaped JSON
  add(jsonInner.replace(/\//g, '\\/'));

  // 4. Python ensure_ascii JSON (lowercase & uppercase \uXXXX), normal and slash-escaped
  const pyJsonLower = jsonInner.replace(
    /[\u007f-\uffff]/g,
    (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`,
  );
  const pyJsonUpper = jsonInner.replace(
    /[\u007f-\uffff]/g,
    (ch) => `\\u${ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}`,
  );
  add(pyJsonLower);
  add(pyJsonUpper);
  add(pyJsonLower.replace(/\//g, '\\/'));
  add(pyJsonUpper.replace(/\//g, '\\/'));

  // 5. Double-JSON-escaped (JSON embedded in JSON error messages)
  add(JSON.stringify(jsonInner).slice(1, -1));

  // 6. URL percent-encoded (uppercase & lowercase hex, plus %20 -> + form encoding)
  try {
    const enc = encodeURIComponent(secret);
    const encLower = enc.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
    add(enc);
    add(encLower);
    if (enc.includes('%20')) {
      add(enc.replace(/%20/g, '+'));
      add(encLower.replace(/%20/g, '+'));
    }
  } catch {
    // Gracefully skip URL encoding for strings with lone UTF-16 surrogates.
  }

  // 7. Base64 and Base64url (for secrets >= 6 chars to limit false positives)
  for (const v of base64Variants(secret)) add(v);

  return [...variants];
}

function base64Variants(secret) {
  if (secret.length < 6) return [];
  const buf = Buffer.from(secret, 'utf8');
  return [buf.toString('base64'), buf.toString('base64url')];
}

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// Minimum secret length for hex and base64 token detection (avoids short false positives).
const HEX_MIN_CHARS = 6;
// Maximum iterative percent-decoding passes (covers multi-level URL encoding including mixed depth).
const MAX_PERCENT_DEPTH = 8;
// Maximum escape-decoding passes (covers single and double JSON string escaping + HTML entities).
const MAX_ESCAPE_DEPTH = 2;
// Maximum bytes of buffer slack a streaming caller (lib/cli-tool.mjs) holds across a cut.
// Covers triple URL-encoding (7x) and \uXXXX (6x), bounded to prevent unbounded buffer growth.
const MAX_STREAM_SLACK_BYTES = 16 * 1024;
const STREAM_SLACK_FACTOR = 7;
// Cap for structural JSON.parse before falling back to linear text passes.
const MAX_JSON_PARSE_CHARS = 2 * 1024 * 1024;
// Short numeric-only secrets (< 8 digits, e.g. PIN/CVV/OTP) match only whole-token boundaries
// so they never corrupt unrelated IDs, counts, or timestamps like 14829.
const SHORT_NUMERIC_RE = /^-?\d{1,7}$/;
const HEX_RUN_RE = /[0-9a-fA-F]+/g;

/** Upper bound on encoded byte slack for a streaming cut (covers up to triple URL-encoding / \uXXXX). */
export function maxEncodedSecretBytes(value) {
  if (typeof value !== 'string' || !value) return 0;
  return Math.min(Buffer.byteLength(value, 'utf8') * STREAM_SLACK_FACTOR, MAX_STREAM_SLACK_BYTES);
}

/**
 * Linear-time O(|text|) multi-pattern matcher (Aho-Corasick).
 * Storing only the longest match length at each state is lossless for span merging:
 * any shorter match ending at the same index is strictly contained in the longest match.
 */
function buildAhoCorasick(needles) {
  const unique = [...new Set(needles || [])].filter((s) => typeof s === 'string' && s.length > 0);
  if (unique.length === 0) return null;
  const next = [new Map()];
  const fail = [0];
  const out = [0];
  for (const needle of unique) {
    let state = 0;
    for (let i = 0; i < needle.length; i += 1) {
      const ch = needle.charCodeAt(i);
      let nxt = next[state].get(ch);
      if (nxt === undefined) {
        nxt = next.length;
        next[state].set(ch, nxt);
        next.push(new Map());
        fail.push(0);
        out.push(0);
      }
      state = nxt;
    }
    if (needle.length > out[state]) out[state] = needle.length;
  }
  const queue = [];
  for (const child of next[0].values()) {
    fail[child] = 0;
    queue.push(child);
  }
  for (let head = 0; head < queue.length; head += 1) {
    const u = queue[head];
    for (const [ch, v] of next[u].entries()) {
      let f = fail[u];
      while (f !== 0 && !next[f].has(ch)) f = fail[f];
      const fv = next[f].get(ch) ?? 0;
      fail[v] = fv;
      if (out[fv] > out[v]) out[v] = out[fv];
      queue.push(v);
    }
  }
  const findSpans = (str) => {
    const spans = [];
    let state = 0;
    for (let i = 0; i < str.length; i += 1) {
      const ch = str.charCodeAt(i);
      while (state !== 0 && !next[state].has(ch)) state = fail[state];
      state = next[state].get(ch) ?? 0;
      const len = out[state];
      if (len > 0) spans.push([i + 1 - len, i + 1]);
    }
    return spans;
  };
  const hasMatch = (str) => {
    let state = 0;
    for (let i = 0; i < str.length; i += 1) {
      const ch = str.charCodeAt(i);
      while (state !== 0 && !next[state].has(ch)) state = fail[state];
      state = next[state].get(ch) ?? 0;
      if (out[state] > 0) return true;
    }
    return false;
  };
  return { findSpans, hasMatch };
}

function hexNibble(code) {
  if (code >= 48 && code <= 57) return code - 48; // 0-9
  if (code >= 65 && code <= 70) return code - 55; // A-F
  if (code >= 97 && code <= 102) return code - 87; // a-f
  return -1;
}

function hexByteAt(str, i) {
  if (i + 1 >= str.length) return -1;
  const hi = hexNibble(str.charCodeAt(i));
  const lo = hexNibble(str.charCodeAt(i + 1));
  return hi >= 0 && lo >= 0 ? (hi << 4) | lo : -1;
}

function hex16At(str, i) {
  if (i + 3 >= str.length) return -1;
  const b0 = hexByteAt(str, i);
  const b1 = hexByteAt(str, i + 2);
  return b0 >= 0 && b1 >= 0 ? (b0 << 8) | b1 : -1;
}

function identityView(str) {
  const n = str.length;
  const starts = new Int32Array(n);
  const ends = new Int32Array(n);
  for (let i = 0; i < n; i += 1) {
    starts[i] = i;
    ends[i] = i + 1;
  }
  return { text: str, starts, ends };
}

const NAMED_HTML_ENTITIES = Object.freeze({
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
});

// Single linear pass decoding JSON/JS backslash escapes (\n, \", \\, \/, \uXXXX, etc.) and HTML
// character entities while preserving an exact map back to raw offsets in the original string.
function decodeEscapesOnce(view) {
  const s = view.text;
  const { starts: prevStarts, ends: prevEnds } = view;
  const chars = [];
  const starts = [];
  const ends = [];
  let changed = false;
  for (let i = 0; i < s.length;) {
    const ch = s.charCodeAt(i);
    if (ch === 92 /* '\\' */ && i + 1 < s.length) {
      const nextCh = s.charCodeAt(i + 1);
      let decoded = null;
      let consumed = 0;
      if (nextCh === 34) { decoded = '"'; consumed = 2; }
      else if (nextCh === 92) { decoded = '\\'; consumed = 2; }
      else if (nextCh === 47) { decoded = '/'; consumed = 2; }
      else if (nextCh === 110) { decoded = '\n'; consumed = 2; }
      else if (nextCh === 114) { decoded = '\r'; consumed = 2; }
      else if (nextCh === 116) { decoded = '\t'; consumed = 2; }
      else if (nextCh === 98) { decoded = '\b'; consumed = 2; }
      else if (nextCh === 102) { decoded = '\f'; consumed = 2; }
      else if (nextCh === 117 /* 'u' */ && i + 5 < s.length) {
        const code = hex16At(s, i + 2);
        if (code >= 0) {
          decoded = String.fromCharCode(code);
          consumed = 6;
        }
      }
      if (decoded !== null) {
        chars.push(decoded);
        starts.push(prevStarts[i]);
        ends.push(prevEnds[i + consumed - 1]);
        i += consumed;
        changed = true;
        continue;
      }
    } else if (ch === 38 /* '&' */) {
      const semi = s.indexOf(';', i + 2);
      if (semi > i + 1 && semi - i <= 10) {
        const body = s.slice(i + 1, semi);
        let decoded = null;
        if (body.charCodeAt(0) === 35 /* '#' */) {
          let cp = -1;
          if ((body.charCodeAt(1) === 120 || body.charCodeAt(1) === 88) && /^[0-9a-fA-F]{1,6}$/.test(body.slice(2))) {
            cp = parseInt(body.slice(2), 16);
          } else if (/^[0-9]{1,7}$/.test(body.slice(1))) {
            cp = parseInt(body.slice(1), 10);
          }
          if (cp >= 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff)) {
            decoded = String.fromCodePoint(cp);
          }
        } else {
          const named = NAMED_HTML_ENTITIES[body.toLowerCase()];
          if (named !== undefined) decoded = named;
        }
        if (decoded !== null) {
          const rs = prevStarts[i];
          const re = prevEnds[semi];
          for (let k = 0; k < decoded.length; k += 1) {
            chars.push(decoded[k]);
            starts.push(rs);
            ends.push(re);
          }
          i = semi + 1;
          changed = true;
          continue;
        }
      }
    }
    chars.push(s[i]);
    starts.push(prevStarts[i]);
    ends.push(prevEnds[i]);
    i += 1;
  }
  if (!changed) return null;
  return { text: chars.join(''), starts: Int32Array.from(starts), ends: Int32Array.from(ends) };
}

// Decodes one valid UTF-8 sequence starting at `%XX` offset `i` in `s`, or returns null.
function decodePercentUtf8RuneAt(s, i, b0) {
  if (b0 < 0x80) return { text: String.fromCharCode(b0), consumed: 3 };
  const readCont = (off) => {
    if (off + 2 >= s.length || s.charCodeAt(off) !== 37) return -1;
    const b = hexByteAt(s, off + 1);
    return b >= 0x80 && b <= 0xbf ? b : -1;
  };
  if (b0 >= 0xc2 && b0 <= 0xdf) {
    const b1 = readCont(i + 3);
    if (b1 < 0) return null;
    return { text: String.fromCodePoint(((b0 & 0x1f) << 6) | (b1 & 0x3f)), consumed: 6 };
  }
  if (b0 >= 0xe0 && b0 <= 0xef) {
    const b1 = readCont(i + 3);
    const b2 = readCont(i + 6);
    if (b1 < 0 || b2 < 0) return null;
    if (b0 === 0xe0 && b1 < 0xa0) return null; // overlong
    if (b0 === 0xed && b1 >= 0xa0) return null; // UTF-16 surrogate
    return { text: String.fromCodePoint(((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f)), consumed: 9 };
  }
  if (b0 >= 0xf0 && b0 <= 0xf4) {
    const b1 = readCont(i + 3);
    const b2 = readCont(i + 6);
    const b3 = readCont(i + 9);
    if (b1 < 0 || b2 < 0 || b3 < 0) return null;
    if (b0 === 0xf0 && b1 < 0x90) return null; // overlong
    if (b0 === 0xf4 && b1 >= 0x90) return null; // > U+10FFFF
    return {
      text: String.fromCodePoint(((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f)),
      consumed: 12,
    };
  }
  return null;
}

// Single linear pass decoding one layer of `%XX` percent-encoding (ASCII + multi-byte UTF-8) with
// an exact raw-span map. Repeating up to MAX_PERCENT_DEPTH handles arbitrary and mixed depths.
function decodePercentOnce(view) {
  const s = view.text;
  const { starts: prevStarts, ends: prevEnds } = view;
  const chars = [];
  const starts = [];
  const ends = [];
  let changed = false;
  for (let i = 0; i < s.length;) {
    if (s.charCodeAt(i) === 37 /* '%' */ && i + 2 < s.length) {
      const b0 = hexByteAt(s, i + 1);
      if (b0 >= 0) {
        const rune = decodePercentUtf8RuneAt(s, i, b0);
        if (rune) {
          const rs = prevStarts[i];
          const re = prevEnds[i + rune.consumed - 1];
          for (let k = 0; k < rune.text.length; k += 1) {
            chars.push(rune.text[k]);
            starts.push(rs);
            ends.push(re);
          }
          i += rune.consumed;
          changed = true;
          continue;
        }
      }
    }
    chars.push(s[i]);
    starts.push(prevStarts[i]);
    ends.push(prevEnds[i]);
    i += 1;
  }
  if (!changed) return null;
  return { text: chars.join(''), starts: Int32Array.from(starts), ends: Int32Array.from(ends) };
}

function mergeSpans(found) {
  if (found.length < 2) return found;
  found.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  const merged = [found[0]];
  for (let i = 1; i < found.length; i += 1) {
    const last = merged[merged.length - 1];
    if (found[i][0] < last[1]) last[1] = Math.max(last[1], found[i][1]);
    else merged.push(found[i]);
  }
  return merged;
}

const matcherCache = new Map();
const MATCHER_CACHE_SIZE = 64;

/**
 * Decode-first linear-time matcher for a set of secret values and extra literal forms (e.g. base64).
 * Instead of expanding every character of every secret into a giant RegExp, it decodes output views
 * (escapes, HTML entities, multi-depth percent-encoding, and hex runs) with exact raw-offset maps and
 * scans each view in O(N) time with Aho-Corasick. Built once per secret set (LRU keyed by SHA-256).
 */
export function secretMatcher(values, literals = []) {
  const keep = (list) => [...new Set(list || [])].filter((s) => typeof s === 'string' && s.length > 0)
    .sort((a, b) => a.length - b.length || (a < b ? -1 : a > b ? 1 : 0));
  const vals = keep(values);
  const lits = keep(literals);
  if (vals.length === 0 && lits.length === 0) return null;
  const hash = createHash('sha256');
  for (const v of vals) hash.update(`v${v.length}:${v}`);
  for (const l of lits) hash.update(`l${l.length}:${l}`);
  const key = hash.digest('base64');
  const cached = matcherCache.get(key);
  if (cached) {
    matcherCache.delete(key);
    matcherCache.set(key, cached);
    return cached;
  }

  const plainAc = buildAhoCorasick([...vals, ...lits]);
  const hexNeedles = [];
  let minHexChars = Infinity;
  let hasSpaceSecret = false;
  for (const v of vals) {
    if (v.includes(' ')) hasSpaceSecret = true;
    if (v.length >= HEX_MIN_CHARS) {
      const hex = Buffer.from(v, 'utf8').toString('hex');
      hexNeedles.push(hex);
      if (hex.length < minHexChars) minHexChars = hex.length;
    }
  }
  const hexAc = buildAhoCorasick(hexNeedles);

  const collectFromView = (view, out) => {
    for (const [s, e] of plainAc.findSpans(view.text)) {
      out.push([view.starts[s], view.ends[e - 1]]);
    }
    if (hasSpaceSecret && view.text.includes('+')) {
      const formText = view.text.replaceAll('+', ' ');
      for (const [s, e] of plainAc.findSpans(formText)) {
        out.push([view.starts[s], view.ends[e - 1]]);
      }
    }
  };

  const collectPercentLayers = (baseView, out) => {
    let cur = baseView;
    for (let depth = 0; depth < MAX_PERCENT_DEPTH; depth += 1) {
      if (!cur.text.includes('%')) break;
      const next = decodePercentOnce(cur);
      if (!next) break;
      collectFromView(next, out);
      cur = next;
    }
  };

  const spans = (str) => {
    if (typeof str !== 'string' || !str) return [];
    const found = [];

    // 1. Raw exact O(N) pass (covers plain secrets, base64 literals, and form-space if present).
    for (const [s, e] of plainAc.findSpans(str)) found.push([s, e]);
    if (hasSpaceSecret && str.includes('+')) {
      for (const [s, e] of plainAc.findSpans(str.replaceAll('+', ' '))) found.push([s, e]);
    }

    // 2. Escape-decoded views (JSON escapes, \uXXXX, HTML entities; up to depth 2 for double-JSON).
    let baseView = null;
    if (str.includes('\\') || str.includes('&')) {
      baseView = identityView(str);
      let cur = baseView;
      for (let depth = 0; depth < MAX_ESCAPE_DEPTH; depth += 1) {
        if (!cur.text.includes('\\') && !cur.text.includes('&')) break;
        const next = decodeEscapesOnce(cur);
        if (!next) break;
        collectFromView(next, found);
        if (next.text.includes('%')) collectPercentLayers(next, found);
        cur = next;
      }
    }

    // 3. Multi-depth percent-decoded views (handles single, double, triple, and mixed depths).
    if (str.includes('%')) {
      baseView ??= identityView(str);
      collectPercentLayers(baseView, found);
    }

    // 4. Hex token runs (case-insensitive O(N) scan of hex runs >= minHexChars).
    if (hexAc && str.length >= minHexChars) {
      HEX_RUN_RE.lastIndex = 0;
      for (let m = HEX_RUN_RE.exec(str); m; m = HEX_RUN_RE.exec(str)) {
        const run = m[0];
        if (run.length < minHexChars) continue;
        for (const [s, e] of hexAc.findSpans(run.toLowerCase())) {
          found.push([m.index + s, m.index + e]);
        }
      }
    }

    return mergeSpans(found);
  };

  const hasRawMatch = (str) => typeof str === 'string' && str.length > 0 && plainAc.hasMatch(str);

  const matcher = { spans, hasRawMatch };
  matcherCache.set(key, matcher);
  if (matcherCache.size > MATCHER_CACHE_SIZE) matcherCache.delete(matcherCache.keys().next().value);
  return matcher;
}

// Fields of a structured Vault value (a card or a note saved as JSON) that are not secret: they stay visible in a
// result. Each other field is masked on its own, not only the whole value.
const PUBLIC_VALUE_FIELDS = new Set([
  'username', 'user', 'email', 'name', 'holder', 'cardholder', 'brand', 'label', 'type', 'kind',
  'expirymonth', 'expiryyear', 'expiry', 'exp', 'expmonth', 'expyear', 'billingzip', 'zip', 'postalcode', 'lastfour', 'last4',
]);

// The secret parts of one Vault value: the value itself, and for a JSON object each secret field (a card number
// also with spaces and dashes every 4 digits).
function secretPartsOf(value) {
  const parts = [value];
  const text = value.trim();
  if (!text.startsWith('{') || text.length > 20000) return parts;
  let parsed;
  try { parsed = JSON.parse(text); } catch { return parts; }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return parts;
  for (const [k, v] of Object.entries(parsed)) {
    if (PUBLIC_VALUE_FIELDS.has(String(k).toLowerCase().replace(/[^a-z0-9]/g, ''))) continue;
    if (typeof v !== 'string' && typeof v !== 'number') continue;
    const s = String(v).trim();
    if (!s) continue;
    parts.push(s);
    if (/^\d{12,19}$/.test(s)) {
      const groups = s.match(/.{1,4}/g);
      parts.push(groups.join(' '), groups.join('-'));
    }
  }
  return parts;
}

function isLikelyJsonText(str) {
  const trimmed = str.trim();
  return (trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'));
}

function applySpans(str, spans) {
  if (spans.length === 0) return str;
  let masked = '';
  let last = 0;
  for (const [start, end] of spans) {
    masked += str.slice(last, start) + MASK;
    last = end;
  }
  return masked + str.slice(last);
}

export function createRedactor(secretValues, { ambientValues = [], minAmbientLength = 8 } = {}) {
  const rawSecrets = new Set();
  const shortSecrets = new Set();
  const ambientFloor = Math.max(4, Number(minAmbientLength) || 8);
  const addIterable = (values, { ambient = false } = {}) => {
    if (!values || typeof values === 'string' || typeof values[Symbol.iterator] !== 'function') return;
    for (const value of values) {
      if (typeof value !== 'string') continue;
      for (const v of secretPartsOf(value)) {
        if (ambient) {
          // Ambient workspace secrets never unpack short fields (CVV, PIN, state, year) that corrupt unrelated outputs.
          if (v.length >= ambientFloor) rawSecrets.add(v);
        } else if (v.length >= 4 && !SHORT_NUMERIC_RE.test(v.trim())) {
          rawSecrets.add(v);
        } else if (v.length >= 1) {
          // Secrets < 4 chars and short numeric-only secrets (< 8 digits, e.g. PIN/CVV/OTP) stay
          // whole-token matches so unrelated IDs, counts, and timestamps like 14829 stay unchanged.
          shortSecrets.add(v);
        }
      }
    }
  };
  addIterable(secretValues, { ambient: false });
  addIterable(ambientValues, { ambient: true });

  const matcher = secretMatcher([...rawSecrets], [...rawSecrets].flatMap(base64Variants));
  const shortNeedles = [...shortSecrets].sort((a, b) => b.length - a.length);
  const shortNeedleSet = new Set(shortNeedles);
  const numericSecretSet = new Set();
  const longNumericNeedles = [];
  for (const s of [...rawSecrets, ...shortSecrets]) {
    const trimmed = s.trim();
    if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) {
      numericSecretSet.add(trimmed);
      const asNum = Number(trimmed);
      if (Number.isFinite(asNum)) numericSecretSet.add(String(asNum));
      if (trimmed.length >= 8) longNumericNeedles.push(trimmed);
    }
  }
  const longNumericAc = buildAhoCorasick(longNumericNeedles);

  const shortTokens = new Set();
  for (const s of shortNeedles) {
    shortTokens.add(s);
    const jsonInner = JSON.stringify(s).slice(1, -1);
    if (jsonInner && jsonInner !== s) {
      shortTokens.add(jsonInner);
    }
    const phpInner = jsonInner.replace(/\//g, '\\/');
    if (phpInner && phpInner !== jsonInner && phpInner !== s) {
      shortTokens.add(phpInner);
    }
    try {
      const enc = encodeURIComponent(s);
      if (enc && enc !== s) {
        shortTokens.add(enc);
        const encLower = enc.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
        if (encLower !== enc) shortTokens.add(encLower);
        if (enc.includes('%20')) {
          shortTokens.add(enc.replace(/%20/g, '+'));
          shortTokens.add(encLower.replace(/%20/g, '+'));
        }
      }
    } catch {
      // Gracefully skip URL encoding for strings with lone UTF-16 surrogates.
    }
  }

  const shortMatchers = [...shortTokens]
    .sort((a, b) => b.length - a.length)
    .map((token) => ({
      token,
      re: new RegExp(`(?<![A-Za-z0-9])${escapeRegex(token)}(?![A-Za-z0-9])`, 'g'),
    }));

  const hasSecrets = Boolean(matcher) || shortNeedles.length > 0;

  const rawSecretList = [...rawSecrets].filter((s) => s.length >= 12);
  const longPlainAc = buildAhoCorasick(rawSecretList);
  // A base64/base64url token with P non-padding chars decodes to at most floor(3*P/4) bytes,
  // so no token shorter than ceil(4*minSecretBytes/3) non-padding chars can contain any secret.
  const minSecretBytes = rawSecretList.length > 0
    ? Math.min(...rawSecretList.map((s) => Buffer.byteLength(s, 'utf8')))
    : 0;
  const minBase64Chars = Math.max(16, Math.ceil((minSecretBytes * 4) / 3));
  const base64TokenRe = longPlainAc && minBase64Chars <= 4096
    ? new RegExp(`[A-Za-z0-9+/_-]{${minBase64Chars},4096}={0,2}`, 'g')
    : null;
  const redactBase64Tokens = (str) => {
    if (!base64TokenRe || str.length < minBase64Chars) return str;
    base64TokenRe.lastIndex = 0;
    return str.replace(base64TokenRe, (token) => {
      if (token.length < minBase64Chars) return token;
      const tryDecode = (encoding) => {
        try {
          const buf = Buffer.from(token, encoding);
          if (buf.length < Math.max(4, minSecretBytes)) return null;
          return buf.toString('utf8');
        } catch {
          return null;
        }
      };
      const decodedStd = tryDecode('base64');
      if (decodedStd && longPlainAc.hasMatch(decodedStd)) return MASK;
      if (token.includes('-') || token.includes('_')) {
        const decodedUrl = tryDecode('base64url');
        if (decodedUrl && longPlainAc.hasMatch(decodedUrl)) return MASK;
      }
      return token;
    });
  };

  const redactNumber = (num) => {
    if (!Number.isFinite(num)) return num;
    const s = String(num);
    if (shortNeedleSet.has(s) || numericSecretSet.has(s)) return MASK;
    if (longNumericAc) {
      const spans = longNumericAc.findSpans(s);
      if (spans.length > 0) return applySpans(s, mergeSpans(spans));
    }
    return num;
  };

  const redactPlainString = (str) => {
    let out = str;
    if (matcher) {
      const spans = matcher.spans(out);
      if (spans.length > 0) out = applySpans(out, spans);
    }
    if (longPlainAc) {
      out = redactBase64Tokens(out);
    }
    if (shortNeedles.length > 0) {
      if (shortNeedleSet.has(out) || shortNeedleSet.has(out.trim())) {
        return MASK;
      }
      for (const { token, re } of shortMatchers) {
        if (out.includes(token)) {
          re.lastIndex = 0;
          out = out.replace(re, MASK);
        }
      }
    }
    return out;
  };

  // Structural JSON-first masking: when text is valid JSON, walk parsed nodes so escapes and
  // \uXXXX decode natively and masked numbers always serialize to valid JSON.
  const redactJsonString = (str, depth) => {
    if (depth > 3 || str.length > MAX_JSON_PARSE_CHARS || !isLikelyJsonText(str)) return null;
    let parsed;
    try { parsed = JSON.parse(str); } catch { return null; }
    let changed = false;
    const walkJson = (node) => {
      if (typeof node === 'string') {
        const masked = redactString(node, depth + 1);
        if (masked !== node) changed = true;
        return masked;
      }
      if (typeof node === 'number') {
        const masked = redactNumber(node);
        if (masked !== node) changed = true;
        return masked;
      }
      if (!node || typeof node !== 'object') return node;
      if (Array.isArray(node)) {
        const out = new Array(node.length);
        for (let i = 0; i < node.length; i += 1) out[i] = walkJson(node[i]);
        return out;
      }
      const out = {};
      for (const [k, v] of Object.entries(node)) {
        const maskedKey = redactString(k, depth + 1);
        if (maskedKey !== k) changed = true;
        setOwnProp(out, maskedKey, walkJson(v));
      }
      return out;
    };
    const walked = walkJson(parsed);
    if (!changed) {
      // Preserve exact original whitespace/formatting unless the whole JSON literal itself is a secret.
      if (matcher?.hasRawMatch(str)) return redactPlainString(str);
      return str;
    }
    return JSON.stringify(walked);
  };

  const redactString = (str, jsonDepth = 0) => {
    const asJson = redactJsonString(str, jsonDepth);
    if (asJson !== null) return asJson;
    return redactPlainString(str);
  };

  const redact = (value) => {
    if (!hasSecrets) return value;
    const seen = new WeakMap();

    const visit = (node) => {
      if (typeof node === 'string') return redactString(node);
      if (typeof node === 'number') return redactNumber(node);
      if (!node || typeof node !== 'object') return node;
      if (seen.has(node)) return seen.get(node);

      if (Array.isArray(node)) {
        const out = [];
        seen.set(node, out);
        for (const item of node) out.push(visit(item));
        return out;
      }

      if (node instanceof Error) {
        const out = new Error(redactString(String(node.message ?? '')));
        out.name = typeof node.name === 'string' ? redactString(node.name) : 'Error';
        seen.set(node, out);
        if (typeof node.stack === 'string') {
          out.stack = redactString(node.stack);
        }
        if (node.cause !== undefined) {
          out.cause = visit(node.cause);
        }
        for (const [k, v] of Object.entries(node)) {
          setOwnProp(out, redactString(k), visit(v));
        }
        return out;
      }

      if (isPlainObject(node)) {
        const out = Object.getPrototypeOf(node) === null ? Object.create(null) : {};
        seen.set(node, out);
        for (const [k, v] of Object.entries(node)) {
          const maskedKey = redactString(k);
          const maskedVal = visit(v);
          setOwnProp(out, maskedKey, maskedVal);
        }
        // Symbol marks of a tool result (the HTTP status of an API answer, a 429 of an upstream) are numbers that
        // the gate reads after the masking: they stay, as they were (non-enumerable, not in JSON).
        for (const sym of Object.getOwnPropertySymbols(node)) {
          const v = node[sym];
          if (typeof v === 'number' && Number.isFinite(v) && Number.isInteger(v)) {
            const desc = Object.getOwnPropertyDescriptor(node, sym);
            Object.defineProperty(out, sym, { value: v, enumerable: Boolean(desc?.enumerable), configurable: true, writable: false });
          }
        }
        return out;
      }

      return node;
    };

    return visit(value);
  };

  return { redact, hasSecrets };
}

// Masks every occurrence of each secret value (and wire-encoding variants) anywhere in `value`.
export function maskSecrets(value, secretValues) {
  return createRedactor(secretValues).redact(value);
}

// Vault keys a connection's own config refers to (headers, env, args, URL).
export function connectionSecretKeys(conn) {
  const rawUrl = typeof conn?.url === 'string' ? conn.url : '';
  const url = rawUrl.includes('%')
    ? normalizeEncodedVaultRefs(rawUrl).replace(MIXED_ENCODED_PLACEHOLDER_RE, '{{vault:$1}}')
    : rawUrl;
  return findSecretRefs({
    url,
    headers: conn?.headers || {},
    env: conn?.env || {},
    args: conn?.args || [],
  });
}

// `forConnection`: the values go into Connection settings, where an item for tool arguments is refused
// (lib/policy/secret-kinds.mjs). `known`: to mask them only (a secret that stays in 1Password is not read for that).
export async function readSecrets(vault, keys, { allowInternal = false, forConnection = false, known = false } = {}) {
  const values = new Map();
  if (!vault || !keys) return values;
  for (const key of keys) {
    if (typeof key !== 'string' || !key) continue;
    if (!allowInternal && isInternalVaultKey(key)) continue;
    if (values.has(key)) continue;
    const read = known && typeof vault.known === 'function' ? vault.known(key)
      : forConnection && typeof vault.getForConnection === 'function' ? vault.getForConnection(key) : vault.get(key);
    const v = await read.catch((err) => {
      if (err?.code === 'VAULT_ARG_ONLY' || err?.code === 'GUEST_CREDENTIAL_LOCKED' || err?.code === 'VAULT_SOURCE') throw err;
      return null;
    });
    if (v !== null && v !== undefined) values.set(key, v);
  }
  return values;
}
