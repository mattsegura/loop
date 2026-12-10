// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Agents refer to Vault secrets by name as {{vault:KEY}} inside tool arguments.
// Loop swaps in the real value just before calling the upstream tool and masks
// any copy of it in what comes back, so agents never see secret values.

import { createHash } from 'node:crypto';

import { normalizeEncodedVaultRefs } from './api-common.mjs';

export const VAULT_KEY_PATTERN = /^[A-Za-z0-9_.-]{1,100}$/;
export const PLACEHOLDER_RE = /\{\{vault:([A-Za-z0-9_.-]{1,100})\}\}/g;
// In the arguments of a tool, {{vault:KEY:code}} is the one-time code of a login (lib/one-time-code.mjs). For each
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

// One matcher finds every common encoding of a secret in a single pass over the text. For each character
// of the secret it accepts: the character itself; its JSON string escape (also double-escaped, and `\/`);
// a JSON `\uXXXX` escape; and percent-encoding of its UTF-8 bytes at any depth (`%XX`, `%25XX`,
// `%2525XX`...), upper or lower case, mixed freely with plain characters (a space also as `+`). So plain,
// JSON, URL and double-URL forms are one pattern, and a plain part inside an encoded echo cannot leak.
// The hex of the UTF-8 bytes (any case) is a second pattern for values of HEX_MIN_CHARS or more, the
// floor of the base64 forms. Callers add literal forms (base64) that the patterns do not cover.
// `secretMatcher` below builds the matcher for a set of values.
const HEX_MIN_CHARS = 6;
// Upper bound of the percent depth that a caller holding back bytes for a cut must allow for (lib/cli-tool.mjs).
const SLACK_PERCENT_DEPTH = 8;
const hexDigits = (n, width) => [...n.toString(16).padStart(width, '0')]
  .map((d) => (d >= 'a' ? `[${d}${d.toUpperCase()}]` : d)).join('');
const percentBytes = (ch) => [...Buffer.from(ch, 'utf8')].map((b) => `%(?:25)*${hexDigits(b, 2)}`).join('');

// `encoded`: also the forms with `%` or `\u`. Without them (for text that holds neither) the pattern of a
// letter or digit is the character alone, so the RegExp stays small and quick to compile.
function charPattern(ch, encoded) {
  const json = JSON.stringify(ch).slice(1, -1);
  const alts = new Set([escapeRegex(ch), escapeRegex(json), escapeRegex(JSON.stringify(json).slice(1, -1))]);
  if (ch === '/') alts.add('\\\\/');
  if (ch === ' ') alts.add('\\+');
  if (encoded) {
    let unicode = '';
    for (let i = 0; i < ch.length; i += 1) unicode += `\\\\u${hexDigits(ch.charCodeAt(i), 4)}`;
    alts.add(unicode);
    alts.add(percentBytes(ch));
    if (ch === ' ') alts.add(percentBytes('+'));
  } else {
    for (const alt of alts) if (alt.includes('\\\\u')) alts.delete(alt);
  }
  return alts.size === 1 ? [...alts][0] : `(?:${[...alts].join('|')})`;
}

const encodedPattern = (value, encoded) => [...value].map((ch) => charPattern(ch, encoded)).join('');
const hexPattern = (value) => [...Buffer.from(value, 'utf8')].map((b) => hexDigits(b, 2)).join('');

// The literal forms of a value that gets no pattern (too long for the RegExp budget below): the forms of
// expandSecretVariants, hex (lower and upper case) and double-URL-encoding (upper and lower case).
function literalForms(value) {
  const forms = new Set([value, ...expandSecretVariants(value)]);
  if (value.length >= HEX_MIN_CHARS) {
    const hex = Buffer.from(value, 'utf8').toString('hex');
    forms.add(hex);
    forms.add(hex.toUpperCase());
  }
  try {
    const twice = encodeURIComponent(encodeURIComponent(value));
    forms.add(twice);
    forms.add(twice.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()));
  } catch {
    // A lone UTF-16 surrogate has no URL encoding.
  }
  return forms;
}

/** The most bytes that one encoded match of `value` can take, for percent-encoding up to depth 8. */
export function maxEncodedSecretBytes(value) {
  return typeof value === 'string' ? Buffer.byteLength(value, 'utf8') * (3 + 2 * (SLACK_PERCENT_DEPTH - 1)) : 0;
}

// V8 refuses a RegExp that is too large or too deeply nested, and the compile time grows with its size:
// values up to ENCODED_VALUE_MAX_CHARS get a pattern while the total stays within ENCODED_TOTAL_MAX_CHARS
// (shortest first); a longer value is matched by its literal forms. A literal form of up to
// REGEX_LITERAL_MAX_CHARS goes into the RegExp within REGEX_LITERAL_TOTAL_MAX_CHARS; a longer one is found
// with indexOf.
const ENCODED_VALUE_MAX_CHARS = 512;
const ENCODED_TOTAL_MAX_CHARS = 4096;
const REGEX_LITERAL_MAX_CHARS = 256;
const REGEX_LITERAL_TOTAL_MAX_CHARS = 64 * 1024;

const matcherCache = new Map();
const MATCHER_CACHE_SIZE = 64;

/**
 * The matcher for every supported encoding of each value, and each literal form, or null when there is
 * nothing to match. `spans(text)` returns the [start, end) ranges to hide, sorted, with overlapping matches
 * merged (a secret that starts inside the match of another is hidden too). Built once per set of values and
 * forms (an LRU keyed by a hash, so no secret is a cache key).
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

  const patterned = [];
  const shared = [];
  const forms = new Set(lits);
  let encodedChars = 0;
  for (const v of vals) {
    if (v.length <= ENCODED_VALUE_MAX_CHARS && encodedChars + v.length <= ENCODED_TOTAL_MAX_CHARS) {
      encodedChars += v.length;
      patterned.push(v);
      if (v.length >= HEX_MIN_CHARS) shared.push({ source: hexPattern(v), size: 2 * Buffer.byteLength(v, 'utf8') });
    } else {
      for (const f of literalForms(v)) forms.add(f);
    }
  }
  const scanned = [];
  let literalChars = 0;
  for (const f of [...forms].sort((a, b) => a.length - b.length)) {
    if (f.length <= REGEX_LITERAL_MAX_CHARS && literalChars + f.length <= REGEX_LITERAL_TOTAL_MAX_CHARS) {
      literalChars += f.length;
      shared.push({ source: escapeRegex(f), size: f.length });
    } else {
      scanned.push(f);
    }
  }
  // Two RegExps with the same matches on text without `%` and `\u`: the small one for such text, and the
  // one with the encoded forms, built the first time that a text holds `%` or `\u`.
  const build = (encoded) => {
    const parts = [...shared, ...patterned.map((v) => ({ source: encodedPattern(v, encoded), size: v.length }))];
    parts.sort((a, b) => b.size - a.size);
    return parts.length > 0 ? new RegExp(parts.map((p) => p.source).join('|'), 'g') : null;
  };
  const plainRe = build(false);
  let encodedRe;

  const spans = (str) => {
    const found = [];
    const re = str.includes('%') || str.includes('\\u') ? (encodedRe ??= build(true)) : plainRe;
    if (re) {
      re.lastIndex = 0;
      for (let m = re.exec(str); m; m = re.exec(str)) {
        found.push([m.index, m.index + m[0].length]);
        re.lastIndex = m.index + 1;
      }
    }
    for (const f of scanned) {
      for (let i = str.indexOf(f); i !== -1; i = str.indexOf(f, i + 1)) found.push([i, i + f.length]);
    }
    if (found.length < 2) return found;
    found.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
    const merged = [found[0]];
    for (let i = 1; i < found.length; i += 1) {
      const last = merged[merged.length - 1];
      if (found[i][0] < last[1]) last[1] = Math.max(last[1], found[i][1]);
      else merged.push(found[i]);
    }
    return merged;
  };

  const matcher = { spans };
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

const JSON_MASK = JSON.stringify(MASK);

function isLikelyJsonText(str) {
  const trimmed = str.trim();
  return (trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'));
}

// Replaces a numeric token inside JSON text without breaking JSON syntax: an unquoted JSON number
// value becomes "••••" instead of bare ••••.
function replaceNumericInJsonText(str, token, regex) {
  return str.replace(regex, (match, offset, full) => numericMaskAt(full, offset, match.length));
}

const JSON_NUMBER_RE = /^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/;
const isNumberChar = (c) => (c >= '0' && c <= '9') || c === '-' || c === '+' || c === '.' || c === 'e' || c === 'E';
const isJsonSpace = (c) => c === ' ' || c === '\t' || c === '\r' || c === '\n';

// The bare JSON number value around a match at [start, end) of JSON text, or null: the match is made of
// number characters, the run of number characters around it is a JSON number, and it stands as a value
// (after `:`, `[` or `,`, before `,`, `}` or `]`, with whitespace allowed between).
function jsonNumberTokenAt(full, start, end) {
  for (let i = start; i < end; i += 1) if (!isNumberChar(full[i])) return null;
  let ts = start;
  while (ts > 0 && isNumberChar(full[ts - 1])) ts -= 1;
  let te = end;
  while (te < full.length && isNumberChar(full[te])) te += 1;
  if (!JSON_NUMBER_RE.test(full.slice(ts, te))) return null;
  let i = ts - 1;
  while (i >= 0 && isJsonSpace(full[i])) i -= 1;
  let j = te;
  while (j < full.length && isJsonSpace(full[j])) j += 1;
  const before = i >= 0 ? full[i] : '';
  const after = j < full.length ? full[j] : '';
  if ((before === ':' || before === '[' || before === ',') && (after === ',' || after === '}' || after === ']')) {
    return { start: ts, end: te };
  }
  return null;
}

// The mask for a number at `offset` in JSON text: quoted when it stands as a JSON value.
function numericMaskAt(full, offset, length) {
  let i = offset - 1;
  while (i >= 0 && (full[i] === ' ' || full[i] === '\t' || full[i] === '\r' || full[i] === '\n')) i -= 1;
  let j = offset + length;
  while (j < full.length && (full[j] === ' ' || full[j] === '\t' || full[j] === '\r' || full[j] === '\n')) j += 1;
  const before = i >= 0 ? full[i] : '';
  const after = j < full.length ? full[j] : '';
  if ((before === ':' || before === '[' || before === ',') && (after === ',' || after === '}' || after === ']')) {
    return JSON_MASK;
  }
  return MASK;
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
        } else if (v.length >= 4) {
          rawSecrets.add(v);
        } else if (v.length >= 1) {
          shortSecrets.add(v);
        }
      }
    }
  };
  addIterable(secretValues, { ambient: false });
  addIterable(ambientValues, { ambient: true });

  // The patterns cover every other form of expandSecretVariants (plain, JSON, URL at any depth) and hex;
  // the base64 forms stay literal needles.
  const matcher = secretMatcher([...rawSecrets], [...rawSecrets].flatMap(base64Variants));
  const shortNeedles = [...shortSecrets].sort((a, b) => b.length - a.length);
  const shortNeedleSet = new Set(shortNeedles);
  const numericSecretSet = new Set();
  for (const s of [...rawSecrets, ...shortSecrets]) {
    const trimmed = s.trim();
    if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) {
      numericSecretSet.add(trimmed);
      const asNum = Number(trimmed);
      if (Number.isFinite(asNum)) numericSecretSet.add(String(asNum));
    }
  }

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
  // A base64/base64url token with P non-padding chars decodes to at most floor(3*P/4) bytes,
  // so no token shorter than ceil(4*minSecretBytes/3) non-padding chars can contain any secret.
  const minSecretBytes = rawSecretList.length > 0
    ? Math.min(...rawSecretList.map((s) => Buffer.byteLength(s, 'utf8')))
    : 0;
  const minBase64Chars = Math.max(16, Math.ceil((minSecretBytes * 4) / 3));
  const base64TokenRe = rawSecretList.length > 0 && minBase64Chars <= 4096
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
      if (decodedStd) {
        for (const s of rawSecretList) {
          if (decodedStd.includes(s)) return MASK;
        }
      }
      if (token.includes('-') || token.includes('_')) {
        const decodedUrl = tryDecode('base64url');
        if (decodedUrl) {
          for (const s of rawSecretList) {
            if (decodedUrl.includes(s)) return MASK;
          }
        }
      }
      return token;
    });
  };

  const redactString = (str) => {
    let out = str;
    const jsonLike = isLikelyJsonText(out);
    if (matcher) {
      const spans = matcher.spans(out);
      if (spans.length > 0) {
        let masked = '';
        let last = 0;
        for (let k = 0; k < spans.length; k += 1) {
          const [start, end] = spans[k];
          const token = jsonLike ? jsonNumberTokenAt(out, start, end) : null;
          if (token && token.start >= last) {
            // A match inside a bare JSON number: the whole number becomes a JSON string of the masked
            // number (14829 -> "1••••"), so the JSON stays valid. Later matches in the same number join it.
            let inner = '';
            let at = token.start;
            for (; k < spans.length && spans[k][0] < token.end; k += 1) {
              inner += out.slice(at, spans[k][0]) + MASK;
              at = Math.min(spans[k][1], token.end);
            }
            k -= 1;
            masked += out.slice(last, token.start) + JSON.stringify(inner + out.slice(at, token.end));
            last = Math.max(token.end, spans[k][1]);
            continue;
          }
          masked += out.slice(last, start) + MASK;
          last = end;
        }
        out = masked + out.slice(last);
      }
    }
    if (rawSecretList.length > 0) {
      out = redactBase64Tokens(out);
    }
    if (shortNeedles.length > 0) {
      if (shortNeedleSet.has(out) || shortNeedleSet.has(out.trim())) {
        return MASK;
      }
      for (const { token, re } of shortMatchers) {
        if (out.includes(token)) {
          out = jsonLike && /^-?\d+(?:\.\d+)?$/.test(token)
            ? replaceNumericInJsonText(out, token, re)
            : out.replace(re, MASK);
        }
      }
    }
    return out;
  };

  const redact = (value) => {
    if (!hasSecrets) return value;
    const seen = new WeakMap();

    const visit = (node) => {
      if (typeof node === 'string') return redactString(node);
      if (typeof node === 'number') {
        if (Number.isFinite(node)) {
          const s = String(node);
          if (shortNeedleSet.has(s) || numericSecretSet.has(s)) {
            return MASK;
          }
        }
        return node;
      }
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
// (lib/secret-kinds.mjs). `known`: to mask them only (a secret that stays in 1Password is not read for that).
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
