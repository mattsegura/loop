// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Agent config-file parsers (JSONC and TOML 1.0). Pure, dependency-free primitives
// shared by the Loop Connect kernel (installing its MCP entry into agent configs)
// and the gateway's MCP importers.

/* ---------------- JSONC (comments + trailing commas) ---------------- */

export function stripUtf8Bom(text) {
  const s = String(text ?? '');
  return s.startsWith('\uFEFF') ? s.slice(1) : s;
}

export function parseJsonc(text) {
  const src = stripUtf8Bom(text);
  let out = '';
  let i = 0;
  let inString = false;
  while (i < src.length) {
    const ch = src[i];
    if (inString) {
      out += ch;
      if (ch === '\\' && i + 1 < src.length) {
        out += src[i + 1];
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
    } else if (ch === '/' && src[i + 1] === '/') {
      while (i < src.length && src[i] !== '\n') i += 1;
    } else if (ch === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < src.length && !(src[i] === '*' && src[i + 1] === '/')) i += 1;
      i += 2;
    } else {
      out += ch;
      i += 1;
    }
  }
  // Remove trailing commas (outside strings) before a closing bracket.
  let cleaned = '';
  inString = false;
  for (let j = 0; j < out.length; j += 1) {
    const ch = out[j];
    if (inString) {
      cleaned += ch;
      if (ch === '\\') {
        cleaned += out[j + 1] ?? '';
        j += 1;
      } else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      cleaned += ch;
      continue;
    }
    if (ch === ',') {
      let k = j + 1;
      while (k < out.length && /\s/.test(out[k])) k += 1;
      if (out[k] === '}' || out[k] === ']') continue;
    }
    cleaned += ch;
  }
  return JSON.parse(cleaned);
}

/* ---------------- TOML 1.0 parser (G6-23) ---------------- */

const FORBIDDEN_TOML_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const TOML_BASIC_ESCAPES = Object.freeze({
  b: '\b',
  t: '\t',
  n: '\n',
  f: '\f',
  r: '\r',
  '"': '"',
  '\\': '\\',
});

const TOML_HEX_INT_RE = /^0x[0-9a-fA-F](?:_?[0-9a-fA-F])*$/;
const TOML_OCT_INT_RE = /^0o[0-7](?:_?[0-7])*$/;
const TOML_BIN_INT_RE = /^0b[01](?:_?[01])*$/;
const TOML_DEC_NUM_RE = /^[+-]?\d(?:_?\d)*(?:\.\d(?:_?\d)*)?(?:[eE][+-]?\d(?:_?\d)*)?$/;
const TOML_DATE_ONLY_RE = /^\d{4}-\d{2}-\d{2}$/;
const TOML_DATETIME_RE =
  /^\d{4}-\d{2}-\d{2}(?:[Tt ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:[Zz]|[+-]\d{2}:\d{2})?)?$/;
const TOML_LOCAL_TIME_RE = /^\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?$/;

class TomlUnsupportedValueError extends Error {
  constructor(message) {
    super(message);
    this.degradable = true;
  }
}

function toPlainTomlValue(value) {
  if (Array.isArray(value)) return value.map(toPlainTomlValue);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (FORBIDDEN_TOML_KEYS.has(k)) continue;
      out[k] = toPlainTomlValue(v);
    }
    return out;
  }
  return value;
}

export function parseTomlLite(text, { strict = false } = {}) {
  const src = stripUtf8Bom(text);
  const root = Object.create(null);
  let pos = 0;
  let current = root;

  const fail = (msg) => {
    const line = src.slice(0, pos).split('\n').length;
    throw new Error(`TOML parse error on line ${line}: ${msg}`);
  };
  const failUnsupported = (msg) => {
    const line = src.slice(0, pos).split('\n').length;
    throw new TomlUnsupportedValueError(`TOML parse error on line ${line}: ${msg}`);
  };
  const assertSafeKey = (key) => {
    if (FORBIDDEN_TOML_KEYS.has(key)) fail(`Forbidden key name "${key}"`);
  };
  const peek = (n = 0) => src[pos + n];
  const skipWs = () => {
    while (pos < src.length && (src[pos] === ' ' || src[pos] === '\t')) pos += 1;
  };
  const skipComment = () => {
    if (peek() === '#') while (pos < src.length && src[pos] !== '\n') pos += 1;
  };
  const skipWsNl = () => {
    for (;;) {
      skipWs();
      skipComment();
      if (peek() === '\n' || peek() === '\r') pos += 1;
      else break;
    }
  };
  const skipToEol = () => {
    while (pos < src.length && src[pos] !== '\n' && src[pos] !== '\r') pos += 1;
  };

  function decodeTomlEscape() {
    const esc = src[pos + 1];
    if (esc !== undefined && Object.hasOwn(TOML_BASIC_ESCAPES, esc)) {
      pos += 2;
      return TOML_BASIC_ESCAPES[esc];
    }
    if (esc === 'u' || esc === 'U') {
      const len = esc === 'u' ? 4 : 8;
      const hex = src.slice(pos + 2, pos + 2 + len);
      if (hex.length !== len || !/^[0-9a-fA-F]+$/.test(hex)) {
        fail(`bad unicode escape \\${esc}${hex}`);
      }
      const cp = parseInt(hex, 16);
      if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
        fail(`invalid unicode scalar value \\${esc}${hex}`);
      }
      pos += 2 + len;
      return String.fromCodePoint(cp);
    }
    return fail(`bad escape \\${esc}`);
  }

  function parseBasicString() {
    pos += 1;
    let out = '';
    while (pos < src.length) {
      const ch = src[pos];
      if (ch === '"') {
        pos += 1;
        return out;
      }
      if (ch === '\n' || ch === '\r') fail('newline in string');
      if (ch === '\\') {
        out += decodeTomlEscape();
        continue;
      }
      out += ch;
      pos += 1;
    }
    return fail('unterminated string');
  }

  function parseMultilineBasicString() {
    pos += 3;
    if (src[pos] === '\r' && src[pos + 1] === '\n') pos += 2;
    else if (src[pos] === '\n') pos += 1;

    let out = '';
    while (pos < src.length) {
      const ch = src[pos];
      if (ch === '\\') {
        // TOML line-ending backslash trims optional spaces/tabs, newline, and subsequent whitespace.
        let look = pos + 1;
        while (look < src.length && (src[look] === ' ' || src[look] === '\t')) look += 1;
        if (src[look] === '\r' || src[look] === '\n') {
          pos = look;
          while (
            pos < src.length &&
            (src[pos] === ' ' || src[pos] === '\t' || src[pos] === '\r' || src[pos] === '\n')
          ) {
            pos += 1;
          }
          continue;
        }
        out += decodeTomlEscape();
        continue;
      }
      if (ch === '"') {
        let qCount = 0;
        while (src[pos + qCount] === '"') qCount += 1;
        if (qCount < 3) {
          out += '"'.repeat(qCount);
          pos += qCount;
          continue;
        }
        if (qCount <= 5) {
          out += '"'.repeat(qCount - 3);
          pos += qCount;
          return out;
        }
        fail('too many consecutive quotes in multi-line basic string');
      }
      out += ch;
      pos += 1;
    }
    return fail('unterminated multi-line string');
  }

  function parseMultilineLiteralString() {
    pos += 3;
    if (src[pos] === '\r' && src[pos + 1] === '\n') pos += 2;
    else if (src[pos] === '\n') pos += 1;

    let out = '';
    while (pos < src.length) {
      if (src[pos] === "'") {
        let qCount = 0;
        while (src[pos + qCount] === "'") qCount += 1;
        if (qCount < 3) {
          out += "'".repeat(qCount);
          pos += qCount;
          continue;
        }
        if (qCount <= 5) {
          out += "'".repeat(qCount - 3);
          pos += qCount;
          return out;
        }
        fail('too many consecutive quotes in multi-line literal string');
      }
      out += src[pos];
      pos += 1;
    }
    return fail('unterminated multi-line string');
  }

  function parseLiteralString() {
    pos += 1;
    const end = src.indexOf("'", pos);
    if (end === -1) fail('unterminated literal string');
    const out = src.slice(pos, end);
    if (out.includes('\n') || out.includes('\r')) fail('newline in literal string');
    pos = end + 1;
    return out;
  }

  function parseKeySegment() {
    skipWs();
    if (peek() === '"') return parseBasicString();
    if (peek() === "'") return parseLiteralString();
    const start = pos;
    while (pos < src.length && /[A-Za-z0-9_-]/.test(src[pos])) pos += 1;
    if (pos === start) fail('expected a key');
    return src.slice(start, pos);
  }

  function parseKeyPath() {
    const parts = [parseKeySegment()];
    skipWs();
    while (peek() === '.') {
      pos += 1;
      parts.push(parseKeySegment());
      skipWs();
    }
    return parts;
  }

  function parseValue() {
    skipWs();
    const ch = peek();
    if (ch === '"') return src.startsWith('"""', pos) ? parseMultilineBasicString() : parseBasicString();
    if (ch === "'") return src.startsWith("'''", pos) ? parseMultilineLiteralString() : parseLiteralString();
    if (ch === '[') {
      pos += 1;
      const arr = [];
      for (;;) {
        skipWsNl();
        if (peek() === ']') {
          pos += 1;
          return arr;
        }
        arr.push(parseValue());
        skipWsNl();
        if (peek() === ',') pos += 1;
        else if (peek() === ']') {
          pos += 1;
          return arr;
        } else fail('expected , or ] in array');
      }
    }
    if (ch === '{') {
      pos += 1;
      const obj = Object.create(null);
      skipWsNl();
      if (peek() === '}') {
        pos += 1;
        return obj;
      }
      for (;;) {
        skipWsNl();
        if (peek() === '}') {
          pos += 1;
          return obj;
        }
        const keys = parseKeyPath();
        skipWs();
        if (peek() !== '=') fail('expected = in inline table');
        pos += 1;
        setPath(obj, keys, parseValue());
        skipWsNl();
        if (peek() === ',') {
          pos += 1;
          continue;
        }
        if (peek() === '}') {
          pos += 1;
          return obj;
        }
        fail('expected , or } in inline table');
      }
    }
    const start = pos;
    while (pos < src.length && !/[\s,\]}#]/.test(src[pos])) pos += 1;
    let word = src.slice(start, pos);
    if (!word) fail('expected a value');

    // TOML 1.0 allows a single space separator between date and time in datetimes.
    if (
      TOML_DATE_ONLY_RE.test(word) &&
      src[pos] === ' ' &&
      /^\d{2}:\d{2}/.test(src.slice(pos + 1, pos + 6))
    ) {
      const timeStart = pos + 1;
      let tPos = timeStart;
      while (tPos < src.length && !/[\s,\]}#]/.test(src[tPos])) tPos += 1;
      const combined = `${word} ${src.slice(timeStart, tPos)}`;
      if (TOML_DATETIME_RE.test(combined)) {
        pos = tPos;
        return combined;
      }
    }

    if (word === 'true') return true;
    if (word === 'false') return false;
    if (TOML_HEX_INT_RE.test(word)) return parseInt(word.slice(2).replace(/_/g, ''), 16);
    if (TOML_OCT_INT_RE.test(word)) return parseInt(word.slice(2).replace(/_/g, ''), 8);
    if (TOML_BIN_INT_RE.test(word)) return parseInt(word.slice(2).replace(/_/g, ''), 2);
    if (TOML_DEC_NUM_RE.test(word)) return Number(word.replace(/_/g, ''));
    if (TOML_DATETIME_RE.test(word) || TOML_LOCAL_TIME_RE.test(word)) return word;
    if (word === 'inf' || word === '+inf') return Infinity;
    if (word === '-inf') return -Infinity;
    if (word === 'nan' || word === '+nan' || word === '-nan') return NaN;
    return failUnsupported(`unsupported value "${word}"`);
  }

  function setPath(obj, keys, value) {
    for (const k of keys) assertSafeKey(k);
    let target = obj;
    for (const k of keys.slice(0, -1)) {
      if (!Object.hasOwn(target, k)) target[k] = Object.create(null);
      if (typeof target[k] !== 'object' || target[k] === null || Array.isArray(target[k])) {
        fail(`key "${k}" is not a table`);
      }
      target = target[k];
    }
    target[keys[keys.length - 1]] = value;
  }

  function tableAt(keys, isArray) {
    for (const k of keys) assertSafeKey(k);
    let target = root;
    keys.forEach((k, idx) => {
      const last = idx === keys.length - 1;
      if (last && isArray) {
        if (!Array.isArray(target[k])) target[k] = [];
        const next = Object.create(null);
        target[k].push(next);
        target = next;
        return;
      }
      if (!Object.hasOwn(target, k)) target[k] = Object.create(null);
      if (typeof target[k] !== 'object' || target[k] === null) fail(`key "${k}" is not a table`);
      if (Array.isArray(target[k])) target = target[k][target[k].length - 1];
      else target = target[k];
    });
    return target;
  }

  while (pos < src.length) {
    skipWsNl();
    if (pos >= src.length) break;
    if (peek() === '[') {
      const isArray = peek(1) === '[';
      pos += isArray ? 2 : 1;
      const keys = parseKeyPath();
      skipWs();
      if (isArray ? !src.startsWith(']]', pos) : peek() !== ']') fail('expected ]');
      pos += isArray ? 2 : 1;
      current = tableAt(keys, isArray);
    } else {
      const keys = parseKeyPath();
      for (const k of keys) assertSafeKey(k);
      skipWs();
      if (peek() !== '=') fail('expected =');
      pos += 1;
      try {
        const val = parseValue();
        setPath(current, keys, val);
      } catch (err) {
        if (!strict && err?.degradable) {
          // G6-23: Degrade per-key on exotic unsupported values instead of rejecting the entire file.
          skipToEol();
        } else {
          throw err;
        }
      }
    }
    skipWs();
    skipComment();
    if (pos < src.length && peek() !== '\n' && peek() !== '\r') fail('expected end of line');
  }
  return toPlainTomlValue(root);
}

export const parseToml = parseTomlLite;
