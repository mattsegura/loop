// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Agents refer to Vault secrets by name as {{vault:KEY}} inside tool arguments.
// Loop swaps in the real value just before calling the upstream tool and masks
// any copy of it in what comes back, so agents never see secret values.

import { normalizeEncodedVaultRefs } from './api-common.mjs';

export const VAULT_KEY_PATTERN = /^[A-Za-z0-9_.-]{1,100}$/;
export const PLACEHOLDER_RE = /\{\{vault:([A-Za-z0-9_.-]{1,100})\}\}/g;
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

function createPlaceholderRegex() {
  return new RegExp(PLACEHOLDER_RE.source, 'g');
}

export function findSecretRefs(value) {
  const keys = new Set();
  const seen = new WeakSet();
  const scanString = (str) => {
    if (!str.includes('{{vault:')) return;
    for (const m of str.matchAll(createPlaceholderRegex())) {
      keys.add(m[1]);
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

export function fillSecretRefs(value, values) {
  if (!values || typeof values.has !== 'function') return value;
  const seen = new WeakMap();
  const replaceString = (str) => {
    if (!str.includes('{{vault:')) return str;
    return str.replace(createPlaceholderRegex(), (match, key) => {
      if (isInternalVaultKey(key) || !values.has(key)) return match;
      const replacement = values.get(key);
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
        setOwnProp(out, k, visit(v));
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
  if (secret.length >= 6) {
    const buf = Buffer.from(secret, 'utf8');
    add(buf.toString('base64'));
    add(buf.toString('base64url'));
  }

  return [...variants];
}

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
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

export function createRedactor(secretValues) {
  const rawSecrets = new Set();
  const shortSecrets = new Set();
  if (
    secretValues &&
    typeof secretValues !== 'string' &&
    typeof secretValues[Symbol.iterator] === 'function'
  ) {
    for (const value of secretValues) {
      if (typeof value !== 'string') continue;
      for (const v of secretPartsOf(value)) {
        if (v.length >= 4) {
          rawSecrets.add(v);
        } else if (v.length >= 1) {
          shortSecrets.add(v);
        }
      }
    }
  }

  const allVariants = new Set();
  for (const s of rawSecrets) {
    for (const variant of expandSecretVariants(s)) {
      allVariants.add(variant);
    }
  }

  const needles = [...allVariants].sort((a, b) => b.length - a.length);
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

  const hasSecrets = needles.length > 0 || shortNeedles.length > 0;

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
    for (const needle of needles) {
      if (out.includes(needle)) out = out.split(needle).join(MASK);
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
          out = out.replace(re, MASK);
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
// (lib/secret-kinds.mjs).
export async function readSecrets(vault, keys, { allowInternal = false, forConnection = false } = {}) {
  const values = new Map();
  if (!vault || !keys) return values;
  for (const key of keys) {
    if (typeof key !== 'string' || !key) continue;
    if (!allowInternal && isInternalVaultKey(key)) continue;
    if (values.has(key)) continue;
    const read = forConnection && typeof vault.getForConnection === 'function' ? vault.getForConnection(key) : vault.get(key);
    const v = await read.catch((err) => {
      if (err?.code === 'VAULT_ARG_ONLY' || err?.code === 'GUEST_CREDENTIAL_LOCKED') throw err;
      return null;
    });
    if (v !== null && v !== undefined) values.set(key, v);
  }
  return values;
}
