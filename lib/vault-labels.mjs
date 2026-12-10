// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The words that a person reads for a Vault item. A key such as capture_<32 hex> is a machine name: it stays in
// machine fields (keys, referencedSecrets[].key), and every title, notice, card and error names the item by its
// label (its description), as the Vault page does.

import { looksLikeSecret } from './memory.mjs';
import { CAPTURE_KEY_RE, DEFAULT_VAULT_LABEL } from './vault-intake.mjs';

// The characters of a label of a captured item (loop__save capture).
export const VAULT_LABEL_RE = /^[a-z0-9][a-z0-9 _.()-]{0,63}$/i;
export const VAULT_LABEL_MAX = 64;
// The label that Loop gives an item when it has no other.
export { DEFAULT_VAULT_LABEL };

const TYPE_WORDS = Object.freeze({ api_key: 'API key', login: 'login', payment: 'payment card', note: 'note' });
const NAME_MAX = 80;

function oneLine(text, max) {
  return String(text ?? '')
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max)
    .trim();
}

/**
 * A label in the characters of a Vault label, from what a person or an agent wrote ("Boat: dev key (prod/staging)",
 * "Clé de Matt"). Gives { label, adjusted }: `adjusted` is true when the label is not the text as it was given.
 * A text that looks like a secret, or that holds `value`, never becomes a label: the label is then the default one.
 */
export function normalizeVaultLabel(raw, { value = '' } = {}) {
  const given = oneLine(raw, 400);
  if (!given) return { label: DEFAULT_VAULT_LABEL, adjusted: false };
  if (looksLikeSecret(given) || (value && given.includes(value))) return { label: DEFAULT_VAULT_LABEL, adjusted: true };
  const label = given
    .normalize('NFKD')
    .replace(/[̀-ͯ]/g, '')
    .replace(/['’`]+/g, '')
    .replace(/[^a-z0-9 _.()-]+/gi, ' ')
    .replace(/\s+/g, ' ')
    .replace(/^[^a-z0-9]+/i, '')
    .slice(0, VAULT_LABEL_MAX)
    .trim();
  if (!label || !VAULT_LABEL_RE.test(label) || looksLikeSecret(label)) return { label: DEFAULT_VAULT_LABEL, adjusted: true };
  return { label, adjusted: label !== given };
}

/**
 * The name of a Vault item for a person: its label, else the key that a person chose (GITHUB_TOKEN), else its kind
 * ("a saved API key"). Never a capture key.
 */
export function vaultItemDisplayName(meta, key = '') {
  const label = oneLine(meta?.description, NAME_MAX);
  if (label && label.toLowerCase() !== DEFAULT_VAULT_LABEL.toLowerCase()) return label;
  const own = String(meta?.key || key || '');
  if (own && !CAPTURE_KEY_RE.test(own) && !own.startsWith('capture_')) return oneLine(own, NAME_MAX);
  return `a saved ${TYPE_WORDS[meta?.type] || 'key'}`;
}

/** The items of these keys with their names: [{ key, label, type? }], in the order of the keys. */
export async function describeSecretRefs(vault, keys) {
  const out = [];
  for (const key of [...new Set(Array.isArray(keys) ? keys : [])]) {
    if (typeof key !== 'string' || !key) continue;
    const meta = vault && typeof vault.getMeta === 'function' ? await vault.getMeta(key).catch(() => null) : null;
    out.push({ key, label: vaultItemDisplayName(meta, key), ...(meta?.type ? { type: meta.type } : {}) });
  }
  return out;
}

/** The names of described items in one phrase: "Boat.dev API key", or "Boat.dev API key" and "GitHub token". */
export function secretNamesText(items) {
  const names = [...new Set((Array.isArray(items) ? items : []).map((item) => (typeof item === 'string' ? item : item?.label)).filter(Boolean))];
  const quoted = names.map((name) => (name.startsWith('a saved ') ? name : `"${name}"`));
  if (quoted.length <= 1) return quoted[0] || 'a saved key';
  return `${quoted.slice(0, -1).join(', ')} and ${quoted.at(-1)}`;
}

/**
 * These items at the start of a sentence: 'The saved key "Boat.dev API key"', 'The saved keys "A" and "B"', or
 * 'A saved API key' for one item without a name.
 */
export function savedKeysPhrase(items) {
  const names = [...new Set((Array.isArray(items) ? items : []).map((item) => (typeof item === 'string' ? item : item?.label)).filter(Boolean))];
  if (names.length === 0) return 'A saved key';
  if (names.length === 1 && names[0].startsWith('a saved ')) return `A saved ${names[0].slice('a saved '.length)}`;
  return `The saved ${names.length === 1 ? 'key' : 'keys'} ${secretNamesText(names)}`;
}
