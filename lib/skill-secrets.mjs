// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// A key in the text of a skill. Every agent, and every person who gets a copy of the skill, would read it. So Loop
// saves no skill with a key in it: the key goes to the Vault, and the skill has its name there, {{vault:STRIPE_KEY}}.

import { containsSecretValue, secretsIn } from './memory.mjs';
import { readSecrets } from './secret-refs.mjs';

const refusal = (code, message) => Object.assign(new Error(message), { status: 422, code });

/** Whether one of these texts has a key in it. A value that is not a text does not count. */
export const hasSecret = (texts) => texts.some((text) => typeof text === 'string' && containsSecretValue(text));
/**
 * The texts that the bytes of a file can be. A file that is no clean UTF-8 (one NUL, one wrong byte) can hold a key
 * all the same: Loop reads it as UTF-8 and as Latin-1, each with and without its NUL bytes.
 */
export const textsOfBytes = (buffer) => [buffer.toString('utf8'), buffer.toString('latin1')].flatMap((text) => (text.includes('\0') ? [text, text.replaceAll('\0', '')] : [text]));
/** Whether one of these files, as bytes, has a key in it. */
export const hasSecretInBytes = (buffers) => buffers.some((buffer) => hasSecret(textsOfBytes(buffer)));
export const secretInSkill = () => refusal('SECRET_IN_SKILL', 'There is a key in it. Put it in your Vault.');

// What a key is of, by its look.
const KEYS = [
  [/^sk-ant-/, 'Anthropic'], [/^sk-or-/, 'OpenRouter'], [/^sk-/, 'OpenAI'], [/^(?:sk|rk|pk)_(?:live|test)_|^whsec_/, 'Stripe'],
  [/^(?:gh[opsur]_|github_pat_)/, 'GitHub'], [/^xox/, 'Slack'], [/^npm_/, 'npm'], [/^pypi-/, 'PyPI'], [/^hf_/, 'Hugging Face'], [/^xai-/, 'xAI'],
  [/^SG\./, 'SendGrid'], [/^AIza/, 'Google'], [/^AKIA/, 'AWS'], [/^loop_/, 'Loop'], [/^[a-z+]+:\/\//i, 'Database'],
];
function nameOf({ value, word }, skill) {
  const app = KEYS.find(([look]) => look.test(value))?.[1];
  if (app) return app;
  const kind = /pass/i.test(word) ? 'password' : /private/i.test(word) ? 'private key' : 'key';
  return skill ? `${skill} ${kind}` : kind[0].toUpperCase() + kind.slice(1);
}
const keyName = (name) => name.normalize('NFKD').replace(/[^A-Za-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 80).toUpperCase() || 'SECRET';

/**
 * Puts the keys of these texts in the Vault: { texts, keys }, the same texts with their names, and the names. A key
 * that the Vault has already keeps its name. Throws, and puts nothing in the Vault, when a secret would stay.
 */
export async function secretsToVault(texts, { vault, skill = '', profiles }) {
  const found = new Map(); // value → what the text calls it
  for (const text of texts) for (const secret of secretsIn(text)) if (!found.has(secret.value)) found.set(secret.value, secret);
  const take = (text, keyOf) => [...found.keys()].sort((a, b) => b.length - a.length).reduce((out, value) => out.replaceAll(value, () => keyOf(value)), text);
  if (texts.some((text) => containsSecretValue(take(text, () => '{{vault:X}}')))) throw refusal('SECRET_STAYS', 'Loop cannot take this secret out. Take it out of the text, and put it in your Vault.');

  const there = await vault.list({ includeInternal: true });
  const ofAgents = there.filter((item) => item.kind !== 'connection_auth' && !item.key.startsWith('conn_')).map((item) => item.key); // the token of an app is only for that app
  const known = new Map([...(await readSecrets(vault, ofAgents, { known: true }))].map(([key, value]) => [value, key]));
  const taken = new Set(there.flatMap((item) => [item.key.toUpperCase(), String(item.description || '').toUpperCase()]));
  for (const [value, secret] of found) {
    if (known.has(value)) continue;
    const name = nameOf(secret, skill);
    let description = name;
    let key = '';
    for (let n = 1; !key || taken.has(key) || taken.has(description.toUpperCase()); n += 1) { // "OpenAI", "OpenAI 2"
      description = n === 1 ? name : `${name} ${n}`;
      key = keyName(/key|password/i.test(name) ? description : `${name} key${n === 1 ? '' : ` ${n}`}`);
    }
    await vault.set(key, value, { description, type: 'api_key', createOnly: true, ...(profiles ? { profiles } : {}) });
    taken.add(key).add(description.toUpperCase());
    known.set(value, key);
  }
  return { texts: texts.map((text) => take(text, (value) => `{{vault:${known.get(value)}}}`)), keys: [...found.keys()].map((value) => known.get(value)) };
}
