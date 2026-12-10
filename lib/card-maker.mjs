// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// A card for one payment. The owner's own account at Privacy.com makes it: an agent pays with it one time, up to an
// amount, and then Privacy.com closes it. The number of the owner's real card is never in it.

import { createSafeFetch } from './outbound-policy.mjs';

const ORIGIN = 'https://api.privacy.com';
const TIME_LIMIT_MS = 20_000;
export const MAX_DOLLARS = 10_000;

const WORDS = {
  no_key: 'Connect Privacy.com first.',
  bad_key: 'Privacy.com does not take this key.',
  no_number: 'Your plan at Privacy.com does not give the number of a card to Loop. Loop closed the new card.',
  failed: 'Privacy.com did not answer. Try again in a moment.',
};
export const cardError = (reason, message = WORDS[reason]) => Object.assign(new Error(message), { code: 'CARD_MAKER', reason, status: reason === 'failed' ? 502 : 409 });

const send = createSafeFetch({ allowedOrigin: ORIGIN, maxResponseBytes: 256 * 1024 });

async function ask(key, method, path, body) {
  let res;
  let got;
  try {
    res = await send(`${ORIGIN}/v1${path}`, {
      method,
      headers: { accept: 'application/json', authorization: `api-key ${key}`, ...(body ? { 'content-type': 'application/json' } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}),
      signal: AbortSignal.timeout(TIME_LIMIT_MS),
    });
    got = await res.json().catch(() => null);
  } catch {
    throw cardError('failed');
  }
  if (res.ok && got) return got;
  if (res.status === 401 || res.status === 403) throw cardError('bad_key');
  const said = typeof got?.message === 'string' ? got.message.replace(/\s+/g, ' ').trim().slice(0, 160) : '';
  throw cardError('refused', said ? `Privacy.com says: ${said}` : WORDS.failed);
}

/** Throws when Privacy.com does not take this key. */
export const checkKey = (key) => ask(key, 'GET', '/cards?page_size=1');

export const closeCard = (key, id) => ask(key, 'PATCH', `/cards/${encodeURIComponent(id)}`, { state: 'CLOSED' });

/** → { id, number, cvv, month: '08', year: '29' } */
export async function makeCard(key, { memo, dollars }) {
  const card = await ask(key, 'POST', '/cards', { type: 'SINGLE_USE', memo, spend_limit: dollars * 100, spend_limit_duration: 'TRANSACTION', state: 'OPEN' });
  const id = String(card.token || '');
  const number = String(card.pan || '');
  if (!/^\d{12,19}$/.test(number) || !/^\d{3,4}$/.test(String(card.cvv || ''))) {
    if (id) await closeCard(key, id).catch(() => {});
    throw cardError('no_number');
  }
  return { id, number, cvv: String(card.cvv), month: String(card.exp_month).padStart(2, '0'), year: String(card.exp_year).slice(-2) };
}

/** What happened with a card: { closed, paid: [{ dollars, shop }] } */
export async function cardNow(key, id) {
  const at = encodeURIComponent(id);
  const [card, { data }] = await Promise.all([ask(key, 'GET', `/cards/${at}`), ask(key, 'GET', `/transactions?card_token=${at}&page_size=10`)]);
  const centsOf = (t) => Number(t.amount) || Number(t.authorization_amount) || 0; // a payment that is not settled yet has only the second
  const paid = (Array.isArray(data) ? data : []).filter((t) => t?.result === 'APPROVED' && t.status !== 'VOIDED' && centsOf(t) > 0);
  return {
    closed: card.state === 'CLOSED',
    paid: paid.map((t) => ({ dollars: centsOf(t) / 100, shop: String(t.merchant?.descriptor || '').replace(/\s+/g, ' ').trim().slice(0, 60) })),
  };
}

const STATE_KEY = '__card_maker'; // the key of the owner's account, and the cards: { apiKey, cards: { KEY: { id, dollars } } }

export async function cardMakerState(vault) {
  try {
    const { apiKey = '', cards = {} } = JSON.parse((await vault.getInternal(STATE_KEY)) || '{}');
    return {
      apiKey: typeof apiKey === 'string' ? apiKey : '',
      cards: cards && typeof cards === 'object' && !Array.isArray(cards) ? cards : {},
    };
  } catch {
    return { apiKey: '', cards: {} };
  }
}

/** The cards for one payment in this Vault: { KEY: { id, dollars } } */
export const madeCards = async (vault) => (await cardMakerState(vault)).cards;

// One change after the other: two cards that are made at the same moment must both stay.
const turns = new WeakMap();
export function changeCardMakerState(vault, fn) {
  const next = (turns.get(vault) || Promise.resolve()).catch(() => {}).then(async () => {
    const state = await cardMakerState(vault);
    fn(state);
    await vault.set(STATE_KEY, JSON.stringify(state));
  });
  turns.set(vault, next);
  return next;
}

/**
 * Authoritative teardown for a single-use Privacy.com card tracked in `__card_maker`:
 * closes the remote card (when Privacy.com is connected and the card is still open),
 * deletes the secret directly from the Vault (without 30-day RemovedStore retention),
 * and removes its tracking record from `__card_maker`.
 * Returns `{ closed: boolean }` when `key` was tracked, or `null` when it is not a made card.
 */
export async function closeAndDeleteCard(vault, key, { close = closeCard, inspect = cardNow } = {}) {
  const { apiKey, cards } = await cardMakerState(vault);
  if (!Object.hasOwn(cards, key)) return null;
  const card = cards[key];
  if (apiKey && !(await inspect(apiKey, card.id)).closed) {
    await close(apiKey, card.id);
  }
  await vault.delete(key);
  await changeCardMakerState(vault, (state) => { delete state.cards[key]; });
  return { closed: Boolean(apiKey) };
}
