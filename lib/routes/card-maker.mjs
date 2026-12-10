// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The Vault page "A card for one payment" (lib/card-maker.mjs):
//   GET    /api/vault/sources/privacy         is it connected; with ?key= what happened with that card
//   POST   /api/vault/sources/privacy         connects it: { apiKey }
//   DELETE /api/vault/sources/privacy         disconnects it (the cards stay in the Vault)
//   POST   /api/vault/sources/privacy/cards   makes a card: { dollars, memo?, allowedSinks?, password? }
//   DELETE /api/vault/sources/privacy/cards   closes a card, and takes it out of the Vault: { key, password? } → { closed }

import { randomBytes } from 'node:crypto';
import {
  MAX_DOLLARS,
  cardError,
  cardMakerState,
  cardNow,
  changeCardMakerState,
  checkKey,
  closeAndDeleteCard,
  closeCard,
  madeCards,
  makeCard,
} from '../card-maker.mjs';
import { readJsonBody, sendJson } from '../http/transport.mjs';
import { validateAllowedSinks } from '../sink.mjs';
import { isProtectedVaultItem } from './vault-protection.mjs';

export { madeCards };

const bad = (message) => Object.assign(new Error(message), { status: 400 });
const brandOf = (number) => (number[0] === '4' ? 'Visa' : number[0] === '5' || number[0] === '2' ? 'Mastercard' : 'Card');

export async function handleCardMakerRoute(req, res, { pathname, method, url, vault, owner, policyStore, guardPasswordRefusal, broadcastSse }) {
  const whole = pathname === '/api/vault/sources/privacy';
  const cards = pathname === '/api/vault/sources/privacy/cards';
  if (!whole && !cards) return false;
  const { apiKey, cards: made } = await cardMakerState(vault);
  const cardOf = (key) => {
    if (!Object.hasOwn(made, key)) throw Object.assign(new Error('This is not a card for one payment.'), { status: 404 });
    return made[key];
  };
  const changed = () => broadcastSse('vault', { at: Date.now() });

  async function answer() {
    if (method === 'GET' && whole) {
      const key = url.searchParams.get('key');
      if (!key) return { connected: Boolean(apiKey) };
      const card = cardOf(key);
      if (!apiKey) throw cardError('no_key');
      return { dollars: card.dollars, ...(await cardNow(apiKey, card.id)) };
    }
    const body = await readJsonBody(req);

    if (method === 'POST' && whole) {
      const mine = String(body.apiKey || '').trim();
      if (!/^[\x21-\x7e]{8,200}$/.test(mine)) throw cardError('bad_key');
      await checkKey(mine);
      await changeCardMakerState(vault, (state) => { state.apiKey = mine; });
      return { connected: true };
    }
    if (method === 'DELETE' && whole) {
      await changeCardMakerState(vault, (state) => { state.apiKey = ''; });
      return { connected: false };
    }

    if (method === 'POST' && cards) {
      if (!apiKey) throw cardError('no_key');
      const dollars = Number(body.dollars);
      if (!Number.isInteger(dollars) || dollars < 1 || dollars > MAX_DOLLARS) throw bad(`Type a whole number of dollars, from 1 to ${MAX_DOLLARS.toLocaleString('en-US')}.`);
      const allowedSinks = validateAllowedSinks(body.allowedSinks || []);
      // New money for an agent: the PIN, if the owner has one.
      const refusal = (await owner.hasPin()) ? await guardPasswordRefusal(body, 'vault:card') : null;
      if (refusal) {
        sendJson(res, refusal.status, refusal.body);
        return null;
      }
      const card = await makeCard(apiKey, { memo: String(body.memo || 'Loop').slice(0, 50), dollars });
      const lastFour = card.number.slice(-4);
      const key = `CARD_${randomBytes(16).toString('hex')}`;
      const value = JSON.stringify({ number: card.number, expiryMonth: card.month, expiryYear: card.year, cvv: card.cvv, billingZip: '', lastFour });
      let secret;
      let savedInVault = false;
      try {
        // The owner says who pays, where and how much: Loop does not ask again at the payment.
        secret = await vault.set(key, value, { type: 'payment', description: `${brandOf(card.number)} ${lastFour}`, approval: 'auto', allowedSinks, createOnly: true });
        savedInVault = true;
        await changeCardMakerState(vault, (state) => { state.cards[key] = { id: card.id, dollars }; });
      } catch (err) {
        if (savedInVault) await vault.delete(key).catch(() => {});
        await closeCard(apiKey, card.id).catch(() => {}); // a card that nobody can find must not stay open
        throw err;
      }
      changed();
      return { secret: { ...secret, once: dollars } };
    }
    if (method === 'DELETE' && cards) {
      const key = String(body.key || '');
      cardOf(key);
      // A card on Guard goes only with the PIN, as each other secret on Guard (DELETE /api/vault/:key).
      const refusal = isProtectedVaultItem(await policyStore.get(), await vault.getMeta(key)) ? await guardPasswordRefusal(body, `vault:${key}`) : null;
      if (refusal) {
        sendJson(res, refusal.status, refusal.body);
        return null;
      }
      const removed = await closeAndDeleteCard(vault, key);
      if (!removed) throw Object.assign(new Error('This is not a card for one payment.'), { status: 404 });
      changed();
      return { closed: removed.closed }; // Privacy.com is not connected any more: the owner closes it there
    }
    return undefined;
  }

  try {
    const out = await answer();
    if (out === undefined) return false;
    if (out) sendJson(res, 200, out);
  } catch (err) {
    if (err?.code !== 'CARD_MAKER') throw err;
    sendJson(res, err.status, { code: `card_${err.reason}`, error: err.message });
  }
  return true;
}
