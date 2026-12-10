// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// "Each day, up to $50": the limit of a card of the Vault (`dayLimit`, in whole dollars). Loop counts what an agent
// says that it pays: the amount in the arguments of the call. A call with no amount, or with an amount that Loop
// cannot be sure of, asks the owner first (lib/mcp/execution-gateway.mjs). A day is a day of the computer that runs
// Loop.
//
// The count of a day stays in `card_days` after the day is over. Loop removes no row: a clock that goes back to a
// day that is past finds the count of that day, not a new limit. The cost is one small row for each card and each
// day with a payment. A count is never below zero.

import { openUnifiedWorkspaceDb, runWorkspaceTransaction } from './storage/workspace-db.mjs';

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS card_days (
  key TEXT NOT NULL,
  day TEXT NOT NULL,
  cents INTEGER NOT NULL,
  PRIMARY KEY (key, day)
);
`;
const db = (dir) => openUnifiedWorkspaceDb(dir, { initSql: SCHEMA_SQL });
const today = () => new Date().toLocaleDateString('en-CA'); // 2026-12-09

/** The cards of this call that have a limit. */
export const limitedCards = (metas) => metas.filter((meta) => meta.type === 'payment' && meta.dayLimit > 0);

// The names of arguments, in small letters and with nothing between their words: "total_amount" is totalamount.
const DOLLAR_NAMES = new Set(['amount', 'total', 'price', 'totalamount', 'totalprice']);
const CENT_NAME = /^(?:amount|total|price|totalamount|totalprice)(?:in)?cents$/;
// A name that can be about money. Loop does not know what an amount with another name adds to the total
// (a tip, a fee, the price of one of 50 things), so each of them makes the amount unknown.
const MONEY_NAME = /amount|price|total|cost|cents/;
const MONEY_WORDS = new Set(['fee', 'fees', 'tip', 'tips', 'tax', 'taxes', 'charge', 'charges', 'surcharge', 'sum', 'donation', 'shipping']);
const MANY_NAME = /quantity|qty/;
const NUMBER = String.raw`(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d{1,2})?`; // 12 · 12.50 · 1,000.50, and never 1.000 or 1.000,50
const DOLLARS = [new RegExp(`^\\$ ?(${NUMBER})$`), new RegExp(`^USD ?\\$?(${NUMBER})$`, 'i'), new RegExp(`^(${NUMBER}) ?USD$`, 'i')];
const MAX_DEPTH = 8;
const MAX_VALUES = 5000;

const CURRENCY_NAMES = new Set(['currency', 'currencycode', 'currencyiso']);
const ZERO_TEXT = /^\s*\$?\s*0+(?:\.0+)?\s*(?:usd)?\s*$/i;
const isMap = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const wordsOf = (key) => key.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/);
/** Does this value say nothing? Absent, false, empty, or explicit zero. Any other value fails closed. */
const saysNothing = (value) =>
  value === null ||
  value === undefined ||
  value === false ||
  value === '' ||
  value === 0 ||
  (typeof value === 'string' && ZERO_TEXT.test(value));

/** The currency in scope for an amount: 'USD', another code, '?' on conflict/invalid, or '' when none is there. */
function currencyBy(around, parentCurrency = '') {
  let resolved = parentCurrency;
  if (isMap(around)) {
    for (const [key, value] of Object.entries(around)) {
      const name = key.toLowerCase().replace(/[^a-z0-9]/g, '');
      if (!CURRENCY_NAMES.has(name)) continue;
      if (value === undefined || value === null) continue;
      if (typeof value !== 'string') return '?';
      const code = value.trim().toUpperCase();
      if (!code) continue;
      if (resolved && resolved !== code) return '?';
      resolved = code;
    }
  }
  return resolved;
}

/** "$1,000.50" → 100050. Only dollars of the United States in one clear form; null for all other texts. */
function dollarCents(value, currency) {
  if (currency && currency !== 'USD') return null;
  const text = String(value).trim();
  let number = DOLLARS.map((form) => form.exec(text)?.[1]).find(Boolean);
  // "48.00" next to `currency: "USD"`. With no decimals nobody knows if 2000 is dollars or cents.
  if (!number && currency === 'USD' && /^\d+\.\d{1,2}$/.test(text)) number = text;
  if (!number || (typeof value !== 'string' && typeof value !== 'number')) return null;
  const cents = Math.round(Number(number.replace(/,/g, '')) * 100);
  return Number.isSafeInteger(cents) && cents > 0 ? cents : null;
}

/** `amount_cents: 1250` next to `currency: "USD"` → 1250. */
function wholeCents(value, currency) {
  if (currency !== 'USD' || !/^\d+$/.test(String(value)) || (typeof value !== 'string' && typeof value !== 'number')) return null;
  const cents = Number(value);
  return Number.isSafeInteger(cents) && cents > 0 ? cents : null;
}

/**
 * What the call pays, in cents, from its arguments. null = Loop does not know it, and the owner gets the question.
 * Loop reads all the arguments, also those that the schema of the tool does not name and those in objects and
 * lists: a tool can read an amount that Loop did not. It knows the amount only when all of this is true:
 *  - each amount has a name that Loop knows (`amount`, `total`, `price`, `total_amount`, `total_price`, the same
 *    with `_cents`) and one clear form in dollars of the United States;
 *  - all amounts stand in one object and are the same amount;
 *  - nothing says "more than one" (`quantity`, `qty`), and no amount stands in a list of more than one thing.
 */
export function centsOf(toolName, args) {
  const found = []; // { cents, around }
  let values = 0;
  const walk = (node, depth, { inMoney = false, inList = false, parentCurrency = '' } = {}) => {
    values += 1;
    if (depth > MAX_DEPTH || values > MAX_VALUES) return false;
    if (typeof node === 'string' && /^\s*[[{]/.test(node)) { // arguments as a text of JSON
      try { return walk(JSON.parse(node), depth + 1, { inList, parentCurrency }); } catch { return true; }
    }
    if (Array.isArray(node)) return node.every((one) => walk(one, depth + 1, { inList: inList || node.length > 1, parentCurrency }));
    if (!isMap(node)) return true;
    const scopeCurrency = currencyBy(node, parentCurrency);
    if (scopeCurrency && scopeCurrency !== 'USD') return false;
    for (const [key, value] of Object.entries(node)) {
      const name = key.toLowerCase().replace(/[^a-z0-9]/g, '');
      if (MANY_NAME.test(name)) {
        if (!saysNothing(value) && !/^0*1(?:\.0+)?$/.test(String(value).trim())) return false;
        continue;
      }
      const isAmount = DOLLAR_NAMES.has(name) || (inMoney && name === 'value');
      const isMoney = isAmount || MONEY_NAME.test(name) || wordsOf(key).some((word) => MONEY_WORDS.has(word));
      if (!isMoney) {
        if (!walk(value, depth + 1, { inList, parentCurrency: scopeCurrency })) return false;
        continue;
      }
      if (saysNothing(value)) continue;
      if (isAmount && isMap(value)) { // { amount: { value: "48.00", currency: "USD" } }
        const before = found.length;
        if (!walk(value, depth + 1, { inMoney: true, inList, parentCurrency: scopeCurrency }) || found.length === before) return false;
        continue;
      }
      const cents = isAmount ? dollarCents(value, scopeCurrency) : CENT_NAME.test(name) ? wholeCents(value, scopeCurrency) : null;
      if (cents === null || inList) return false;
      found.push({ cents, around: node });
    }
    return true;
  };
  if (!walk(args, 0) || !found.length) return null;
  const [{ cents, around }] = found;
  return found.every((one) => one.cents === cents && one.around === around) ? cents : null;
}

/** What agents paid with this card on one day, in cents. A row below zero from an old Loop counts as zero. */
const centsOn = (dir, key, day) =>
  Math.max(0, db(dir).prepare('SELECT cents FROM card_days WHERE key = ? AND day = ?').get(key, day)?.cents || 0);

/** What agents paid with this card today, in cents. */
export function centsToday(dir, key) {
  return centsOn(dir, key, today());
}

const dollars = (cents) => new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD', ...(cents % 100 ? {} : { maximumFractionDigits: 0 }) }).format(cents / 100);

/** Why these cards cannot pay this amount on this day: a sentence for the agent, or ''. */
export function overLimit(dir, cards, cents, day = today()) {
  for (const { key, description, dayLimit } of cards) {
    const spent = centsOn(dir, key, day);
    if (spent + cents > dayLimit * 100) {
      return `${description || key} pays up to ${dollars(dayLimit * 100)} each day.${spent ? ` ${dollars(spent)} of it is gone today.` : ''} This call pays ${dollars(cents)}. Only the owner can change the limit, in the Vault of Loop.`;
    }
  }
  return '';
}

/**
 * Counts this amount on these cards. → a function that takes it back, or null when it is too much now.
 * The gateway counts before it sends the call, and takes the amount back only when it knows that nothing was paid
 * (cardDebitReleased in lib/mcp/execution-gateway.mjs): Loop did not send the call, or the service said no. An
 * answer that is not sure (a timeout, a call that the caller stopped, a 5xx) keeps the amount. So does a Loop that
 * stops between the count and the call: the amount stays counted for that day, and the limit is never passed.
 *
 * The day is read one time, when Loop has the lock of the database: the check and the count are for the same day,
 * also for a call that waited for the lock at midnight. The function that takes the amount back keeps that day.
 * It takes the amount from all the cards in one transaction (all of them or none), never puts a count below zero,
 * never makes a row, and does its work one time.
 */
export function payWith(dir, cards, cents) {
  const day = runWorkspaceTransaction(dir, () => {
    const now = today();
    if (overLimit(dir, cards, cents, now)) return null;
    const put = db(dir).prepare('INSERT INTO card_days (key, day, cents) VALUES (?, ?, ?) ON CONFLICT (key, day) DO UPDATE SET cents = MAX(0, cents) + excluded.cents');
    for (const { key } of cards) put.run(key, now, cents);
    return now;
  });
  if (!day) return null;
  let counted = true;
  return () => {
    if (!counted) return;
    runWorkspaceTransaction(dir, () => {
      const take = db(dir).prepare('UPDATE card_days SET cents = MAX(0, cents - ?) WHERE key = ? AND day = ?');
      for (const { key } of cards) take.run(cents, key, day);
    });
    counted = false;
  };
}
