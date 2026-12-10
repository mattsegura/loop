// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Who, what and how much: the few facts of a tool call that Activity keeps, and only after the owner turned it on
// (the setting `activityFacts`; lib/activity.mjs drops them while it is off). A fact comes from an argument whose name
// is on a list of this file, or it is how many things a read gave back. Nothing else of a call is kept: no text of a
// message, and nothing that is a secret or can be one.

import { containsLoopKey } from './loop-keys.mjs';
import { looksLikeSecret } from './memory.mjs';

const MAX_WHO = 3;
const MAX_LETTERS = 80;
const MAX_TEXT = 2000; // a longer text is no name and no title
const MAX_ANSWER = 512 * 1024; // the longest answer that Loop counts the things of

const set = (words) => new Set(words.split(' '));
// The names of arguments, in small letters and with nothing between their words: "recipient_email" is recipientemail.
const NAMES = {
  to: set('to recipient recipients recipientemail recipientemails toemail toemails toaddress tonumber tophone torecipients'),
  with: set('attendee attendees guest guests invitee invitees'),
  in: set('channel channelname'),
  title: set('subject title summary'),
  amount: set('amount total price totalamount totalprice'),
  search: set('q query search searchquery searchterm searchtext keyword keywords'),
};
// An object with one of these names only holds the arguments.
const WRAPPERS = set('arguments params parameters input message email event payload data body fields properties resource requestbody');
const SENDS = /send|mail|sms|text|message|repl|invite|share|notify|post|call|forward|pay|transfer/i; // the name of a tool
const ADDRESS = /@|^#|^\+?[\d\s().-]{7,}$/; // an email, a name on a service, a channel, a phone number
const DATE = /^\d{4}-\d{2}/;
const ID = /^(?=.*\d)[A-Z0-9]{9,}$|^[0-9a-f-]{20,}$|^\d{15,}$/;
const MONEY = /^(?:\p{Sc}|[A-Z]{3}\s)\s?\d[\d.,\s]*$|^\d[\d.,\s]*\s?(?:\p{Sc}|[A-Z]{3})$/u; // the same as in public/ui/asks-read.js
const CODE = /[{};\n]|^\s*(select|insert|update|delete|with|create|alter|drop|mutation|query)\b/i; // a search in SQL or GraphQL is no text

const isMap = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const cut = (text) => Array.from(text).slice(0, MAX_LETTERS).join('').trim();

/** A text in one line, with no letters that a person cannot see. '' for a secret, and for one that names a secret. */
function textOf(value) {
  if ((typeof value !== 'string' && !Number.isFinite(value)) || value.length > MAX_TEXT) return '';
  const text = String(value).replace(/\s+/g, ' ').replace(/\p{C}/gu, '').trim();
  return /vault(:|%3a)/i.test(text) || looksLikeSecret(text) || containsLoopKey(text) ? '' : text;
}

/** [the name, the value, the object that it stands in] of each argument. */
function* argumentsOf(value, depth = 0) {
  if (!isMap(value)) return;
  for (const [key, inner] of Object.entries(value).slice(0, 60)) {
    const name = key.toLowerCase().replace(/[^a-z0-9]/g, '');
    yield [name, inner, value];
    if (depth > 1) continue;
    if (WRAPPERS.has(name)) yield* argumentsOf(inner, depth + 1);
    else if (Array.isArray(inner) && inner.length === 1 && name === 'tools') yield* argumentsOf(inner[0], depth + 1); // a hub
  }
}

function whoIn(value) {
  if (Array.isArray(value)) return value.slice(0, 200).flatMap(whoIn);
  if (isMap(value)) return whoIn(value.email ?? value.emailAddress ?? value.address ?? value.phone ?? value.name);
  const text = textOf(value);
  return text.includes('@') ? text.split(/[,;]/).map((one) => one.trim()).filter((one) => one.includes('@')) : [text];
}

/** "$48.00". With no decimals nobody knows if 2000 is dollars or cents, so that says nothing. */
function moneyIn(value, around) {
  if (isMap(value)) return moneyIn(value.amount ?? value.value ?? '', value);
  const text = textOf(value);
  if (MONEY.test(text)) return text;
  const currency = String(around.currency ?? around.currency_code ?? around.currencyCode ?? '');
  if (!/^\d+\.\d{1,2}$/.test(text) || !/^[a-z]{3}$/i.test(currency)) return '';
  return new Intl.NumberFormat('en-US', { style: 'currency', currency }).format(Number(text));
}

const READ = {
  title: (value) => (/\n/.test(value) ? '' : textOf(value)),
  amount: moneyIn,
  search: (value) => (CODE.test(String(value)) ? '' : textOf(Array.isArray(value) ? value.join(', ') : value)),
};

/**
 * The facts in the arguments of one call, as the agent sent them (before Loop puts secrets in):
 * { to | with | in: [at most 3 people or places], people (how many, when there are more), title, amount, search }
 */
export function factsOf(tool, args) {
  const out = {};
  for (const [name, value, around] of argumentsOf(args)) {
    const fact = Object.keys(NAMES).find((key) => NAMES[key].has(name));
    if (!fact || out[fact]) continue;
    if (READ[fact]) {
      const text = cut(READ[fact](value, around));
      if (text) out[fact] = text;
      continue;
    }
    const who = [...new Set(whoIn(value))].filter((one) => one && !ID.test(one) && !DATE.test(one) && (ADDRESS.test(one) || SENDS.test(tool)));
    if (who.length) out[fact] = who.slice(0, MAX_WHO).map(cut);
    if (who.length > MAX_WHO) out.people ??= who.length;
  }
  return out;
}

/** How many things a read gave back: the length of the one list in its answer. undefined when there is none. */
export function foundIn(result) {
  let value = result?.structuredContent;
  const text = result?.content?.length === 1 ? String(result.content[0].text || '') : '';
  if (!value && text.length < MAX_ANSWER && /^\s*[[{]/.test(text)) {
    try { value = JSON.parse(text); } catch { return undefined; }
  }
  for (let depth = 0; depth < 3 && isMap(value); depth += 1) {
    const inner = Object.values(value);
    const lists = inner.filter(Array.isArray);
    const maps = inner.filter(isMap);
    value = lists.length === 1 ? lists[0] : !lists.length && maps.length === 1 ? maps[0] : null;
  }
  return Array.isArray(value) ? value.length : undefined;
}
