// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The one-time code of a login (TOTP, RFC 6238): what an app for codes shows. A site gives the key for it as a text
// or as an otpauth:// address. Loop keeps an address, sealed in the Vault with the password (lib/policy/vault.mjs).

import { createHmac } from 'node:crypto';

const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

const refuse = (message) => Object.assign(new Error(message), { status: 400, code: 'ONE_TIME_CODE_KEY' });

/** The address that Loop keeps, from what a site gives. Throws a 400 for anything else. */
export function codeAddress(given) {
  const text = typeof given === 'string' && given.length <= 2000 ? given.trim() : '';
  const url = /^otpauth/i.test(text) && URL.canParse(text) ? new URL(text) : null;
  const asked = (name, other) => url?.searchParams.get(name) || other;
  const key = asked('secret', url ? '' : text).replace(/[\s=-]/g, '').toUpperCase();
  const algorithm = asked('algorithm', 'SHA1').toUpperCase().replace('-', '');
  const digits = asked('digits', '6');
  const period = asked('period', '30');
  if (url && (`${url.protocol}//${url.host.toLowerCase()}` !== 'otpauth://totp' || !/^SHA(?:1|256|512)$/.test(algorithm) || !/^[678]$/.test(digits) || !/^[36]0$/.test(period))) {
    throw refuse('Loop cannot make the codes of this site.');
  }
  if (!/^[A-Z2-7]{16,256}$/.test(key)) throw refuse('That is not the key for one-time codes. The site shows it as a long text of letters and numbers.');
  return `otpauth://totp/Loop?secret=${key}&algorithm=${algorithm}&digits=${digits}&period=${period}`;
}

/** The key in an address that Loop keeps. */
export const keyOf = (address) => new URL(address).searchParams.get('secret');

function bytesOf(base32) {
  const bits = [...base32].map((letter) => LETTERS.indexOf(letter).toString(2).padStart(5, '0')).join('');
  return Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)));
}

/** The code now, and how long it is good: { code, secondsLeft }. */
export function codeOf(address, now = Date.now()) {
  const asked = new URL(address).searchParams;
  const digits = Number(asked.get('digits'));
  const period = Number(asked.get('period'));
  const seconds = Math.floor(now / 1000);
  const count = Buffer.alloc(8);
  count.writeBigUInt64BE(BigInt(Math.floor(seconds / period)));
  const mac = createHmac(asked.get('algorithm'), bytesOf(keyOf(address))).update(count).digest();
  const number = mac.readUInt32BE(mac.at(-1) & 15) & 0x7fffffff;
  return { code: String(number % 10 ** digits).padStart(digits, '0'), secondsLeft: period - (seconds % period) };
}
