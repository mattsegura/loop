// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Where the owner is signed in with the password: the browser of each session, and when it was last used.
// sessions.json (lib/owner.mjs) says who is signed in. session-places.json only describes it: a session that has no
// line here is signed in all the same.

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { atomicWriteFileSync } from './json-file-store.mjs';

const NOTE_EVERY_MS = 10 * 60 * 1000; // an open page asks Loop all the time

// The first one that fits: the user agent of Edge also says Chrome and Safari.
const BROWSERS = [[/\bEdg/, 'Edge'], [/\bOP[RT]\//, 'Opera'], [/SamsungBrowser\//, 'Samsung Internet'], [/Firefox\/|FxiOS\//, 'Firefox'], [/Chrome\/|CriOS\//, 'Chrome'], [/Safari\//, 'Safari']];
const COMPUTERS = [[/iPhone/, 'iPhone'], [/iPad/, 'iPad'], [/Android/, 'Android'], [/Macintosh/, 'Mac'], [/Windows/, 'Windows'], [/CrOS/, 'Chromebook'], [/Linux/, 'Linux']];

/** "Chrome on Mac", from the user agent of a browser. */
export function browserName(userAgent) {
  const first = (list) => list.find(([re]) => re.test(String(userAgent || '')))?.[1];
  return [first(BROWSERS) || 'A browser', first(COMPUTERS)].filter(Boolean).join(' on ');
}

export class SignInPlaces {
  constructor(dir) {
    this.file = path.join(dir, 'session-places.json');
    this._places = new Map(); // key of a session → { name, used }
    try {
      for (const [key, { name, used }] of Object.entries(JSON.parse(readFileSync(this.file, 'utf8')))) {
        if (typeof name === 'string' && Number.isFinite(used)) this._places.set(key, { name, used });
      }
    } catch {
      // none yet
    }
  }

  get(key) {
    return this._places.get(key) || null;
  }

  /** A session is used now, in this browser. `sessions`: all that are signed in, to forget the others. */
  note(key, userAgent, sessions) {
    const now = Date.now();
    if (now - (this.get(key)?.used || 0) < NOTE_EVERY_MS) return;
    this._places.set(key, { name: browserName(userAgent), used: now });
    for (const old of this._places.keys()) {
      if (!sessions.has(old)) this._places.delete(old);
    }
    try {
      atomicWriteFileSync(this.file, JSON.stringify(Object.fromEntries(this._places)) + '\n', { mode: 0o600, backup: false, fsync: false });
    } catch {
      // best effort
    }
  }
}
