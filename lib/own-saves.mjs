// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// What a caller saved recently and may take back without asking the owner.
// Taking back a fresh save destroys nothing that existed before; once anyone else modifies the
// item, or after an hour, or on restart, normal delete approval policy applies.

import { createHash } from 'node:crypto';

export const TAKE_BACK_MS = 60 * 60 * 1000;
const MAX_ITEMS = 2000;

function stampOf(record) {
  return createHash('sha256').update(JSON.stringify(record)).digest('base64');
}

export class OwnSaves {
  constructor({ windowMs = TAKE_BACK_MS, max = MAX_ITEMS, now = Date.now } = {}) {
    this.windowMs = windowMs;
    this.max = max;
    this.now = now;
    this.items = new Map();
  }

  #key(caller, kind, id) {
    return JSON.stringify([caller, kind, id]);
  }

  saved(caller, kind, record, { created, previous = null, undoable = true }) {
    if (!caller || !record?.id) return;
    const key = this.#key(caller, kind, record.id);
    const prevEntry = this.items.get(key);
    const own = undoable && (created || this.canTakeBack(caller, kind, previous));
    this.items.delete(key);
    if (!own) return;
    const at = created ? this.now() : (prevEntry?.at ?? this.now());
    this.items.set(key, { stamp: stampOf(record), at });
    if (this.items.size > this.max) this.items.delete(this.items.keys().next().value);
  }

  canTakeBack(caller, kind, record) {
    if (!caller || !record?.id) return false;
    const entry = this.items.get(this.#key(caller, kind, record.id));
    return Boolean(entry) && this.now() - entry.at <= this.windowMs && entry.stamp === stampOf(record);
  }

  removed(caller, kind, id) {
    this.items.delete(this.#key(caller, kind, id));
  }
}
