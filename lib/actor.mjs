// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Who makes a change: "You" (the person, on the pages of Loop), the name of an agent, or "Loop" itself. The stores
// ask it when they write down a change (older versions of a skill, the history of a profile, what was removed), so
// that no call between the request and the store has to carry the name.

import { AsyncLocalStorage } from 'node:async_hooks';

export const YOU = 'You';
export const LOOP = 'Loop';

const acting = new AsyncLocalStorage();

/** Runs `fn` as `name`, for the workspace in the folder `dir`. */
export function runAs(name, dir, fn) {
  return acting.run({ name, dir }, fn);
}

/** Who acts on the workspace in the folder `dir`. A person is "You" only in the own workspace: elsewhere it is Loop. */
export function actorIn(dir) {
  const now = acting.getStore();
  return now && now.dir === dir ? now.name : LOOP;
}
