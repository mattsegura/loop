// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Idempotency keys for upstream writes that Loop starts itself (a webhook delivery, a run of a schedule) or that an
// agent marks with an operationId.
//
// One operation keeps one key across all its attempts, so an API that honors `Idempotency-Key` (Stripe and others)
// does the write one time only. The key is a digest: it shows nothing of the scope or of the operation id.
//
// This file is a shared contract: lib/api-transports.mjs sends the key, and lib/app/scheduler.mjs makes the
// operation ids. Do not change an export without the other side.
import { createHash } from 'node:crypto';

export const IDEMPOTENCY_KEY_HEADER = 'Idempotency-Key';
export const IDEMPOTENCY_KEY_PREFIX = 'loop-';

const isPlainObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

/** JSON with the keys of each object in sorted sequence, and no spaces: the same value gives the same text. */
function canonicalJson(value) {
  return JSON.stringify(value, (_, v) =>
    isPlainObject(v) ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, v[k]])) : v);
}

function assertScope(scope) {
  const ok =
    (typeof scope === 'string' && scope.length > 0) ||
    (Array.isArray(scope) && scope.length > 0) ||
    (isPlainObject(scope) && Object.keys(scope).length > 0);
  if (!ok) throw new TypeError('scope must be a non-empty string, array or object.');
}

function assertPart(value, name) {
  if (typeof value !== 'string' || value.length === 0) throw new TypeError(`${name} must be a non-empty string.`);
}

/**
 * `loop-<sha256 hex of the canonical JSON of [scope, operationId]>`.
 * The scope says whose operation it is (for example `['webhook', id]`): two callers with the same operation id get
 * different keys. The key of an object scope does not change with the sequence of its keys.
 */
export function buildIdempotencyKey(scope, operationId) {
  assertScope(scope);
  assertPart(operationId, 'operationId');
  const hex = createHash('sha256').update(canonicalJson([scope, operationId])).digest('hex');
  return `${IDEMPOTENCY_KEY_PREFIX}${hex}`;
}

/** The operation of one delivery of a webhook: `wh:<webhookId>:<signedId>`. */
export function webhookOperationId(webhookId, signedId) {
  assertPart(webhookId, 'webhookId');
  assertPart(signedId, 'signedId');
  return `wh:${webhookId}:${signedId}`;
}

/** The operation of one planned run of a schedule: `sch:<scheduleId>:<scheduledFor>`. */
export function scheduleOperationId(scheduleId, scheduledFor) {
  assertPart(scheduleId, 'scheduleId');
  const when = scheduledFor instanceof Date ? scheduledFor.toISOString() : scheduledFor;
  assertPart(typeof when === 'number' ? String(when) : when, 'scheduledFor');
  return `sch:${scheduleId}:${when}`;
}
