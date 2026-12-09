// lib/idempotency-key.mjs is a contract between the code that makes operation ids (webhooks, schedules) and the code
// that sends `Idempotency-Key` (lib/api-transports.mjs). These tests fix the exact values of that contract.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  IDEMPOTENCY_KEY_HEADER,
  IDEMPOTENCY_KEY_PREFIX,
  buildIdempotencyKey,
  scheduleOperationId,
  webhookOperationId,
} from '../lib/idempotency-key.mjs';
import { OPERATION_ID_PATTERN, completeOperation, releaseOperation, reserveOperation } from '../lib/upstream-operations.mjs';

const sha256hex = (text) => createHash('sha256').update(text).digest('hex');

test('the header and the prefix have their exact values', () => {
  assert.equal(IDEMPOTENCY_KEY_HEADER, 'Idempotency-Key');
  assert.equal(IDEMPOTENCY_KEY_PREFIX, 'loop-');
});

test('buildIdempotencyKey is loop- and the sha256 of the canonical JSON of [scope, operationId]', () => {
  assert.equal(buildIdempotencyKey('owner', 'op-1'), `loop-${sha256hex('["owner","op-1"]')}`);
  assert.equal(
    buildIdempotencyKey(['webhook', 'whk_1'], 'wh:whk_1:msg_1'),
    `loop-${sha256hex('[["webhook","whk_1"],"wh:whk_1:msg_1"]')}`,
  );
  // An object scope: the keys are sorted, at each depth, so their sequence does not change the key.
  const canonical = '[{"a":{"x":1,"y":2},"b":2},"op"]';
  assert.equal(buildIdempotencyKey({ b: 2, a: { y: 2, x: 1 } }, 'op'), `loop-${sha256hex(canonical)}`);
  assert.equal(buildIdempotencyKey({ a: { x: 1, y: 2 }, b: 2 }, 'op'), buildIdempotencyKey({ b: 2, a: { y: 2, x: 1 } }, 'op'));
  // The sequence of a list is part of its value.
  assert.notEqual(buildIdempotencyKey(['a', 'b'], 'op'), buildIdempotencyKey(['b', 'a'], 'op'));
  assert.match(buildIdempotencyKey('s', 'o'), /^loop-[0-9a-f]{64}$/);
});

test('the same operation keeps its key, and a different scope or operation gets a different key', () => {
  const key = buildIdempotencyKey(['schedule', 'sch_1'], 'sch:sch_1:2026-12-06T10:00:00.000Z');
  assert.equal(buildIdempotencyKey(['schedule', 'sch_1'], 'sch:sch_1:2026-12-06T10:00:00.000Z'), key);
  assert.notEqual(buildIdempotencyKey(['schedule', 'sch_2'], 'sch:sch_1:2026-12-06T10:00:00.000Z'), key);
  assert.notEqual(buildIdempotencyKey(['schedule', 'sch_1'], 'sch:sch_1:2026-12-07T10:00:00.000Z'), key);
  // The scope and the operation id do not run into each other.
  assert.notEqual(buildIdempotencyKey('ab', 'c'), buildIdempotencyKey('a', 'bc'));
  // The key shows nothing of its parts.
  assert.ok(!key.includes('sch_1'));
});

test('buildIdempotencyKey throws a TypeError for an empty scope or operation id', () => {
  for (const scope of ['', [], {}, null, undefined, 0, 7, true]) {
    assert.throws(() => buildIdempotencyKey(scope, 'op'), TypeError, `scope ${JSON.stringify(scope)}`);
  }
  for (const operationId of ['', null, undefined, 0, 7, {}, []]) {
    assert.throws(() => buildIdempotencyKey('scope', operationId), TypeError, `operationId ${JSON.stringify(operationId)}`);
  }
});

test('webhookOperationId and scheduleOperationId have their exact forms', () => {
  assert.equal(webhookOperationId('whk_0123456789abcdef', 'msg_2Lh9'), 'wh:whk_0123456789abcdef:msg_2Lh9');
  assert.equal(scheduleOperationId('sch_abc', '2026-12-06T10:00:00.000Z'), 'sch:sch_abc:2026-12-06T10:00:00.000Z');
  assert.equal(scheduleOperationId('sch_abc', new Date('2026-12-06T10:00:00Z')), 'sch:sch_abc:2026-12-06T10:00:00.000Z');
  assert.throws(() => webhookOperationId('', 'msg'), TypeError);
  assert.throws(() => webhookOperationId('whk', ''), TypeError);
  assert.throws(() => scheduleOperationId('', 'when'), TypeError);
  assert.throws(() => scheduleOperationId('sch', ''), TypeError);
  assert.throws(() => scheduleOperationId('sch', undefined), TypeError);
  // Both are correct operation ids of the gateway (lib/upstream-operations.mjs), also with the longest signed id.
  const pattern = new RegExp(OPERATION_ID_PATTERN);
  assert.match(webhookOperationId('whk_0123456789abcdef', `m${'x'.repeat(99)}`), pattern);
  assert.match(scheduleOperationId('sch_0123456789ab', '2026-12-06T10:00:00.000Z'), pattern);
  assert.match(scheduleOperationId('sch_0123456789ab', 'manual-2026-12-06T10:00:00.000Z'), pattern);
});

test('the idempotency key is the receipt id of the same scope and operation', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'loop-idem-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const scope = ['webhook', 'whk_1'];
  const receipt = reserveOperation(dir, scope, 'wh:whk_1:msg_1', ['conn', 'tool', {}]);
  assert.equal(receipt.state, 'reserved');
  assert.equal(buildIdempotencyKey(scope, 'wh:whk_1:msg_1'), `loop-${receipt.id}`);
});

test('releaseOperation gives a reservation back, and never removes a completed receipt', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'loop-idem-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const request = ['conn', 'tool', { a: 1 }];
  const first = reserveOperation(dir, 'scope', 'op-1', request);
  assert.equal(first.state, 'reserved');
  assert.equal(reserveOperation(dir, 'scope', 'op-1', request).state, 'uncertain', 'a reservation blocks a second send');
  // A wrong ticket releases nothing.
  assert.equal(releaseOperation(dir, { id: first.id, ticket: 'not-the-ticket' }), false);
  assert.equal(reserveOperation(dir, 'scope', 'op-1', request).state, 'uncertain');
  assert.equal(releaseOperation(dir, first), true);
  assert.equal(releaseOperation(dir, first), false, 'one time only');
  const second = reserveOperation(dir, 'scope', 'op-1', request);
  assert.equal(second.state, 'reserved', 'the same operation can go again');
  assert.equal(completeOperation(dir, second), true);
  assert.equal(releaseOperation(dir, second), false, 'a completed receipt stays');
  assert.equal(reserveOperation(dir, 'scope', 'op-1', request).state, 'completed');
});
