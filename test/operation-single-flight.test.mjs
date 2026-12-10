// Calls with the same operationId at the same time in one Loop process: one goes to the service, the others wait for
// it (single flight) and answer what a replay answers then. They are not "uncertain" while Loop knows the outcome,
// and they never send the call again.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { aLoop, ok } from './fixtures/card-loop.mjs';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

test('concurrent calls with one operationId: one upstream call, the others answer "completed" after it', async (t) => {
  const loop = await aLoop(t);
  loop.service.next = async () => {
    await sleep(150);
    return ok();
  };
  const results = await Promise.all(Array.from({ length: 5 }, () => loop.pay('$5.00', { operationId: 'order-flight' })));
  assert.equal(loop.service.calls.length, 1, 'the service got the call once');
  const statuses = results.map((r) => r.structuredContent?.operationStatus || (r.isError ? 'error' : 'sent'));
  assert.equal(statuses.filter((s) => s === 'sent').length, 1, statuses.join(','));
  assert.deepEqual(statuses.filter((s) => s !== 'sent'), ['completed', 'completed', 'completed', 'completed']);
  assert.equal(loop.paid(), 5, 'the card counts the amount once');
});

test('when the first call ends with an unknown outcome, the waiting calls say "uncertain" and send nothing', async (t) => {
  const loop = await aLoop(t);
  loop.service.next = async () => {
    await sleep(150);
    throw Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' });
  };
  const results = await Promise.all(Array.from({ length: 3 }, () => loop.pay('$5.00', { operationId: 'order-lost' })));
  assert.equal(loop.service.calls.length, 1, 'a call that may have run is never sent again');
  // The first call says that it may have written; the two that waited say "uncertain" and that they sent nothing.
  assert.ok(results.every((r) => r.isError === true));
  const waited = results.filter((r) => r.structuredContent?.dispatched === false);
  assert.equal(waited.length, 2);
  for (const r of waited) assert.equal(r.structuredContent.operationStatus, 'uncertain');
});
