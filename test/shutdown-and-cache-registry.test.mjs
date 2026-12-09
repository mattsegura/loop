// Unit tests for lib/app/shutdown.mjs and lib/runtime/cache-registry.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  ShutdownOrder,
  ShutdownCoordinator,
  createShutdownCoordinator,
} from '../lib/app/shutdown.mjs';
import {
  registerProcessLocalCache,
  clearRegisteredProcessLocalCaches,
  unregisterProcessLocalCache,
  listRegisteredCaches,
} from '../lib/runtime/cache-registry.mjs';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

test('ShutdownOrder is frozen with first < normal < last', () => {
  assert.equal(Object.isFrozen(ShutdownOrder), true);
  assert.deepEqual(ShutdownOrder, { first: 0, normal: 1, last: 2 });
});

test('ShutdownCoordinator runs stages first -> normal -> last sequentially in registration order', async () => {
  const coordinator = createShutdownCoordinator();
  assert.ok(coordinator instanceof ShutdownCoordinator);
  assert.equal(coordinator.isShuttingDown, false);

  const trace = [];
  let active = 0;
  let maxConcurrent = 0;

  const makeStep = (label, delayMs = 5) => async () => {
    active += 1;
    maxConcurrent = Math.max(maxConcurrent, active);
    trace.push(`start:${label}`);
    await sleep(delayMs);
    trace.push(`end:${label}`);
    active -= 1;
  };

  // Register out of stage order to verify sorting across stages and FIFO within each stage.
  coordinator.add('last-1', makeStep('last-1', 5), ShutdownOrder.last);
  coordinator.add('normal-1', makeStep('normal-1', 10)); // default = normal
  coordinator.add('first-1', makeStep('first-1', 10), ShutdownOrder.first);
  coordinator.add('last-2', makeStep('last-2', 5), ShutdownOrder.last);
  coordinator.add('first-2', makeStep('first-2', 5), ShutdownOrder.first);
  coordinator.add('normal-2', makeStep('normal-2', 5), ShutdownOrder.normal);

  const listed = coordinator.list();
  assert.deepEqual(listed, [
    { key: 'first-1', order: ShutdownOrder.first },
    { key: 'first-2', order: ShutdownOrder.first },
    { key: 'normal-1', order: ShutdownOrder.normal },
    { key: 'normal-2', order: ShutdownOrder.normal },
    { key: 'last-1', order: ShutdownOrder.last },
    { key: 'last-2', order: ShutdownOrder.last },
  ]);

  // Mutating list() output must not mutate internal registry state.
  listed.push({ key: 'injected', order: ShutdownOrder.first });
  listed[0].key = 'mutated';
  assert.equal(coordinator.list().length, 6);
  assert.equal(coordinator.list()[0].key, 'first-1');

  const result = await coordinator.execute();
  assert.equal(coordinator.isShuttingDown, true);
  assert.equal(maxConcurrent, 1, 'handlers execute sequentially without overlap');
  assert.deepEqual(trace, [
    'start:first-1', 'end:first-1',
    'start:first-2', 'end:first-2',
    'start:normal-1', 'end:normal-1',
    'start:normal-2', 'end:normal-2',
    'start:last-1', 'end:last-1',
    'start:last-2', 'end:last-2',
  ]);
  assert.deepEqual(result, {
    ok: true,
    errors: [],
    completed: ['first-1', 'first-2', 'normal-1', 'normal-2', 'last-1', 'last-2'],
  });
});

test('ShutdownCoordinator validates inputs, replaces duplicate keys cleanly, and supports remove()', async () => {
  const coordinator = new ShutdownCoordinator();

  assert.throws(() => coordinator.add('', () => {}), TypeError);
  assert.throws(() => coordinator.add('   ', () => {}), TypeError);
  assert.throws(() => coordinator.add(123, () => {}), TypeError);
  assert.throws(() => coordinator.add('bad-cb', 'not-a-fn'), TypeError);
  assert.throws(() => coordinator.add('bad-cb-null', null), TypeError);
  assert.throws(() => coordinator.add('bad-order', () => {}, 99), TypeError);
  assert.throws(() => coordinator.add('bad-order-str', () => {}, 'first'), TypeError);

  const ran = [];
  coordinator
    .add('step-a', () => { ran.push('old-a'); }, ShutdownOrder.first)
    .add('step-b', () => { ran.push('b'); }, ShutdownOrder.normal)
    .add('step-c', () => { ran.push('c'); }, ShutdownOrder.last);

  // Re-registering 'step-a' replaces callback and order cleanly with zero duplicates.
  coordinator.add('step-a', () => { ran.push('new-a'); }, ShutdownOrder.last);
  assert.deepEqual(coordinator.list(), [
    { key: 'step-b', order: ShutdownOrder.normal },
    { key: 'step-a', order: ShutdownOrder.last },
    { key: 'step-c', order: ShutdownOrder.last },
  ]);

  assert.equal(coordinator.remove('step-b'), true);
  assert.equal(coordinator.remove('step-b'), false);
  assert.equal(coordinator.remove('never-registered'), false);
  assert.equal(coordinator.remove(null), false);

  const result = await coordinator.execute();
  assert.deepEqual(ran, ['new-a', 'c']);
  assert.deepEqual(result, {
    ok: true,
    errors: [],
    completed: ['step-a', 'step-c'],
  });
});

test('ShutdownCoordinator execute() is idempotent across concurrent and repeat calls', async () => {
  const coordinator = createShutdownCoordinator();
  let runCount = 0;

  coordinator.add('single-run', async () => {
    runCount += 1;
    await sleep(20);
  });

  assert.equal(coordinator.isShuttingDown, false);
  const p1 = coordinator.execute();
  assert.equal(coordinator.isShuttingDown, true);
  const p2 = coordinator.execute();
  const p3 = coordinator.execute();

  assert.strictEqual(p1, p2);
  assert.strictEqual(p2, p3);

  const [r1, r2, r3] = await Promise.all([p1, p2, p3]);
  assert.equal(runCount, 1);
  assert.deepEqual(r1, { ok: true, errors: [], completed: ['single-run'] });
  assert.deepEqual(r2, r1);
  assert.deepEqual(r3, r1);

  // Calling execute() again after completion reuses the resolved promise without re-running.
  const p4 = coordinator.execute();
  assert.strictEqual(p4, p1);
  const r4 = await p4;
  assert.equal(runCount, 1);
  assert.deepEqual(r4, r1);
});

test('ShutdownCoordinator isolates errors in first stage so remaining handlers and later stages still run', async () => {
  const logs = [];
  const logger = {
    info: (event, fields) => logs.push({ level: 'info', event, fields }),
    error: (event, fields) => logs.push({ level: 'error', event, fields }),
  };
  const coordinator = createShutdownCoordinator({ logger });
  const ran = [];

  coordinator.add('first-sync-throw', () => {
    ran.push('first-sync-throw');
    throw new Error('sync boom');
  }, ShutdownOrder.first);

  coordinator.add('first-async-reject', async () => {
    ran.push('first-async-reject');
    throw 'string rejection';
  }, ShutdownOrder.first);

  coordinator.add('first-ok', async () => {
    ran.push('first-ok');
  }, ShutdownOrder.first);

  coordinator.add('normal-ok', async () => {
    ran.push('normal-ok');
  }, ShutdownOrder.normal);

  coordinator.add('last-ok', async () => {
    ran.push('last-ok');
  }, ShutdownOrder.last);

  const seenErrors = [];
  const result = await coordinator.execute({
    onError(err, meta) {
      seenErrors.push({ message: err.message, meta });
      // Throwing inside onError must never interrupt remaining cleanup.
      throw new Error('onError exploded');
    },
  });

  assert.deepEqual(ran, [
    'first-sync-throw',
    'first-async-reject',
    'first-ok',
    'normal-ok',
    'last-ok',
  ]);
  assert.equal(result.ok, false);
  assert.deepEqual(result.completed, ['first-ok', 'normal-ok', 'last-ok']);
  assert.equal(result.errors.length, 2);
  assert.equal(result.errors[0].key, 'first-sync-throw');
  assert.equal(result.errors[0].order, ShutdownOrder.first);
  assert.equal(result.errors[0].message, 'sync boom');
  assert.equal(result.errors[0].timedOut, false);
  assert.ok(result.errors[0].error instanceof Error);

  assert.equal(result.errors[1].key, 'first-async-reject');
  assert.equal(result.errors[1].message, 'string rejection');
  assert.ok(result.errors[1].error instanceof Error);

  assert.deepEqual(seenErrors, [
    { message: 'sync boom', meta: { key: 'first-sync-throw', order: 0, timedOut: false } },
    { message: 'string rejection', meta: { key: 'first-async-reject', order: 0, timedOut: false } },
  ]);

  assert.equal(logs.some((entry) => entry.event === 'shutdown_start'), true);
  assert.equal(logs.filter((entry) => entry.event === 'shutdown_handler_error').length, 2);
  assert.equal(logs.some((entry) => entry.event === 'shutdown_complete' && entry.fields.ok === false), true);
});

test('ShutdownCoordinator enforces per-handler timeout without skipping remaining stages or leaking rejections', async () => {
  const unhandled = [];
  const onUnhandled = (reason) => unhandled.push(reason);
  process.on('unhandledRejection', onUnhandled);

  try {
    const coordinator = createShutdownCoordinator({ stageTimeoutMs: 30 });
    const ran = [];

    coordinator.add('first-hang-then-reject', async () => {
      ran.push('first-hang-then-reject');
      await sleep(70);
      throw new Error('late rejection after timeout');
    }, ShutdownOrder.first);

    coordinator.add('first-after-hang', async () => {
      ran.push('first-after-hang');
    }, ShutdownOrder.first);

    coordinator.add('normal-custom-timeout', async () => {
      ran.push('normal-custom-timeout');
      await sleep(50);
    }, ShutdownOrder.normal, { timeoutMs: 20 });

    coordinator.add('last-cleanup', async () => {
      ran.push('last-cleanup');
    }, ShutdownOrder.last);

    const result = await coordinator.execute();
    assert.deepEqual(ran, [
      'first-hang-then-reject',
      'first-after-hang',
      'normal-custom-timeout',
      'last-cleanup',
    ]);
    assert.equal(result.ok, false);
    assert.deepEqual(result.completed, ['first-after-hang', 'last-cleanup']);
    assert.equal(result.errors.length, 2);
    assert.equal(result.errors[0].key, 'first-hang-then-reject');
    assert.equal(result.errors[0].timedOut, true);
    assert.equal(result.errors[0].error.code, 'ESHUTDOWN_HANDLER_TIMEOUT');
    assert.equal(result.errors[1].key, 'normal-custom-timeout');
    assert.equal(result.errors[1].timedOut, true);
    assert.equal(result.errors[1].error.code, 'ESHUTDOWN_HANDLER_TIMEOUT');

    // Wait past the timed-out handler's late rejection to verify zero unhandledRejection.
    await sleep(60);
    assert.deepEqual(unhandled, []);
  } finally {
    process.off('unhandledRejection', onUnhandled);
  }
});

test('ShutdownCoordinator enforces hardTimeoutMs and stops launching later stages', async () => {
  // Keep the Node 22 event loop alive while testing the unref()'d hardTimeoutMs timer.
  const keepAlive = setTimeout(() => {}, 5000);
  try {
    const logged = [];
    const coordinator = createShutdownCoordinator({
      hardTimeoutMs: 35,
      logger: {
        error: (event, fields) => logged.push({ event, fields }),
        info: () => { throw new Error('broken logger'); },
      },
    });
    const ran = [];

    coordinator.add('first-fast', async () => {
      ran.push('first-fast');
    }, ShutdownOrder.first);

    coordinator.add('normal-forever', () => {
      ran.push('normal-forever');
      return new Promise(() => {});
    }, ShutdownOrder.normal);

    coordinator.add('last-never-started', async () => {
      ran.push('last-never-started');
    }, ShutdownOrder.last);

    const result = await coordinator.execute();
    assert.equal(result.ok, false);
    assert.deepEqual(result.completed, ['first-fast']);
    assert.deepEqual(ran, ['first-fast', 'normal-forever']);
    assert.equal(result.errors.length, 1);
    assert.equal(result.errors[0].key, 'normal-forever');
    assert.equal(result.errors[0].timedOut, true);
    assert.equal(result.errors[0].error.code, 'ESHUTDOWN_HARD_TIMEOUT');
    assert.equal(logged.some((entry) => entry.event === 'shutdown_hard_timeout' && entry.fields.activeKey === 'normal-forever'), true);
  } finally {
    clearTimeout(keepAlive);
  }
});

test('ShutdownCoordinator handles empty handler list cleanly', async () => {
  const coordinator = createShutdownCoordinator();
  const result = await coordinator.execute();
  assert.deepEqual(result, { ok: true, errors: [], completed: [] });
  assert.equal(coordinator.isShuttingDown, true);
});

test('cache-registry registers, lists, clears, replaces, and unregisters object and function caches', (t) => {
  const initialCount = listRegisteredCaches().length;
  const names = ['test:map-cache', 'test:set-cache', 'test:fn-cache', 'test:custom-cache'];
  t.after(() => {
    for (const name of names) unregisterProcessLocalCache(name);
  });

  assert.throws(() => registerProcessLocalCache('', new Map()), TypeError);
  assert.throws(() => registerProcessLocalCache('   ', new Map()), TypeError);
  assert.throws(() => registerProcessLocalCache(null, new Map()), TypeError);
  assert.throws(() => registerProcessLocalCache('test:invalid', {}), TypeError);
  assert.throws(() => registerProcessLocalCache('test:invalid', null), TypeError);
  assert.throws(() => registerProcessLocalCache('test:invalid', 42), TypeError);

  const mapCache = registerProcessLocalCache('test:map-cache', new Map([['a', 1], ['b', 2]]));
  assert.ok(mapCache instanceof Map);
  assert.equal(mapCache.size, 2);

  const setCache = registerProcessLocalCache('test:set-cache', new Set(['x', 'y']));
  assert.ok(setCache instanceof Set);

  let fnClearCalls = 0;
  const clearFn = () => { fnClearCalls += 1; };
  assert.strictEqual(registerProcessLocalCache('test:fn-cache', clearFn), clearFn);

  let customCleared = 0;
  const customCache = { clear() { customCleared += 1; } };
  assert.strictEqual(registerProcessLocalCache('test:custom-cache', customCache), customCache);

  const listed = listRegisteredCaches();
  for (const name of names) {
    assert.equal(listed.includes(name), true);
  }
  // Mutating returned list does not affect internal registry.
  listed.push('test:fake');
  assert.equal(listRegisteredCaches().includes('test:fake'), false);

  const clearedCount = clearRegisteredProcessLocalCaches();
  assert.equal(clearedCount, initialCount + names.length);
  assert.equal(mapCache.size, 0);
  assert.equal(setCache.size, 0);
  assert.equal(fnClearCalls, 1);
  assert.equal(customCleared, 1);

  // Replacing an existing cache name replaces cleanly; old cache is no longer cleared.
  mapCache.set('stay', 1);
  const replacementMap = registerProcessLocalCache('test:map-cache', new Map([['go', 2]]));
  clearRegisteredProcessLocalCaches();
  assert.equal(mapCache.size, 1, 'replaced cache is no longer cleared');
  assert.equal(replacementMap.size, 0, 'replacement cache is cleared');

  // Unregistering removes a cache from list and clear.
  assert.equal(unregisterProcessLocalCache('test:fn-cache'), true);
  assert.equal(unregisterProcessLocalCache('test:fn-cache'), false);
  assert.equal(unregisterProcessLocalCache(null), false);
  assert.equal(listRegisteredCaches().includes('test:fn-cache'), false);

  const beforeUnregistered = fnClearCalls;
  clearRegisteredProcessLocalCaches();
  assert.equal(fnClearCalls, beforeUnregistered, 'unregistered cache is not cleared');
});

test('clearRegisteredProcessLocalCaches isolates throwing caches and clears remaining entries', (t) => {
  const initialCount = listRegisteredCaches().length;
  const names = ['test:throws-1', 'test:healthy-2'];
  t.after(() => {
    for (const name of names) unregisterProcessLocalCache(name);
  });

  registerProcessLocalCache('test:throws-1', () => {
    throw new Error('clear failed');
  });
  const healthyMap = registerProcessLocalCache('test:healthy-2', new Map([['k', 'v']]));

  const reported = [];
  const cleared = clearRegisteredProcessLocalCaches({
    onError(err, name) {
      reported.push({ name, message: err.message });
      throw new Error('onError threw');
    },
  });

  assert.equal(healthyMap.size, 0);
  assert.equal(cleared, initialCount + 1);
  assert.deepEqual(reported, [{ name: 'test:throws-1', message: 'clear failed' }]);
});
