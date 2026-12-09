// runWorkspaceTransaction holds one transaction on the shared workspace connection. These tests
// prove that it takes only synchronous work, so two requests can never share one transaction.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import {
  closeWorkspaceDbsInDir,
  openUnifiedWorkspaceDb,
  runWorkspaceTransaction,
  workspaceTransactionOpen,
} from '../lib/storage/workspace-db.mjs';

const TABLE_SQL = 'CREATE TABLE IF NOT EXISTS tx_probe (k TEXT PRIMARY KEY, v TEXT NOT NULL);';

async function withDir(fn) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-tx-'));
  try {
    const db = openUnifiedWorkspaceDb(dir, { initSql: TABLE_SQL });
    const put = (k) => db.prepare('INSERT INTO tx_probe (k, v) VALUES (?, ?)').run(k, 'x');
    const has = (k) => Boolean(db.prepare('SELECT 1 FROM tx_probe WHERE k = ?').get(k));
    await fn({ dir, db, put, has });
  } finally {
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true });
  }
}

test('an async callback is refused before the transaction starts', async () => {
  await withDir(async ({ dir, put, has }) => {
    assert.throws(
      () => runWorkspaceTransaction(dir, async () => { put('a'); }),
      (err) => err?.code === 'ASYNC_TRANSACTION',
    );
    assert.equal(has('a'), false, 'the body of the async callback must not run');
    assert.equal(workspaceTransactionOpen(dir), false);
    runWorkspaceTransaction(dir, () => put('after'));
    assert.equal(has('after'), true, 'the next transaction works');
  });
});

test('a callback that returns a promise is rolled back and refused, without an unhandled rejection', async () => {
  await withDir(async ({ dir, put, has }) => {
    const unhandled = [];
    const onUnhandled = (reason) => unhandled.push(reason);
    process.on('unhandledRejection', onUnhandled);
    try {
      assert.throws(
        () => runWorkspaceTransaction(dir, () => {
          put('b');
          return Promise.reject(new Error('late failure'));
        }),
        (err) => err?.code === 'ASYNC_TRANSACTION',
      );
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(has('b'), false, 'the write before the promise is rolled back');
      assert.equal(workspaceTransactionOpen(dir), false);
      assert.deepEqual(unhandled, []);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });
});

test('a sync callback commits its result, and a throw rolls back', async () => {
  await withDir(async ({ dir, put, has }) => {
    const result = runWorkspaceTransaction(dir, () => { put('c'); return 42; });
    assert.equal(result, 42);
    assert.equal(has('c'), true);

    assert.throws(() => runWorkspaceTransaction(dir, () => { put('d'); throw new Error('boom'); }), /boom/);
    assert.equal(has('d'), false);
    assert.equal(workspaceTransactionOpen(dir), false);
  });
});

test('a nested call is a savepoint: the outer work stays when the outer callback catches an inner failure', async () => {
  await withDir(async ({ dir, put, has }) => {
    runWorkspaceTransaction(dir, () => {
      put('outer');
      assert.equal(workspaceTransactionOpen(dir), true);
      assert.throws(() => runWorkspaceTransaction(dir, () => { put('inner'); throw new Error('inner fails'); }), /inner fails/);
      runWorkspaceTransaction(dir, () => put('inner-ok'));
    });
    assert.equal(has('outer'), true);
    assert.equal(has('inner'), false);
    assert.equal(has('inner-ok'), true);
    assert.equal(workspaceTransactionOpen(dir), false);
  });
});

test('a failed request no longer undoes the write of another request', async () => {
  await withDir(async ({ dir, put, has }) => {
    // Before the fix, request A held the transaction open across an await, B wrote in that
    // window, and the rollback of A removed the write of B as well.
    const a = (async () => {
      await new Promise((resolve) => setImmediate(resolve));
      return runWorkspaceTransaction(dir, () => { put('a1'); throw new Error('A failed'); });
    })();
    const b = (async () => {
      await new Promise((resolve) => setImmediate(resolve));
      return runWorkspaceTransaction(dir, () => { put('b1'); return 'b done'; });
    })();
    const [ra, rb] = await Promise.allSettled([a, b]);
    assert.equal(ra.status, 'rejected');
    assert.equal(rb.status, 'fulfilled');
    assert.equal(has('a1'), false);
    assert.equal(has('b1'), true);
    assert.equal(workspaceTransactionOpen(dir), false);
  });
});
