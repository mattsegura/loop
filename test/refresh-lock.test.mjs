// One token refresh at a time for each refresh-token family, also across processes
// (lib/storage/refresh-lock.mjs).
import test from 'node:test';
import assert from 'node:assert/strict';
import { fork } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { REFRESH_LOCK_FILENAME, withRefreshLock } from '../lib/storage/refresh-lock.mjs';
import { closeWorkspaceDbsInDir, openWorkspaceDb } from '../lib/storage/workspace-db.mjs';

const HOLDER = fileURLToPath(new URL('./fixtures/refresh-lock-holder.mjs', import.meta.url));
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function tempDir(t) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-refresh-lock-'));
  t.after(async () => {
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true });
  });
  return dir;
}

test('two refreshes of one family run one after the other; other families do not wait', async (t) => {
  const dir = await tempDir(t);
  const order = [];
  const job = (name, ms) => async () => {
    order.push(`${name}:start`);
    await sleep(ms);
    order.push(`${name}:end`);
    return name;
  };
  const results = await Promise.all([
    withRefreshLock(dir, 'oauth:fam-1', job('a', 60)),
    withRefreshLock(dir, 'oauth:fam-1', job('b', 10)),
    withRefreshLock(dir, 'oauth:fam-2', job('c', 10)),
  ]);
  assert.deepEqual(results, ['a', 'b', 'c']);
  assert.ok(order.indexOf('a:end') < order.indexOf('b:start'), `same family waits: ${order.join(' ')}`);
  assert.ok(order.indexOf('c:start') < order.indexOf('a:end'), `other family runs at once: ${order.join(' ')}`);
});

test('a second process waits for the lock that the first process holds', async (t) => {
  const dir = await tempDir(t);
  const child = fork(HOLDER, [dir, 'oauth:shared', '300'], { stdio: ['ignore', 'ignore', 'inherit', 'ipc'] });
  t.after(() => { try { child.kill(); } catch { /* gone */ } });
  const events = [];
  child.on('message', (msg) => events.push([msg, Date.now()]));
  for (let i = 0; i < 200 && !events.some(([m]) => m === 'locked'); i += 1) await sleep(10);
  assert.ok(events.some(([m]) => m === 'locked'), 'the child holds the lock');

  let startedAt = 0;
  await withRefreshLock(dir, 'oauth:shared', async () => { startedAt = Date.now(); }, { pollMs: 10 });
  const releasedAt = events.find(([m]) => m === 'releasing')?.[1];
  assert.ok(releasedAt, 'the child released the lock');
  assert.ok(startedAt >= releasedAt, 'this process started only after the child released');
});

test('an old lease does not block, and a lock held too long ends the wait with REFRESH_LOCK_TIMEOUT', async (t) => {
  const dir = await tempDir(t);
  const db = openWorkspaceDb(path.join(dir, REFRESH_LOCK_FILENAME), {
    initSql: 'CREATE TABLE IF NOT EXISTS refresh_locks (family TEXT PRIMARY KEY, holder TEXT NOT NULL, expires_at INTEGER NOT NULL);',
  });
  db.prepare('INSERT INTO refresh_locks (family, holder, expires_at) VALUES (?, ?, ?)').run('oauth:stale', 'gone:1', Date.now() - 1);
  assert.equal(await withRefreshLock(dir, 'oauth:stale', async () => 'ran'), 'ran');

  db.prepare('INSERT INTO refresh_locks (family, holder, expires_at) VALUES (?, ?, ?)').run('oauth:busy', 'other:1', Date.now() + 60_000);
  await assert.rejects(
    withRefreshLock(dir, 'oauth:busy', async () => 'never', { waitMs: 80, pollMs: 10 }),
    (err) => err?.code === 'REFRESH_LOCK_TIMEOUT',
  );
});

test('a vault without a folder needs no lock', async () => {
  assert.equal(await withRefreshLock(null, 'oauth:memory', async () => 'ran'), 'ran');
});
