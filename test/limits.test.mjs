// The size limits of Loop (lib/limits.mjs): one place, safe defaults, valid overrides only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, stat, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { LIMITS, limitOf } from '../lib/limits.mjs';
import { reserveOperation, OPERATION_WINDOW_MS } from '../lib/upstream-operations.mjs';
import { ActivityLog } from '../lib/activity.mjs';
import { LoopStore } from '../lib/store.mjs';
import { closeWorkspaceDbsInDir, openUnifiedWorkspaceDb } from '../lib/storage/workspace-db.mjs';

async function withEnv(vars, fn) {
  const before = {};
  for (const [k, v] of Object.entries(vars)) {
    before[k] = process.env[k];
    process.env[k] = v;
  }
  try {
    return await fn();
  } finally {
    for (const [k, v] of Object.entries(before)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

test('limitOf gives the default, a valid override, and ignores a bad override', () => {
  assert.equal(limitOf('agentsPerWorkspace', {}), 1000);
  assert.equal(limitOf('agentsPerWorkspace', { LOOP_MAX_AGENTS: '2500' }), 2500);
  assert.equal(limitOf('agentsPerWorkspace', { LOOP_MAX_AGENTS: '10_000' }), 10_000);
  assert.equal(limitOf('agentsPerWorkspace', { LOOP_MAX_AGENTS: '0' }), 1000, 'below the minimum');
  assert.equal(limitOf('agentsPerWorkspace', { LOOP_MAX_AGENTS: '999999999' }), 1000, 'above the maximum');
  assert.equal(limitOf('agentsPerWorkspace', { LOOP_MAX_AGENTS: '12.5' }), 1000, 'not a whole number');
  assert.equal(limitOf('agentsPerWorkspace', { LOOP_MAX_AGENTS: 'lots' }), 1000);
  assert.equal(limitOf('agentsPerWorkspace', { LOOP_MAX_AGENTS: '  ' }), 1000);
  assert.throws(() => limitOf('noSuchLimit', {}), /Unknown Loop limit/);
  for (const [name, spec] of Object.entries(LIMITS)) {
    assert.ok(spec.min <= spec.def && spec.def <= spec.max, `${name}: default inside [min, max]`);
    assert.match(spec.env, /^LOOP_MAX_[A-Z_]+$/, `${name}: variable name`);
  }
});

test('one caller cannot fill the receipt store: the per-scope quota refuses only that caller', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'loop-receipt-scope-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const env = { LOOP_MAX_OPERATION_RECEIPTS_PER_SCOPE: '16' };
  const busy = ['agent', 'busy-bot'];
  for (let i = 0; i < 16; i += 1) {
    assert.equal(reserveOperation(dir, busy, `op-${i}`, { i }, 0, env).state, 'reserved');
  }
  const refused = reserveOperation(dir, busy, 'op-16', { i: 16 }, 0, env);
  assert.deepEqual(refused, { state: 'full', reason: 'scope' });
  assert.equal(reserveOperation(dir, ['agent', 'other-bot'], 'op-0', { i: 0 }, 0, env).state, 'reserved');
  // A retry of a known operation still gets its answer when the scope is full.
  assert.equal(reserveOperation(dir, busy, 'op-3', { i: 3 }, 0, env).state, 'uncertain');
  // After the window the old receipts expire and the caller can write again.
  assert.equal(reserveOperation(dir, busy, 'op-17', { i: 17 }, OPERATION_WINDOW_MS + 1, env).state, 'reserved');
});

test('a receipt store from before the quota gets the scope column and keeps its receipts', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'loop-receipt-legacy-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const old = new DatabaseSync(join(dir, 'upstream-operations.sqlite'));
  old.exec(`CREATE TABLE receipts (id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,
    ticket TEXT NOT NULL, expires INTEGER NOT NULL, done INTEGER NOT NULL DEFAULT 0)`);
  old.prepare('INSERT INTO receipts(id,fingerprint,ticket,expires) VALUES(?,?,?,?)').run('legacy', 'f', 't', OPERATION_WINDOW_MS);
  old.close();

  const env = { LOOP_MAX_OPERATION_RECEIPTS: '256' };
  assert.equal(reserveOperation(dir, ['owner'], 'fresh', { a: 1 }, 0, env).state, 'reserved');
  const db = new DatabaseSync(join(dir, 'upstream-operations.sqlite'));
  try {
    const cols = db.prepare('PRAGMA table_info(receipts)').all().map((c) => c.name);
    assert.ok(cols.includes('scope'));
    assert.equal(db.prepare("SELECT scope FROM receipts WHERE id = 'legacy'").get().scope, '');
    assert.equal(db.prepare('SELECT count(*) AS n FROM receipts').get().n, 2);
  } finally {
    db.close();
  }
});

test('the activity record keeps the newest rows up to its limit, and the mirror file rotates', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'loop-activity-cap-'));
  t.after(async () => {
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true });
  });
  await withEnv({ LOOP_MAX_ACTIVITY_ROWS: '1000' }, async () => {
    const log = new ActivityLog(dir);
    for (let i = 0; i < 1250; i += 1) log.record({ method: 'tools/call', target: `demo__step_${i}`, ok: true });
    await log.flush();
    const db = openUnifiedWorkspaceDb(dir);
    const n = db.prepare('SELECT count(*) AS n FROM activity_log').get().n;
    assert.ok(n >= 1000 && n < 1100, `rows kept: ${n}`);
    const newest = db.prepare('SELECT target FROM activity_log ORDER BY seq DESC LIMIT 1').get().target;
    assert.equal(newest, 'demo__step_1249');
    const oldestKept = db.prepare('SELECT target FROM activity_log ORDER BY seq ASC LIMIT 1').get().target;
    assert.notEqual(oldestKept, 'demo__step_0');

    // The mirror moves aside once it passes the size limit.
    await writeFile(log.file, 'x'.repeat(64));
    assert.equal(log._rotateMirrorIfNeeded(32), true);
    assert.equal(existsSync(`${log.file}.1`), true);
    assert.equal((await stat(`${log.file}.1`)).size, 64);
    assert.equal(log._rotateMirrorIfNeeded(32), false, 'no mirror left to move');
  });
});

test('the agent limit of a workspace comes from LOOP_MAX_AGENTS', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'loop-agent-cap-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await withEnv({ LOOP_MAX_AGENTS: '2' }, async () => {
    const store = new LoopStore(dir);
    await store.addAgent({ name: 'First', kind: 'claude-code' });
    await store.addAgent({ name: 'Second', kind: 'codex' });
    await assert.rejects(store.addAgent({ name: 'Third', kind: 'gemini' }), /Maximum number of agents/);
  });
  // Without the override the default (1,000) applies, so a third agent is fine.
  const store = new LoopStore(dir);
  const third = await store.addAgent({ name: 'Third', kind: 'gemini' });
  assert.ok(third);
});
