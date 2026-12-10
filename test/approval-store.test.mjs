// Approvals in workspace.db (lib/policies.mjs, arch-v2 step 1.8): each change is on disk at once, so
// one approval allows one call also across a crash; an older Loop's approvals.json is imported once.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { ApprovalQueue } from '../lib/policies.mjs';
import { closeWorkspaceDbsInDir, openUnifiedWorkspaceDb } from '../lib/storage/workspace-db.mjs';

async function tempDir(t) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-approvals-'));
  t.after(async () => {
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true });
  });
  return dir;
}

const rowCount = (dir) => Number(openUnifiedWorkspaceDb(dir).prepare('SELECT COUNT(*) AS n FROM approvals').get().n);

function ask(queue, { agentId = 'agent-1', fingerprint = 'fp-1', title = 'Send the invoice' } = {}) {
  return queue.create({ kind: 'tool', target: 'billing.send_invoice', title, agentId, fingerprint });
}

test('a decision and a use are on disk at once: a queue that starts after a crash sees them', async (t) => {
  const dir = await tempDir(t);
  const before = new ApprovalQueue({ dir });
  const used = ask(before);
  assert.equal(before.approve(used.id).ok, true);
  await before.flush(); // the yes is on disk (the old JSON queue also got this far)
  assert.equal(before.consume(used.id, 'fp-1', { agentId: 'agent-1' }).ok, true);
  const waiting = ask(before, { fingerprint: 'fp-2', title: 'Refund the order' });

  // No close() and no flush() after the use: as if the process stopped here. The old JSON queue
  // wrote the use later, so its next start found the approval still approved: a second call ran.
  const after = new ApprovalQueue({ dir });
  const again = after.consume(used.id, 'fp-1', { agentId: 'agent-1' });
  assert.equal(again.ok, false);
  assert.equal(again.status, 'consumed', 'one approval never allows a second call');
  assert.equal(after.get(waiting.id)?.status, 'pending');
  assert.equal(after.listPending().length, 1);
});

test('a use that Loop cannot write is refused, and the approval stays approved', async (t) => {
  const dir = await tempDir(t);
  const queue = new ApprovalQueue({ dir });
  const approval = ask(queue);
  queue.approve(approval.id);
  const writeChanges = queue._writeChanges.bind(queue);
  queue._writeChanges = () => {
    throw new Error('disk full');
  };
  const refused = queue.consume(approval.id, 'fp-1', { agentId: 'agent-1' });
  assert.deepEqual([refused.ok, refused.status], [false, 'unavailable']);
  assert.equal(queue.get(approval.id).status, 'approved');

  queue._writeChanges = writeChanges;
  assert.equal(queue.consume(approval.id, 'fp-1', { agentId: 'agent-1' }).ok, true);
  assert.equal(new ApprovalQueue({ dir }).get(approval.id).status, 'consumed');
});

test('after a no, or no answer, the owner can let exactly that call through: one time, for 10 minutes', async (t) => {
  const dir = await tempDir(t);
  let clock = Date.now();
  const queue = new ApprovalQueue({ dir, now: () => clock });
  const use = (fingerprint, agentId = 'agent-1') => {
    const yes = queue.findActive({ agentId, fingerprint });
    return yes?.status === 'approved' && queue.consume(yes.id, fingerprint, { agentId }).ok;
  };
  const no = ask(queue);
  assert.equal(queue.letOnce(no.id).status, 409, 'it still waits');
  queue.deny(no.id);
  const first = queue.letOnce(no.id);
  assert.equal(first.ok, true);
  assert.equal(queue.letOnce(no.id).approval.id, first.approval.id, 'two clicks are one yes');
  assert.equal(queue.get(no.id).status, 'denied', 'the question that is over stays over');
  assert.equal(new ApprovalQueue({ dir, now: () => clock }).findActive({ agentId: 'agent-1', fingerprint: 'fp-1' })?.id, first.approval.id, 'it is on disk');
  assert.equal(use('fp-2'), false, 'not another call');
  assert.equal(use('fp-1', 'agent-2'), false, 'not another agent');
  assert.equal(use('fp-1'), true);
  assert.equal(use('fp-1'), false, 'one time');

  const late = ask(queue, { fingerprint: 'fp-late' });
  clock += 11 * 60_000;
  assert.equal(queue.get(late.id).status, 'expired');
  assert.equal(queue.letOnce(late.id).ok, true);
  clock += 11 * 60_000;
  assert.equal(use('fp-late'), false, 'ten minutes');

  const guarded = queue.create({ agentId: 'agent-1', fingerprint: 'fp-guard', guard: true });
  queue.deny(guarded.id);
  assert.equal(queue.letOnce(guarded.id).status, 403);
  const again = queue.create({ agentId: 'agent-1', fingerprint: 'fp-guard', guard: true });
  assert.equal(queue.letOnce(guarded.id).status, 403, 'the agent asks again now');
  assert.equal(queue.letOnce(guarded.id, { ownerConfirmed: true }).approval.id, again.id, 'the yes is for the question that is open');
  assert.equal(use('fp-guard'), true);
});

test('approvals.json of an older Loop is imported once and kept as a backup', async (t) => {
  const dir = await tempDir(t);
  const now = Date.now();
  const base = { kind: 'tool', target: 'billing.send_invoice', title: 'Old question', agentId: 'agent-1', fingerprint: 'fp-old' };
  await writeFile(path.join(dir, 'approvals.json'), JSON.stringify({
    version: 1,
    seq: 41,
    records: [
      { ...base, id: 'apr_pending', status: 'pending', createdAtMs: now - 1000, expiresAtMs: now + 600_000, seq: 40 },
      { ...base, id: 'apr_approved', status: 'approved', decidedAt: new Date(now).toISOString(), createdAtMs: now - 900, expiresAtMs: now + 600_000, seq: 41 },
      { ...base, id: 'apr_expired', status: 'pending', createdAtMs: now - 900_000, expiresAtMs: now - 1, seq: 39 },
    ],
  }));

  const queue = new ApprovalQueue({ dir });
  assert.equal(queue.get('apr_pending')?.status, 'pending');
  assert.equal(queue.get('apr_approved')?.status, 'approved');
  assert.equal(queue.get('apr_expired'), null, 'an expired approval is left out');
  const files = await readdir(dir);
  assert.ok(files.includes('approvals.json.migrated'));
  assert.equal(files.includes('approvals.json'), false);
  const fresh = ask(queue, { fingerprint: 'fp-new' });
  assert.ok(queue._records.get(fresh.id)._seq > 41, 'the order goes on after the imported approvals');

  assert.equal(queue.consume('apr_approved', 'fp-old', { agentId: 'agent-1' }).ok, true);
  assert.equal(new ApprovalQueue({ dir }).get('apr_approved').status, 'consumed');
});

test('expired approvals leave the database at the next change', async (t) => {
  const dir = await tempDir(t);
  let clock = Date.now();
  const queue = new ApprovalQueue({ dir, ttlMs: 60_000, now: () => clock });
  ask(queue, { fingerprint: 'fp-a' });
  ask(queue, { fingerprint: 'fp-b' });
  assert.equal(rowCount(dir), 2);
  clock += 61_000;
  ask(queue, { fingerprint: 'fp-c' });
  assert.equal(rowCount(dir), 1, 'only the open question is on disk');
});
