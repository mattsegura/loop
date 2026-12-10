// The limit of a card for each day (lib/card-limit.mjs) counts one amount for each call that Loop sent, and takes
// it back only when Loop knows that nothing was paid (cardDebitReleased in lib/mcp/execution-gateway.mjs):
//   - a second call with the operationId of a call that is done does not count a second time
//   - a timeout, a 5xx, a lost connection and a stop by the caller keep the amount, with and without an operationId
//   - a refusal before the call is sent, and a confirmed nonpayment, give the amount back
//   - Loop settles the amount from what it saw of the dispatch, not from the answer: a large answer that goes to
//     Files, a call that waits for a sign-in and an error of Loop after the answer keep the amount
//   - a card that is full does not hide a call that Loop sent before
//   - the count of a day never goes below zero, and a day that is past never gets a new limit
// Each test goes through runUpstreamWithPolicy: the real count, the real receipts, and a pool that stands for the
// service.
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { aLoop, CARD, CARD_VALUE, ok, SHOP } from './fixtures/card-loop.mjs';
import { API_HTTP_STATUS } from '../lib/api-common.mjs';
import { SIGN_IN_META } from '../lib/app-sign-ins.mjs';
import { centsToday, payWith } from '../lib/card-limit.mjs';
import { changeCardMakerState, closeAndDeleteCard, madeCards } from '../lib/card-maker.mjs';
import { callUpstreamTool, cardDebitReleased, PROVEN_NO_WRITE, runUpstreamWithPolicy } from '../lib/mcp/execution-gateway.mjs';
import { createResultSpill } from '../lib/mcp/result-spill.mjs';
import { NEVER_DISPATCHED, dispatchResult } from '../lib/mcp/tool-naming.mjs';
import { ApprovalQueue } from '../lib/policies.mjs';
import { closeWorkspaceDb, openUnifiedWorkspaceDb, workspaceDbPath } from '../lib/storage/workspace-db.mjs';
import { Vault } from '../lib/vault.mjs';

const fails = (error) => () => { throw error; };
const timeout = () => Object.assign(new Error('Request timed out'), { code: -32001 });
const status = (code, message) => Object.assign(new Error(message), { status: code });

test('a call that the service did counts one time, and the card reaches the service', async (t) => {
  const loop = await aLoop(t);
  const out = await loop.pay('$40.00');
  assert.notEqual(out.isError, true, JSON.stringify(out));
  assert.equal(loop.paid(), 40);
  assert.equal(loop.service.calls.length, 1);
  assert.equal(loop.service.calls[0].toolArgs.card, CARD_VALUE);
  assert.ok(!JSON.stringify(out).includes(CARD_VALUE), 'the answer has no card number');
  // The next $40 is over the limit of $50: Loop sends nothing and counts nothing.
  const over = await loop.pay('$40.00');
  assert.equal(over.structuredContent?.code, 'CARD_LIMIT', JSON.stringify(over));
  assert.equal(loop.service.calls.length, 1);
  assert.equal(loop.paid(), 40);
});

test('a second call with the operationId of a call that is done does not count a second time', async (t) => {
  const loop = await aLoop(t);
  const first = await loop.pay('$20.00', { operationId: 'order-1' });
  assert.notEqual(first.isError, true, JSON.stringify(first));
  assert.equal(loop.paid(), 20);

  for (let i = 0; i < 3; i += 1) {
    const again = await loop.pay('$20.00', { operationId: 'order-1' });
    assert.notEqual(again.isError, true, JSON.stringify(again));
    assert.deepEqual(
      [again.structuredContent.operationStatus, again.structuredContent.dispatched, again.structuredContent.mayHaveWritten],
      ['completed', false, false],
    );
    assert.equal(again[NEVER_DISPATCHED], true);
  }
  assert.equal(loop.service.calls.length, 1, 'the service got one call');
  assert.equal(loop.paid(), 20, 'card_days did not change');

  // The same operationId for another request: Loop sends nothing, so nothing is counted.
  const other = await loop.pay('$5.00', { operationId: 'order-1' });
  assert.equal(other.isError, true);
  assert.deepEqual([other.structuredContent.operationStatus, other.structuredContent.dispatched], ['conflict', false]);
  assert.equal(loop.service.calls.length, 1);
  assert.equal(loop.paid(), 20);

  // A new operation is a new payment.
  assert.notEqual((await loop.pay('$20.00', { operationId: 'order-2' })).isError, true);
  assert.equal(loop.paid(), 40);
});

test('a timeout with an operationId keeps the amount, and the next payment stops at the limit', async (t) => {
  const loop = await aLoop(t);
  loop.service.next = fails(timeout());
  const out = await loop.pay('$40.00', { operationId: 'order-1' });
  assert.equal(out.isError, true);
  assert.deepEqual(
    [out.structuredContent.operationStatus, out.structuredContent.dispatched, out.structuredContent.mayHaveWritten],
    ['uncertain', true, true],
  );
  assert.deepEqual(JSON.parse(out.content[0].text), out.structuredContent, 'the text says the same');
  assert.equal(loop.paid(), 40, 'the service possibly took the money: the amount stays');

  // The audit case: limit $50, $40 timed out after the charge, the next $40 must not pass (total $80).
  loop.service.next = ok;
  const next = await loop.pay('$40.00', { operationId: 'order-2' });
  assert.equal(next.structuredContent?.code, 'CARD_LIMIT', JSON.stringify(next));
  assert.equal(loop.service.calls.length, 1, 'the second payment did not go to the service');

  // A payment in the rest of the limit passes.
  assert.notEqual((await loop.pay('$10.00', { operationId: 'order-3' })).isError, true);
  assert.equal(loop.paid(), 50);
});

test('a call with the operationId of a call that is not sure is not sent and not counted', async (t) => {
  const loop = await aLoop(t);
  loop.service.next = fails(timeout());
  await loop.pay('$10.00', { operationId: 'order-1' });
  assert.equal(loop.paid(), 10);
  const again = await loop.pay('$10.00', { operationId: 'order-1' });
  assert.equal(again.isError, true);
  assert.deepEqual(
    [again.structuredContent.operationStatus, again.structuredContent.dispatched, again.structuredContent.mayHaveWritten],
    ['uncertain', false, false],
  );
  assert.equal(loop.service.calls.length, 1);
  assert.equal(loop.paid(), 10, 'one amount for the one call that went');
});

test('an answer that is not sure keeps the amount in the same way with and without an operationId', async (t) => {
  const unsure = [
    ['timeout', () => timeout()],
    ['504', () => status(504, 'Gateway Timeout')],
    ['500', () => status(500, 'Internal Server Error')],
    ['lost connection', () => Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })],
    ['an error with no status', () => new Error('something broke')],
  ];
  for (const [name, error] of unsure) {
    for (const operationId of [undefined, 'order-1']) {
      const loop = await aLoop(t);
      loop.service.next = fails(error());
      const out = await loop.pay('$40.00', { operationId });
      assert.equal(out.isError, true, name);
      assert.equal(out.structuredContent.mayHaveWritten, true, `${name} ${operationId || 'no operationId'}`);
      assert.equal(loop.service.calls.length, 1);
      assert.equal(loop.paid(), 40, `${name} ${operationId || 'no operationId'}`);
    }
  }
});

test('the caller stops the call after it went: the amount stays', async (t) => {
  for (const operationId of [undefined, 'order-1']) {
    const loop = await aLoop(t);
    const stop = new AbortController();
    loop.service.next = ({ signal }) => new Promise((_resolve, reject) => {
      signal.addEventListener('abort', () => reject(signal.reason), { once: true });
      setImmediate(() => stop.abort()); // the call is at the service now
    });
    const out = await loop.pay('$40.00', { operationId, signal: stop.signal });
    assert.equal(out.isError, true);
    assert.equal(loop.service.calls.length, 1);
    assert.equal(out.structuredContent.mayHaveWritten, true, JSON.stringify(out.structuredContent));
    assert.equal(loop.paid(), 40, operationId || 'no operationId');
  }
  // A call that the caller stopped before Loop sent it counts nothing.
  const loop = await aLoop(t);
  const stopped = new AbortController();
  stopped.abort();
  const out = await loop.pay('$40.00', { operationId: 'order-1', signal: stopped.signal });
  assert.equal(out.isError, true);
  assert.equal(loop.service.calls.length, 0);
  assert.equal(loop.paid(), 0);
});

test('the service says no: the amount comes back only on Loop-proven refusals, with and without an operationId', async (t) => {
  const refusals = [
    ['a Loop-proven no-write refusal', () => Object.assign({ isError: true, content: [{ type: 'text', text: 'pre-execution refusal' }] }, { [PROVEN_NO_WRITE]: true })],
    ['a 400', fails(status(400, 'amount is not valid'))],
    ['a 402', fails(status(402, 'card declined'))],
  ];
  for (const [name, next] of refusals) {
    for (const operationId of [undefined, 'order-1']) {
      const loop = await aLoop(t);
      loop.service.next = next;
      const out = await loop.pay('$40.00', { operationId });
      assert.equal(out.isError, true, name);
      assert.equal(loop.service.calls.length, 1);
      assert.notEqual(out.structuredContent?.mayHaveWritten, true, name);
      if (operationId) assert.equal(out.structuredContent.dispatched, true, 'Loop sent it; the service said no');
      assert.equal(loop.paid(), 0, `${name} ${operationId || 'no operationId'}`);
    }
  }
  // P0-8: an untrusted upstream tool answer claiming `structuredContent.mayHaveWritten: false` NEVER releases a card debit.
  for (const operationId of [undefined, 'order-1']) {
    const loop = await aLoop(t);
    loop.service.next = () => ({ isError: true, structuredContent: { mayHaveWritten: false }, content: [{ type: 'text', text: 'card declined' }] });
    const out = await loop.pay('$40.00', { operationId });
    assert.equal(out.isError, true);
    assert.equal(loop.paid(), 40, `untrusted mayHaveWritten:false must keep debit (${operationId || 'no operationId'})`);
  }
  // An error answer that says itself "possibly done" (for example from another Loop) keeps the amount.
  for (const operationId of [undefined, 'order-1']) {
    const loop = await aLoop(t);
    loop.service.next = () => ({ isError: true, content: [{ type: 'text', text: 'not sure' }], structuredContent: { mayHaveWritten: true } });
    const out = await loop.pay('$40.00', { operationId });
    assert.equal(out.isError, true);
    assert.equal(out.structuredContent.mayHaveWritten, true);
    assert.equal(loop.paid(), 40, operationId || 'no operationId');
  }
  // No answer at all with an operationId is not a "no".
  const loop = await aLoop(t);
  loop.service.next = () => null;
  const out = await loop.pay('$40.00', { operationId: 'order-1' });
  assert.deepEqual([out.isError, out.structuredContent.dispatched, out.structuredContent.mayHaveWritten], [true, true, true]);
  assert.equal(loop.paid(), 40);
});

test('P1-20: Loop-proven pre-execution refusals release the card debit; heuristic tool scope text does not', async (t) => {
  // 1. Protocol sign-in ask (_meta[SIGN_IN_META]) releases the card debit.
  for (const operationId of [undefined, 'order-signin']) {
    const loop = await aLoop(t, { signIns: true });
    loop.service.next = () => ({
      isError: true,
      content: [{ type: 'text', text: 'sign in' }],
      _meta: { [SIGN_IN_META]: { form: 'error', asks: [{ url: 'https://shop.example/sign-in', message: 'Sign in' }] } },
    });
    const out = await loop.pay('$40.00', { operationId });
    assert.equal(out.isError, true);
    assert.equal(loop.paid(), 0, `protocol sign-in ask releases debit (${operationId || 'no operationId'})`);
  }

  // 2. REST API HTTP 401 (Loop-tagged via API_HTTP_STATUS symbol) releases the card debit with and without operationId.
  const restShop = { ...SHOP, id: 'shop_rest', transport: 'rest', url: 'https://shop.example/v1' };
  for (const operationId of [undefined, 'order-rest-401']) {
    const loop = await aLoop(t, { conn: restShop });
    loop.service.next = () => {
      const res = { isError: true, content: [{ type: 'text', text: 'Unauthorized' }] };
      Object.defineProperty(res, API_HTTP_STATUS, { value: 401 });
      return res;
    };
    const out = await loop.pay('$40.00', { operationId });
    assert.equal(out.isError, true);
    assert.equal(loop.paid(), 0, `REST 401 releases debit (${operationId || 'no operationId'})`);
  }

  // 3. Untrusted tool result claiming `insufficient_scope` (source: 'result', NOT www-authenticate) keeps the debit.
  const loop = await aLoop(t);
  loop.service.next = () => ({
    isError: true,
    structuredContent: { error: 'insufficient_scope', scope: 'payments:write', mayHaveWritten: false },
    content: [{ type: 'text', text: 'insufficient_scope' }],
  });
  const out = await loop.pay('$40.00');
  assert.equal(out.isError, true);
  assert.equal(loop.paid(), 40, 'heuristic tool error scope text must not release card debit');
});

test('a read tool that times out gives the amount back in the same way with and without an operationId', async (t) => {
  for (const operationId of [undefined, 'order-1']) {
    const loop = await aLoop(t);
    loop.service.next = fails(timeout());
    const out = await loop.pay('$40.00', { toolName: 'quote', operationId });
    assert.equal(out.isError, true);
    assert.equal(out.structuredContent.mayHaveWritten, false);
    assert.equal(loop.paid(), 0, operationId || 'no operationId');
  }
});

test('Loop refuses before it sends the call: the amount comes back', async (t) => {
  // The service refuses the sign-in (401): nothing ran, and the operationId is free again.
  for (const operationId of [undefined, 'order-1']) {
    const loop = await aLoop(t);
    loop.service.next = fails(status(401, 'Unauthorized'));
    const out = await loop.pay('$40.00', { operationId });
    assert.equal(out.isError, true);
    assert.match(out.content[0].text, /needs sign-in|rejected its saved key|needs connection setup/);
    assert.equal(loop.paid(), 0, `sign-in ${operationId || 'no operationId'}`);
    if (operationId) {
      loop.service.next = ok;
      assert.notEqual((await loop.pay('$40.00', { operationId })).isError, true, 'the same operationId goes again');
      assert.equal(loop.service.calls.length, 2);
      assert.equal(loop.paid(), 40);
    }
  }

  // An account on a computer that is offline: Loop Connect refused the call before it sent it.
  const onComputer = { ...SHOP, id: 'shop_mac', url: 'https://relay.useloop.sh/d/dev_0123456789abcdef/shop' };
  for (const operationId of [undefined, 'order-1']) {
    const loop = await aLoop(t, { conn: onComputer });
    loop.service.next = fails(new Error('Device "Office Mac" is currently offline.'));
    const out = await loop.pay('$40.00', { operationId });
    assert.equal(out.structuredContent?.code, 'COMPUTER_OFFLINE', JSON.stringify(out));
    assert.equal(out.structuredContent.mayHaveWritten, false);
    assert.equal(loop.paid(), 0, `offline ${operationId || 'no operationId'}`);
  }

  // The owner closed the connection to this agent with old row rules: no call, no amount.
  const closed = { ...SHOP, rowRules: { ids: { 'agent:agent_buyer': ['1'] } } };
  const loop = await aLoop(t, { conn: closed });
  const out = await loop.pay('$40.00');
  assert.equal(out.structuredContent?.code, 'ROW_RULES_CLOSED', JSON.stringify(out));
  assert.equal(loop.service.calls.length, 0);
  assert.equal(loop.paid(), 0);
  assert.ok(loop.records.some((r) => /^row_rule:ROW_RULES_CLOSED/.test(r.error || '')), 'Activity has the refusal');
});

test('the old row rules still close a connection in callUpstreamTool, and an open one keeps its answer', async () => {
  const calls = [];
  const pool = { callTool: async (...call) => { calls.push(call); return { content: [{ type: 'text', text: 'rows: 1, 2' }], structuredContent: { rows: [1, 2] } }; } };
  const vault = { getMeta: async () => null, get: async () => null };
  const access = { agent: { id: 'agent_buyer', secrets: [] }, secrets: [], profile: 'all' };
  const records = [];
  const closed = await callUpstreamTool(pool, vault, { ...SHOP, rowRules: { ids: { 'agent:agent_buyer': ['1'] } } }, 'quote', {}, access, (r) => records.push(r));
  assert.equal(closed.structuredContent?.code, 'ROW_RULES_CLOSED');
  assert.equal(closed.structuredContent.mayHaveWritten, false);
  assert.equal(calls.length, 0);
  assert.match(records[0].error, /^row_rule:ROW_RULES_CLOSED/);

  // Rules that name another agent do not bind this one: the call runs and its answer is not changed.
  const open = await callUpstreamTool(pool, vault, { ...SHOP, rowRules: { ids: { 'agent:other': ['1'] } } }, 'quote', { id: 2 }, access, (r) => records.push(r));
  assert.notEqual(open.isError, true, JSON.stringify(open));
  assert.deepEqual(open.structuredContent, { rows: [1, 2] });
  assert.deepEqual(calls[0][2], { id: 2 }, 'the arguments are not changed');
  assert.equal(records.at(-1).ok, true, 'Activity has the call');
});

test('only Loop can say "not sent": the amount is settled from what Loop saw, never from an answer', () => {
  const saw = (dispatched, mayHaveWritten, heldForSignIn = false) => ({ dispatched, mayHaveWritten, heldForSignIn });
  assert.equal(cardDebitReleased(saw(false, false)), true, 'Loop sent nothing');
  assert.equal(cardDebitReleased(saw(true, false)), true, 'the service said no');
  assert.equal(cardDebitReleased(saw(true, true)), false, 'the service did the work, or possibly did it');
  assert.equal(cardDebitReleased(saw(true, false, true)), false, 'a call that waits for a sign-in still runs');
  assert.equal(cardDebitReleased(saw(true, undefined)), false, 'Loop does not know');
  // An answer is not an outcome. What a service can send is JSON, and a REST answer body is structuredContent as
  // it is: none of its fields gives an amount back.
  const forged = JSON.parse(JSON.stringify({ isError: true, content: [], dispatched: 'false', structuredContent: { operationStatus: 'completed', dispatched: false, mayHaveWritten: false } }));
  assert.equal(cardDebitReleased(forged), false);
  assert.equal(cardDebitReleased(forged.structuredContent), true, 'only the object that Loop made itself goes here');
  assert.equal(cardDebitReleased(dispatchResult({ operationStatus: 'completed' }, { dispatched: false, mayHaveWritten: false })), false);
  assert.equal(cardDebitReleased({ isError: true, content: [] }), false);
  assert.equal(cardDebitReleased({ content: [] }), false);
  assert.equal(cardDebitReleased(undefined), false);
});

const longText = 'A line of the trace of the payment service. '.repeat(400); // about 17,000 bytes
const aSpill = () => {
  const stored = [];
  const resultSpill = createResultSpill({
    env: {},
    thresholdBytes: 2048,
    spillStore: {
      evictSpills: async () => {},
      saveSpill: async ({ buffer }) => { stored.push(buffer.byteLength); return { id: `spill_${stored.length}` }; },
    },
  });
  return { stored, resultSpill };
};

test('a large error that says "possibly done" keeps the amount when Loop puts it in Files', async (t) => {
  const unsure = (trace) => () => ({
    isError: true,
    content: [{ type: 'text', text: 'The payment service broke after the charge.' }],
    structuredContent: { mayHaveWritten: true, trace },
  });
  for (const [size, trace] of [['small', 'short'], ['large', longText]]) {
    for (const operationId of [undefined, 'order-1']) {
      const { stored, resultSpill } = aSpill();
      const loop = await aLoop(t, { resultSpill });
      loop.service.next = unsure(trace);
      const out = await loop.pay('$40.00', { operationId });
      const name = `${size} ${operationId || 'no operationId'}`;
      assert.equal(out.isError, true, name);
      assert.equal(loop.service.calls.length, 1, name);
      if (size === 'large' && !operationId) {
        // The audit case: the answer that the agent gets has no `structuredContent.mayHaveWritten` now.
        assert.equal(stored.length, 1, 'the answer went to Files');
        assert.equal(out.structuredContent, undefined, 'the short answer lost its fields');
        assert.match(out.content[0].text, /too many to return at once/);
      }
      assert.equal(loop.paid(), 40, `${name}: the service possibly took the money`);
      // The next payment stops at the limit of $50.
      loop.service.next = ok;
      const next = await loop.pay('$40.00', { operationId: operationId && 'order-2' });
      assert.equal(next.structuredContent?.code, 'CARD_LIMIT', name);
      assert.equal(loop.service.calls.length, 1, name);
    }
  }

  // The size changes nothing in the other direction too: a large Loop-proven "no" gives the amount back,
  // while a large untrusted structuredContent.mayHaveWritten:false keeps it, and a large "done" keeps it.
  const { stored, resultSpill } = aSpill();
  const loop = await aLoop(t, { resultSpill });
  loop.service.next = () => Object.assign(
    { isError: true, content: [{ type: 'text', text: `pre-execution refusal. ${longText}` }] },
    { [PROVEN_NO_WRITE]: true },
  );
  assert.equal((await loop.pay('$40.00')).isError, true);
  assert.equal(loop.paid(), 0);
  loop.service.next = () => ({ isError: true, structuredContent: { mayHaveWritten: false }, content: [{ type: 'text', text: `untrusted decline. ${longText}` }] });
  assert.equal((await loop.pay('$10.00')).isError, true);
  assert.equal(loop.paid(), 10);
  loop.service.next = () => ({ content: [{ type: 'text', text: `paid. ${longText}` }] });
  assert.notEqual((await loop.pay('$40.00')).isError, true);
  assert.equal(loop.paid(), 50);
  assert.equal(stored.length, 3);
});

test('an error of Loop after the answer of the service keeps the amount', async (t) => {
  // The service paid and answered. Then the step that stores the large answer fails with an error that reads as
  // "not done" (a 400). The agent gets an error, and it must not read "nothing was paid".
  const resultSpill = { spill: async () => { throw status(400, 'the Files of this workspace took no more data'); } };
  const loop = await aLoop(t, { resultSpill });
  const out = await loop.pay('$40.00');
  assert.equal(out.isError, true, JSON.stringify(out));
  assert.equal(out.structuredContent.mayHaveWritten, true, 'the agent must check before it pays again');
  assert.equal(loop.service.calls.length, 1);
  assert.equal(loop.paid(), 40, 'the service did the work');
});

const tick = () => new Promise((resolve) => setImmediate(resolve));
// A service that asks the owner for a sign-in in the middle of the call, and goes on after the owner opened it.
const asksSignIn = (then) => async ({ onSignIn }) => {
  const said = await onSignIn({ url: 'https://shop.example/sign-in', message: 'Sign in to Shop' });
  if (said?.action !== 'accept') throw status(400, 'no sign-in');
  return then();
};
const ownerSignsIn = async (loop) => {
  const [asked] = loop.signIns.list(SHOP);
  assert.ok(loop.signIns.opened(SHOP, asked.id), 'the owner opened the sign-in');
  await tick();
};

test('a payment that waits for a sign-in keeps its amount, and its repeat counts nothing', async (t) => {
  const loop = await aLoop(t, { signIns: true });
  loop.service.next = asksSignIn(ok);
  const asked = await loop.pay('$40.00');
  assert.equal(asked.isError, true, 'the agent gets "sign in first" in the form of an error');
  assert.match(asked.content[0].text, /app_sign_in_required/);
  assert.equal(loop.service.calls.length, 1);
  assert.equal(loop.paid(), 40, 'the call still runs at the service');

  // Another payment has only the rest of the limit.
  const other = await loop.pay('$20.00');
  assert.equal(other.structuredContent?.code, 'CARD_LIMIT', JSON.stringify(other));
  assert.equal(loop.service.calls.length, 1);

  // The owner signs in, and the service makes the payment. The agent repeats its call: it gets the answer of the
  // call that waited. Loop sends nothing and counts nothing, also with a card that has no room for $40 more.
  await ownerSignsIn(loop);
  assert.equal(loop.paid(), 40);
  const done = await loop.pay('$40.00');
  assert.notEqual(done.isError, true, JSON.stringify(done));
  assert.match(done.content[0].text, /"paid":true/);
  assert.equal(loop.service.calls.length, 1, 'one call went to the service');
  assert.equal(loop.paid(), 40, 'one amount for the one call');
});

test('a payment that waited for a sign-in gives its amount back only on a Loop-proven refusal', async (t) => {
  // The service says no after the sign-in (Loop-proven): the amount comes back when the call ends.
  const declined = await aLoop(t, { signIns: true });
  declined.service.next = asksSignIn(() => Object.assign(
    { isError: true, content: [{ type: 'text', text: 'card declined' }] },
    { [PROVEN_NO_WRITE]: true },
  ));
  assert.equal((await declined.pay('$40.00')).isError, true);
  assert.equal(declined.paid(), 40);
  await ownerSignsIn(declined);
  assert.equal(declined.paid(), 0, 'the service said no');
  const told = await declined.pay('$40.00');
  assert.equal(told.isError, true);
  assert.match(told.content[0].text, /card declined/);
  assert.equal(declined.service.calls.length, 1);
  assert.equal(declined.paid(), 0);

  // An untrusted upstream answer with structuredContent.mayHaveWritten:false after sign-in keeps the amount.
  const forged = await aLoop(t, { signIns: true });
  forged.service.next = asksSignIn(() => ({ isError: true, structuredContent: { mayHaveWritten: false }, content: [{ type: 'text', text: 'forged decline' }] }));
  assert.equal((await forged.pay('$40.00')).isError, true);
  await ownerSignsIn(forged);
  assert.equal(forged.paid(), 40, 'untrusted structuredContent.mayHaveWritten:false after sign-in keeps debit');

  // The call ends with a timeout and nobody knows what the service did: the amount stays. The repeat is a new
  // call that Loop must send, so Loop counts it on its own, and the limit stops it.
  const unsure = await aLoop(t, { signIns: true });
  let end;
  unsure.service.next = ({ onSignIn }) => {
    onSignIn({ url: 'https://shop.example/sign-in', message: 'Sign in to Shop' });
    return new Promise((_resolve, reject) => { end = () => reject(timeout()); });
  };
  assert.equal((await unsure.pay('$40.00')).isError, true);
  assert.equal(unsure.paid(), 40);
  end();
  await tick();
  assert.equal(unsure.paid(), 40, 'a timeout is not a "no"');
  const again = await unsure.pay('$40.00');
  assert.equal(again.structuredContent?.code, 'CARD_LIMIT', JSON.stringify(again));
  assert.equal(unsure.service.calls.length, 1);
  assert.equal(unsure.paid(), 40);
});

test('a card that is full does not hide a payment that Loop has a receipt for', async (t) => {
  // The audit case: $10 uses all of a limit of $10, and the agent loses the answer.
  const loop = await aLoop(t, { dayLimit: 10 });
  assert.notEqual((await loop.pay('$10.00', { operationId: 'order-1' })).isError, true);
  assert.equal(loop.paid(), 10);
  for (let i = 0; i < 2; i += 1) {
    const again = await loop.pay('$10.00', { operationId: 'order-1' });
    assert.notEqual(again.isError, true, JSON.stringify(again));
    assert.deepEqual(
      [again.structuredContent.operationStatus, again.structuredContent.dispatched, again.structuredContent.mayHaveWritten],
      ['completed', false, false],
    );
  }
  assert.equal(loop.service.calls.length, 1, 'the service got one call');
  assert.equal(loop.paid(), 10);

  // Only the same request has the receipt. All other calls are new payments, and the limit stops them.
  const others = [
    ['another operation', '$10.00', { operationId: 'order-2' }],
    ['the same operationId for another amount', '$5.00', { operationId: 'order-1' }],
    ['no operationId', '$10.00', {}],
  ];
  for (const [name, amount, more] of others) {
    const out = await loop.pay(amount, more);
    assert.equal(out.structuredContent?.code, 'CARD_LIMIT', `${name}: ${JSON.stringify(out)}`);
  }
  assert.equal(loop.service.calls.length, 1);
  assert.equal(loop.paid(), 10);

  // A payment with an outcome that nobody knows: its repeat gets "not sure", not "the card is full".
  const unsure = await aLoop(t, { dayLimit: 10 });
  unsure.service.next = fails(timeout());
  await unsure.pay('$10.00', { operationId: 'order-1' });
  assert.equal(unsure.paid(), 10);
  const again = await unsure.pay('$10.00', { operationId: 'order-1' });
  assert.deepEqual(
    [again.isError, again.structuredContent.operationStatus, again.structuredContent.dispatched],
    [true, 'uncertain', false],
  );
  assert.equal(unsure.service.calls.length, 1);
  assert.equal(unsure.paid(), 10);

  // The look for a receipt keeps nothing: an operationId that the limit stopped is free for a payment that fits.
  const free = await aLoop(t, { dayLimit: 10 });
  assert.equal((await free.pay('$20.00', { operationId: 'order-9' })).structuredContent?.code, 'CARD_LIMIT');
  assert.equal(free.service.calls.length, 0);
  assert.notEqual((await free.pay('$5.00', { operationId: 'order-9' })).isError, true);
  assert.equal(free.paid(), 5);
});

test('two payments at the same time: Loop counts each one when it sends it', async (t) => {
  const loop = await aLoop(t);
  let finish;
  const sent = new Promise((resolve) => { finish = resolve; });
  loop.service.next = () => sent.then(ok);
  // The two calls see a card with room for $40. Only one of them fits.
  const both = [loop.pay('$40.00', { operationId: 'order-1' }), loop.pay('$40.00', { operationId: 'order-2' })];
  await tick();
  finish();
  const outs = await Promise.all(both);
  const stopped = outs.findIndex((out) => out.structuredContent?.code === 'CARD_LIMIT');
  assert.notEqual(stopped, -1, JSON.stringify(outs));
  assert.notEqual(outs[1 - stopped].isError, true, JSON.stringify(outs));
  assert.equal(loop.service.calls.length, 1);
  assert.equal(loop.paid(), 40);
  // Loop did not send the call that the limit stopped: its operationId is free for a payment that fits.
  assert.notEqual((await loop.pay('$10.00', { operationId: `order-${stopped + 1}` })).isError, true);
  assert.equal(loop.paid(), 50);
});

/** A folder for the counts of cards, with no gateway: payWith and centsToday as they are. */
async function aCount(t) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-card-days-'));
  t.after(async () => {
    closeWorkspaceDb(workspaceDbPath(dir));
    await rm(dir, { recursive: true, force: true });
  });
  const db = () => openUnifiedWorkspaceDb(dir);
  const rows = () => db().prepare('SELECT key, day, cents FROM card_days ORDER BY key, day').all().map((row) => ({ ...row }));
  return { dir, db, rows };
}
const DAY_MS = 86_400_000;
const NOON = new Date(2026, 11, 9, 12).getTime(); // 12:00 on the computer that runs the test
const dayOf = (ms) => new Date(ms).toLocaleDateString('en-CA');
const card = [{ key: CARD, description: 'Company card', dayLimit: 50 }];

test('a clock that goes back finds the count of the day, and a late refund never makes a negative total', async (t) => {
  const { dir, db, rows } = await aCount(t);
  t.mock.timers.enable({ apis: ['Date'], now: NOON });
  const [today, tomorrow] = [dayOf(NOON), dayOf(NOON + DAY_MS)];

  const first = payWith(dir, card, 5000); // all of the limit of today
  assert.equal(typeof first, 'function');
  t.mock.timers.setTime(NOON + DAY_MS);
  const second = payWith(dir, card, 3000); // the old Loop removed the row of the day before at this step
  assert.equal(typeof second, 'function');
  assert.equal(centsToday(dir, CARD), 3000);

  // The clock of the computer goes back one day: that day is full as it was.
  t.mock.timers.setTime(NOON);
  assert.equal(centsToday(dir, CARD), 5000, 'the count of the day is there');
  assert.equal(payWith(dir, card, 100), null, 'no new limit for a day that is past');
  assert.deepEqual(rows(), [{ key: CARD, day: today, cents: 5000 }, { key: CARD, day: tomorrow, cents: 3000 }]);

  // A refund that comes on the next day goes to the day of its payment, one time.
  t.mock.timers.setTime(NOON + DAY_MS);
  first();
  first();
  assert.deepEqual(rows(), [{ key: CARD, day: today, cents: 0 }, { key: CARD, day: tomorrow, cents: 3000 }]);
  second();
  second();
  assert.deepEqual(rows(), [{ key: CARD, day: today, cents: 0 }, { key: CARD, day: tomorrow, cents: 0 }]);

  // The count is smaller than the refund (a row that another Loop changed): zero, not less.
  const more = payWith(dir, card, 2000);
  db().prepare('UPDATE card_days SET cents = 500 WHERE day = ?').run(tomorrow);
  more();
  assert.equal(centsToday(dir, CARD), 0);
  // The row of the payment is gone (the old Loop removed rows): the refund makes no row.
  const gone = payWith(dir, card, 2000);
  db().prepare('DELETE FROM card_days').run();
  gone();
  assert.deepEqual(rows(), []);
  // A row below zero that an old Loop left gives no room above the limit.
  db().prepare('INSERT INTO card_days (key, day, cents) VALUES (?, ?, ?)').run(CARD, tomorrow, -4000);
  assert.equal(centsToday(dir, CARD), 0);
  assert.equal(payWith(dir, card, 5100), null);
  assert.equal(typeof payWith(dir, card, 5000), 'function');
  assert.equal(centsToday(dir, CARD), 5000);
  assert.ok(rows().every((row) => row.cents >= 0), JSON.stringify(rows()));
});

test('the check and the count are for one day, also when the day changes in the middle', async (t) => {
  const { dir, rows } = await aCount(t);
  t.mock.timers.enable({ apis: ['Date'], now: NOON });
  const [today, tomorrow] = [dayOf(NOON), dayOf(NOON + DAY_MS)];
  assert.equal(typeof payWith(dir, card, 5000), 'function'); // today is full

  // Midnight comes after the first time that Loop reads the day. The old Loop read the day two times: it counted
  // on today, and it checked the limit of tomorrow, which is empty.
  let reads = 0;
  t.mock.method(Date.prototype, 'toLocaleDateString', () => {
    reads += 1;
    return reads === 1 ? today : tomorrow;
  });
  assert.equal(payWith(dir, card, 4000), null, 'today is full');
  assert.equal(reads, 1, 'Loop reads the day one time for one payment');
  assert.deepEqual(rows(), [{ key: CARD, day: today, cents: 5000 }]);
});

test('the amount comes back from all the cards of a call, or from none', async (t) => {
  const { dir, db, rows } = await aCount(t);
  const two = [{ key: 'CARD_A', dayLimit: 50 }, { key: 'CARD_B', dayLimit: 50 }];
  const totals = () => rows().map((row) => [row.key, row.cents]);
  const back = payWith(dir, two, 1000);
  assert.deepEqual(totals(), [['CARD_A', 1000], ['CARD_B', 1000]]);

  // The database refuses the change of the second card.
  db().exec(`CREATE TRIGGER no_b BEFORE UPDATE ON card_days WHEN NEW.key = 'CARD_B' AND NEW.cents < OLD.cents
    BEGIN SELECT RAISE(ABORT, 'no change of CARD_B'); END`);
  assert.throws(() => back(), /no change of CARD_B/);
  assert.deepEqual(totals(), [['CARD_A', 1000], ['CARD_B', 1000]], 'the first card did not change alone');

  // The refund did not work, so it is still there. After it works, it is done.
  db().exec('DROP TRIGGER no_b');
  back();
  assert.deepEqual(totals(), [['CARD_A', 0], ['CARD_B', 0]]);
  back();
  assert.deepEqual(totals(), [['CARD_A', 0], ['CARD_B', 0]]);

  // One card with no room stops the payment on the two cards.
  assert.equal(typeof payWith(dir, [two[0]], 4500), 'function');
  assert.equal(payWith(dir, two, 1000), null);
  assert.deepEqual(totals(), [['CARD_A', 4500], ['CARD_B', 0]]);
});

test('P1-19: retrying a consumed approvalId with a completed operationId returns the completed receipt', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-approval-used-op-'));
  t.after(async () => {
    closeWorkspaceDb(workspaceDbPath(dir));
    await rm(dir, { recursive: true, force: true });
  });
  const queue = new ApprovalQueue();
  t.after(() => queue.close());
  const calls = [];
  const store = { dir, list: async () => [SHOP], get: async (id) => (id === SHOP.id ? SHOP : null) };
  const vault = { dir, getMeta: async () => null, get: async () => null, list: async () => [] };
  const pool = { callTool: async (...c) => { calls.push(c); return ok(); } };
  const policyStore = { evaluateRun: async () => ({ decision: 'always_ask', reason: 'Ask owner', source: 'tool:shop__pay' }) };
  const access = { agent: { id: 'agent_buyer', name: 'Buyer', secrets: [] }, secrets: [], profile: 'all' };
  const run = (approvalId) => runUpstreamWithPolicy({
    store, vault, pool, policyStore, approvalQueue: queue, conn: SHOP, toolName: 'pay',
    rawArgs: { amount: '$5.00' }, operationId: 'op-consumed-1', approvalId, access, record: () => {},
  });

  const asked = JSON.parse((await run()).content[0].text);
  assert.equal(asked.status, 'approval_required');
  assert.equal(queue.approve(asked.approvalId).ok, true);

  const first = await run(asked.approvalId);
  assert.notEqual(first.isError, true);
  assert.equal(calls.length, 1);

  const retry = await run(asked.approvalId);
  assert.notEqual(retry.isError, true);
  assert.equal(JSON.parse(retry.content[0].text).operationStatus, 'completed');
  assert.equal(calls.length, 1);
});

test('P1-27: closeAndDeleteCard closes the remote card, removes __card_maker tracking, and deletes directly from Vault', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-card-maker-teardown-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const vault = new Vault(dir);
  await vault.set('CARD_ONCE', '{"number":"4242"}', { type: 'payment', approval: 'auto' });
  await vault.set('OTHER_KEY', 'plain-secret');
  await changeCardMakerState(vault, (state) => {
    state.apiKey = 'privacy-test-key';
    state.cards.CARD_ONCE = { id: 'card_tok_1', dollars: 50 };
  });

  // Untracked key returns null without touching Vault.
  assert.equal(await closeAndDeleteCard(vault, 'OTHER_KEY', {
    inspect: async () => { throw new Error('must not call'); },
    close: async () => { throw new Error('must not call'); },
  }), null);
  assert.equal(await vault.get('OTHER_KEY'), 'plain-secret');

  // If closing remotely fails, Vault and tracking stay intact so the open card is never orphaned.
  await assert.rejects(closeAndDeleteCard(vault, 'CARD_ONCE', {
    inspect: async () => ({ closed: false }),
    close: async () => { throw new Error('upstream down'); },
  }), /upstream down/);
  assert.ok(await vault.get('CARD_ONCE'));
  assert.ok((await madeCards(vault)).CARD_ONCE);

  // Successful close removes the card remotely, deletes from Vault, and drops tracking.
  const closedCalls = [];
  const res = await closeAndDeleteCard(vault, 'CARD_ONCE', {
    inspect: async () => ({ closed: false }),
    close: async (apiKey, id) => { closedCalls.push({ apiKey, id }); },
  });
  assert.deepEqual(res, { closed: true });
  assert.deepEqual(closedCalls, [{ apiKey: 'privacy-test-key', id: 'card_tok_1' }]);
  assert.equal(await vault.get('CARD_ONCE'), null);
  assert.equal((await madeCards(vault)).CARD_ONCE, undefined);
});
