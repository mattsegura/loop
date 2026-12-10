// The upstream gate (lib/upstream-gate.mjs): a limit on calls to one service at the same time, a
// short queue, and a pause after HTTP 429. A call that the gate refuses never reaches the service.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { mkdtemp, rm } from 'node:fs/promises';

import { ConnectionPool } from '../lib/mcp-client.mjs';
import { LoopStore } from '../lib/store.mjs';
import { classifyUpstreamError } from '../lib/mcp-errors.mjs';
import {
  UPSTREAM_HTTP_STATUS,
  UPSTREAM_RETRY_AFTER,
  UpstreamGate,
  isGateError,
  retryAfterMs,
} from '../lib/upstream-gate.mjs';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const KEYS = { limitKey: 'svc-a', pauseKey: 'svc-a' };

function deferred() {
  let resolve;
  const promise = new Promise((r) => { resolve = r; });
  return { promise, resolve };
}

test('Retry-After: seconds and HTTP dates give milliseconds, at most 15 minutes; other text gives null', () => {
  const now = Date.parse('2026-12-04T12:00:00Z');
  assert.equal(retryAfterMs('120', now), 120_000);
  assert.equal(retryAfterMs('0.5', now), 500);
  assert.equal(retryAfterMs('Fri, 04 Dec 2026 12:00:30 GMT', now), 30_000);
  assert.equal(retryAfterMs('Fri, 04 Dec 2026 11:00:00 GMT', now), 0, 'a date in the past is no pause');
  assert.equal(retryAfterMs('999999', now), 15 * 60_000);
  assert.equal(retryAfterMs('soon', now), null);
  assert.equal(retryAfterMs('', now), null);
  assert.equal(retryAfterMs(null, now), null);
});

test('at most maxActive calls run at the same time for one key; the others start in their order', async () => {
  const gate = new UpstreamGate({ maxActive: 2 });
  let running = 0;
  let most = 0;
  const started = [];
  const job = (name) => async () => {
    started.push(name);
    running += 1;
    most = Math.max(most, running);
    await sleep(20);
    running -= 1;
    return name;
  };
  const other = deferred();
  const otherKey = gate.run({ limitKey: 'svc-b' }, async () => { await other.promise; return 'b'; });
  const results = await Promise.all(['1', '2', '3', '4', '5'].map((n) => gate.run(KEYS, job(n))));
  assert.deepEqual(results, ['1', '2', '3', '4', '5']);
  assert.deepEqual(started, ['1', '2', '3', '4', '5'], 'first in, first out');
  assert.equal(most, 2);
  assert.deepEqual(gate.load('svc-a'), { active: 0, queued: 0 }, 'an idle key keeps no state');
  other.resolve();
  assert.equal(await otherKey, 'b', 'another key has its own limit');
});

test('a full queue, a long wait and a cancel each end a waiting call without sending it', async () => {
  const gate = new UpstreamGate({ maxActive: 1, maxQueued: 1, queueWaitMs: 60 });
  const hold = deferred();
  let sent = 0;
  const first = gate.run(KEYS, async () => { sent += 1; await hold.promise; return 'first'; });
  const second = gate.run(KEYS, async () => { sent += 1; return 'second'; });
  await assert.rejects(gate.run(KEYS, async () => { sent += 1; }), (err) => {
    assert.equal(err.code, 'UPSTREAM_BUSY');
    assert.equal(err.status, 503);
    assert.equal(err.retryable, true);
    assert.ok(isGateError(err));
    assert.match(err.message, /Loop did not send this call/);
    return true;
  });
  await assert.rejects(second, (err) => err.code === 'UPSTREAM_BUSY' && /waited too long/.test(err.message));

  const controller = new AbortController();
  const cancelled = gate.run(KEYS, async () => { sent += 1; }, { signal: controller.signal });
  controller.abort();
  await assert.rejects(cancelled, (err) => err.name === 'AbortError');
  assert.deepEqual(gate.load('svc-a'), { active: 1, queued: 0 }, 'the cancelled call left the queue');

  hold.resolve();
  assert.equal(await first, 'first');
  assert.equal(await gate.run(KEYS, async () => 'next'), 'next', 'the key works again');
  assert.equal(sent, 1, 'only the first call reached the service; the refused ones never did');
});

test('a 429 starts a pause: a short pause makes the next call wait, a long one refuses it at once', async () => {
  const gate = new UpstreamGate({ maxActive: 4, pauseWaitMs: 1_000 });
  await assert.rejects(
    gate.run(KEYS, async () => { throw Object.assign(new Error('Error POSTing to endpoint (HTTP 429): slow down'), { code: 429 }); }),
    (err) => {
      assert.equal(err.status, 429);
      assert.match(err.message, /asked Loop to slow down\. Try again in 2 seconds\./);
      assert.equal(classifyUpstreamError(err, { isReadOnly: true }).code, 'UPSTREAM_RATE_LIMITED');
      return true;
    },
  );
  assert.ok(gate.pausedForMs('svc-a') > 1_000, 'without Retry-After the first pause is 2 s');

  const short = new UpstreamGate({ pauseWaitMs: 1_000 });
  short.notePause('svc-a', 80);
  const t0 = Date.now();
  assert.equal(await short.run(KEYS, async () => 'after the pause'), 'after the pause');
  assert.ok(Date.now() - t0 >= 70, 'the call waited for the pause to end');

  let sent = 0;
  await assert.rejects(gate.run(KEYS, async () => { sent += 1; }), (err) => {
    assert.equal(err.code, 'UPSTREAM_PAUSED');
    assert.equal(err.status, 429);
    assert.equal(err.recovery.retryAfterSeconds, 2);
    assert.match(err.message, /Loop did not send this call\. Try again in 2 seconds\./);
    const classified = classifyUpstreamError(err, { isReadOnly: false });
    assert.equal(classified.code, 'UPSTREAM_PAUSED');
    assert.equal(classified.retryable, true, 'safe to send again: it never left Loop');
    assert.equal(classified.mayHaveWritten, false);
    return true;
  });
  assert.equal(sent, 0);
});

test('without Retry-After each 429 in a row doubles the pause up to 60 s; a call that works after the pause resets it', async () => {
  let now = 1_000_000;
  const gate = new UpstreamGate({ now: () => now });
  assert.equal(gate.notePause('svc-a', null), 2_000);
  now += 2_000;
  assert.equal(gate.notePause('svc-a', null), 4_000);
  now += 4_000;
  assert.equal(gate.notePause('svc-a', null), 8_000);
  for (let i = 0; i < 10; i += 1) {
    now += 60_000;
    gate.notePause('svc-a', null);
  }
  assert.equal(gate.pausedForMs('svc-a'), 60_000);
  now += 60_000;
  assert.equal(await gate.run(KEYS, async () => 'ok'), 'ok');
  assert.equal(gate.notePause('svc-a', null), 2_000, 'a new 429 starts again with the first pause');
  assert.equal(gate.notePause('svc-b', 30_000), 30_000, 'a Retry-After sets the pause');
});

test('calls refused together count as one 429: a burst pauses as long as one call, the next 429 in a row doubles', async () => {
  let now = 1_000_000;
  const gate = new UpstreamGate({ now: () => now });
  // Three calls are sent at the same moment; their 429s come back one after another.
  const sentAt = now;
  now += 150;
  assert.equal(gate.notePause('svc-a', null, { sentAt }), 2_000);
  now += 5;
  assert.equal(gate.notePause('svc-a', null, { sentAt }), 1_995, 'a 429 of the same burst does not double the pause');
  now += 5;
  assert.equal(gate.notePause('svc-a', null, { sentAt }), 1_990);
  // A call sent after the pause ended is a new 429 in a row.
  now += 2_000;
  assert.equal(gate.notePause('svc-a', null, { sentAt: now - 10 }), 4_000);

  // Through run(): concurrent calls that all get a 429 result leave the first pause (2 s), not 8 s.
  let t = 5_000_000;
  const runGate = new UpstreamGate({ now: () => t });
  const refused = { [UPSTREAM_HTTP_STATUS]: 429 };
  const calls = [deferred(), deferred(), deferred()];
  const running = calls.map((d) => runGate.run(KEYS, () => d.promise));
  t += 150;
  for (const d of calls) d.resolve(refused);
  await Promise.all(running);
  assert.equal(runGate.pausedForMs('svc-a'), 2_000);
});

test('an API result with HTTP 429 and Retry-After starts the pause of its key', async () => {
  const gate = new UpstreamGate();
  const limited = { content: [{ type: 'text', text: 'rate limited' }], isError: true };
  Object.defineProperty(limited, UPSTREAM_HTTP_STATUS, { value: 429 });
  Object.defineProperty(limited, UPSTREAM_RETRY_AFTER, { value: '120' });
  assert.equal(await gate.run(KEYS, async () => limited), limited, 'the result itself goes back unchanged');
  assert.deepEqual(JSON.parse(JSON.stringify(limited)), { content: [{ type: 'text', text: 'rate limited' }], isError: true });
  await assert.rejects(gate.run(KEYS, async () => 'never'), (err) => err.code === 'UPSTREAM_PAUSED' && err.recovery.retryAfterSeconds === 120);
});

// A small MCP server over Streamable HTTP that counts its calls.
async function startUpstream(t) {
  const state = { callPosts: 0, running: 0, most: 0, callDelayMs: 0, answer429: null };
  const server = http.createServer(async (req, res) => {
    if (req.method !== 'POST') {
      res.writeHead(405);
      return res.end();
    }
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const msg = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const send = (result) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }));
    };
    if (msg.method === 'initialize') {
      return send({ protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'gate-test', version: '1.0.0' } });
    }
    if (msg.method === 'notifications/initialized') {
      res.writeHead(202);
      return res.end();
    }
    if (msg.method === 'tools/list') return send({ tools: [{ name: 'lookup', inputSchema: { type: 'object' } }] });
    if (msg.method === 'tools/call') {
      state.callPosts += 1;
      if (state.answer429) {
        res.writeHead(429, { 'Retry-After': state.answer429 });
        return res.end('too many requests');
      }
      state.running += 1;
      state.most = Math.max(state.most, state.running);
      if (state.callDelayMs) await sleep(state.callDelayMs);
      state.running -= 1;
      return send({ content: [{ type: 'text', text: `call #${state.callPosts}` }] });
    }
    return send({});
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => {
    server.closeAllConnections?.();
    server.close(resolve);
  }));
  return { state, url: `http://127.0.0.1:${server.address().port}/mcp` };
}

async function poolWith(t, gate) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-gate-'));
  const store = new LoopStore(dir);
  const pool = new ConnectionPool(store, null, { upstreamGate: gate });
  t.after(async () => {
    await pool.closeAll();
    await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });
  return { store, pool };
}

test('the pool sends at most maxActive calls at the same time to one MCP server', async (t) => {
  const upstream = await startUpstream(t);
  upstream.state.callDelayMs = 40;
  const { store, pool } = await poolWith(t, new UpstreamGate({ maxActive: 2 }));
  const conn = await store.add({ name: 'Lookup', transport: 'http', url: upstream.url });
  const results = await Promise.all(Array.from({ length: 6 }, () => pool.callTool(conn.id, 'lookup', {})));
  assert.equal(results.length, 6);
  assert.ok(results.every((r) => !r.isError && /^call #\d$/.test(r.content[0].text)));
  assert.equal(upstream.state.most, 2, 'the server never had more than 2 calls at once');
});

test('after an HTTP 429 the pool keeps its session and does not send the next call before the pause ends', async (t) => {
  const upstream = await startUpstream(t);
  const gate = new UpstreamGate();
  const { store, pool } = await poolWith(t, gate);
  const conn = await store.add({ name: 'Lookup', transport: 'http', url: upstream.url });
  assert.equal((await pool.callTool(conn.id, 'lookup', {})).content[0].text, 'call #1');
  const session = pool.sessions.get(conn.id);
  assert.ok(session?.gate?.pauseKey, 'the session knows its pause key');

  upstream.state.answer429 = '120';
  await assert.rejects(pool.callTool(conn.id, 'lookup', {}), (err) => {
    assert.equal(err.status, 429);
    assert.match(err.message, /Try again in 120 seconds\./);
    return true;
  });
  assert.equal(upstream.state.callPosts, 2, 'no resend at once after the 429');
  assert.equal(pool.sessions.get(conn.id), session, 'the session was not replaced');

  upstream.state.answer429 = null;
  await assert.rejects(pool.callTool(conn.id, 'lookup', {}), (err) => {
    assert.equal(err.code, 'UPSTREAM_PAUSED');
    assert.equal(err.recovery.retryAfterSeconds, 120);
    return true;
  });
  assert.equal(upstream.state.callPosts, 2, 'the paused call never reached the server');
  assert.equal(pool.failedCalls(conn)?.count, 1, 'only the call that reached the server counts as failed');
});
