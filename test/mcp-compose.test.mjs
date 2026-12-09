// Unit tests for pure functional MCP middleware composition and action routing (lib/mcp/compose.mjs).
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  MCP_ACTIONS,
  composeMiddleware,
} from '../lib/mcp/compose.mjs';

test('composeMiddleware runs middlewares and finalHandler in strict onion order', async () => {
  const trace = [];
  const mw1 = async (ctx, next) => {
    trace.push('mw1:before');
    ctx.steps.push('mw1');
    const res = await next();
    trace.push('mw1:after');
    return { ...res, mw1: true };
  };
  const mw2 = async (ctx, next) => {
    trace.push('mw2:before');
    ctx.steps.push('mw2');
    await next();
    ctx.result = { ...ctx.result, mw2: true };
    trace.push('mw2:after');
  };
  const mw3 = async (ctx, next) => {
    trace.push('mw3:before');
    ctx.steps.push('mw3');
    await next();
    ctx.result.mw3 = true;
    trace.push('mw3:after');
  };

  const pipeline = composeMiddleware([mw1, mw2, mw3]);
  const ctx = { steps: [] };
  const output = await pipeline(ctx, async (c) => {
    trace.push('handler');
    c.steps.push('handler');
    return { ok: true };
  });

  assert.deepEqual(trace, [
    'mw1:before',
    'mw2:before',
    'mw3:before',
    'handler',
    'mw3:after',
    'mw2:after',
    'mw1:after',
  ]);
  assert.deepEqual(ctx.steps, ['mw1', 'mw2', 'mw3', 'handler']);
  assert.deepEqual(output, { ok: true, mw3: true, mw2: true, mw1: true });
  assert.deepEqual(ctx.result, output);
});

test('composeMiddleware supports short-circuiting for auth and rate-limit denial', async () => {
  const trace = [];
  const auditEvents = [];

  const auditMw = async (ctx, next) => {
    trace.push('audit:before');
    const res = await next();
    auditEvents.push({ caller: ctx.caller, denied: Boolean(res?.isError), code: res?.code || null });
    trace.push('audit:after');
    return res;
  };
  const authMw = async (ctx, next) => {
    trace.push('auth');
    if (!ctx.authorized) {
      return { isError: true, code: 'AUTH_DENIED', error: 'Unauthorized caller.' };
    }
    return next();
  };
  const rateLimitMw = async (ctx, next) => {
    trace.push('rateLimit');
    if (ctx.rateLimited) {
      ctx.result = { isError: true, code: 'RATE_LIMITED', error: 'Too many requests.' };
      return;
    }
    return next();
  };

  const pipeline = composeMiddleware([auditMw, authMw, rateLimitMw]);
  let handlerCalls = 0;
  const handler = async () => {
    handlerCalls += 1;
    return { ok: true };
  };

  // Auth short-circuits by returning a value without calling next().
  const authCtx = { caller: 'guest', authorized: false, rateLimited: false };
  const authRes = await pipeline(authCtx, handler);
  assert.deepEqual(authRes, { isError: true, code: 'AUTH_DENIED', error: 'Unauthorized caller.' });
  assert.deepEqual(authCtx.result, authRes);
  assert.equal(handlerCalls, 0);
  assert.deepEqual(trace, ['audit:before', 'auth', 'audit:after']);

  // Rate-limit short-circuits by setting ctx.result without calling next().
  trace.length = 0;
  const rlCtx = { caller: 'agent-1', authorized: true, rateLimited: true };
  const rlRes = await pipeline(rlCtx, handler);
  assert.deepEqual(rlRes, { isError: true, code: 'RATE_LIMITED', error: 'Too many requests.' });
  assert.equal(handlerCalls, 0);
  assert.deepEqual(trace, ['audit:before', 'auth', 'rateLimit', 'audit:after']);
  assert.deepEqual(auditEvents, [
    { caller: 'guest', denied: true, code: 'AUTH_DENIED' },
    { caller: 'agent-1', denied: true, code: 'RATE_LIMITED' },
  ]);
});

test('composeMiddleware preserves falsy return values on short-circuit and handler responses', async () => {
  for (const val of [null, false, 0, '']) {
    const shortCircuit = composeMiddleware([() => val]);
    let ran = false;
    const out = await shortCircuit({}, () => {
      ran = true;
      return 'should-not-run';
    });
    assert.strictEqual(out, val);
    assert.equal(ran, false);
  }
});

test('composeMiddleware propagates errors cleanly for catching, wrapping, redaction, and rethrowing', async () => {
  // 1. Outer middleware catches and redacts an error thrown by finalHandler.
  const redactionPipeline = composeMiddleware([
    async (ctx, next) => {
      try {
        return await next();
      } catch (err) {
        return {
          isError: true,
          code: err.code || 'INTERNAL_ERROR',
          error: String(err.message).replace(/sk-[a-z0-9]+/gi, '[REDACTED]'),
        };
      }
    },
    async (ctx, next) => {
      ctx.reachedInner = true;
      return next();
    },
  ]);

  const redactCtx = {};
  const redacted = await redactionPipeline(redactCtx, async () => {
    throw Object.assign(new Error('Upstream failed using token sk-secret999'), { code: 'UPSTREAM_ERROR' });
  });
  assert.equal(redactCtx.reachedInner, true);
  assert.deepEqual(redacted, {
    isError: true,
    code: 'UPSTREAM_ERROR',
    error: 'Upstream failed using token [REDACTED]',
  });
  assert.deepEqual(redactCtx.result, redacted);

  // 2. Outer audit middleware observes error and rethrows the exact original error.
  const auditErrors = [];
  const original = new Error('boom');
  const rethrowPipeline = composeMiddleware([
    async (ctx, next) => {
      try {
        return await next();
      } catch (err) {
        auditErrors.push(err.message);
        throw err;
      }
    },
    () => {
      // Synchronous throw must propagate identically through async dispatch.
      throw original;
    },
  ]);

  await assert.rejects(
    () => rethrowPipeline({}, () => ({ ok: true })),
    (err) => err === original,
  );
  assert.deepEqual(auditErrors, ['boom']);
});

test('composeMiddleware strictly guards against calling next() multiple times', async () => {
  // Sequential double next().
  let handlerRuns = 0;
  const sequentialBad = composeMiddleware([
    async (ctx, next) => {
      await next();
      await next();
    },
  ]);
  await assert.rejects(
    () => sequentialBad({}, async () => {
      handlerRuns += 1;
      return { ok: true };
    }),
    (err) => err instanceof Error && err.message === 'next() called multiple times',
  );
  assert.equal(handlerRuns, 1);

  // Concurrent double next() via Promise.all.
  let concurrentRuns = 0;
  const concurrentBad = composeMiddleware([
    async (ctx, next) => {
      await Promise.all([next(), next()]);
    },
  ]);
  await assert.rejects(
    () => concurrentBad({}, async () => {
      concurrentRuns += 1;
      await new Promise((resolve) => setTimeout(resolve, 5));
      return { ok: true };
    }),
    (err) => err instanceof Error && err.message === 'next() called multiple times',
  );
  assert.equal(concurrentRuns, 1);

  // Calling next() again after first next() rejected.
  let retryRuns = 0;
  const retryBad = composeMiddleware([
    async (ctx, next) => {
      try {
        return await next();
      } catch {
        return next();
      }
    },
  ]);
  await assert.rejects(
    () => retryBad({}, async () => {
      retryRuns += 1;
      throw new Error('downstream failed');
    }),
    (err) => err instanceof Error && err.message === 'next() called multiple times',
  );
  assert.equal(retryRuns, 1);
});

test('composeMiddleware handles empty middleware list, pipeline reuse, source mutation, and frozen ctx', async () => {
  // Empty middleware list calls finalHandler directly.
  const empty = composeMiddleware([]);
  const ctx = { query: 'notes' };
  assert.deepEqual(await empty(ctx, async (c) => ({ echo: c.query })), { echo: 'notes' });
  assert.deepEqual(ctx.result, { echo: 'notes' });

  // Empty middleware list with no finalHandler resolves cleanly.
  assert.equal(await empty({}), undefined);
  assert.equal(await empty({ result: 'preset' }), 'preset');

  // Reused concurrently across multiple calls without cross-talk, and immune to post-compose array mutation.
  const source = [
    async (c, next) => {
      const res = await next();
      return `${c.id}:${res}`;
    },
  ];
  const reusable = composeMiddleware(source);
  source.push(async () => 'mutated-should-not-run');

  const results = await Promise.all([
    reusable({ id: 'a' }, async () => {
      await new Promise((resolve) => setTimeout(resolve, 10));
      return '1';
    }),
    reusable({ id: 'b' }, async () => '2'),
  ]);
  assert.deepEqual(results, ['a:1', 'b:2']);

  // Frozen context does not throw when syncing results.
  const frozenCtx = Object.freeze({ id: 'frozen' });
  const frozenOut = await composeMiddleware([
    async (_c, next) => {
      await next();
    },
  ])(frozenCtx, async () => 'ok');
  assert.equal(frozenOut, 'ok');
});

test('composeMiddleware rejects invalid middleware lists and non-function finalHandler', async () => {
  for (const invalid of [null, undefined, 'fn', 42, {}, () => {}]) {
    assert.throws(() => composeMiddleware(invalid), TypeError);
  }
  assert.throws(() => composeMiddleware([async (_c, next) => next(), 'not-a-fn']), TypeError);
  assert.throws(() => composeMiddleware([null]), TypeError);
  // Sparse array with empty slot must be rejected.
  // eslint-disable-next-line no-sparse-arrays
  assert.throws(() => composeMiddleware([, async (_c, next) => next()]), TypeError);

  const okPipeline = composeMiddleware([]);
  await assert.rejects(() => okPipeline({}, 'not-a-function'), TypeError);
});

test('MCP_ACTIONS lists the 4 core universal Loop actions', () => {
  assert.deepEqual(MCP_ACTIONS, ['search', 'inspect', 'save', 'run']);
});
