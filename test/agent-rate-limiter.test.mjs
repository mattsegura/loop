// The agent rate limiter (lib/agents.mjs): one budget for each agent in its own workspace, and a
// bounded number of buckets in memory.
import test from 'node:test';
import assert from 'node:assert/strict';

import { AgentRateLimiter } from '../lib/agents.mjs';

const agent = (id, rateLimitPerMin = 2, actorRateLimitPerMin = undefined) => ({
  id,
  rateLimitPerMin,
  ...(actorRateLimitPerMin !== undefined ? { actorRateLimitPerMin } : {}),
});

test('the limit holds for one agent, and the answer says when to try again', () => {
  const limiter = new AgentRateLimiter({ windowMs: 60_000 });
  const now = 1_000_000;
  assert.equal(limiter.check(agent('bot'), now, { scope: '/ws/a' }).allowed, true);
  assert.equal(limiter.check(agent('bot'), now + 1, { scope: '/ws/a' }).allowed, true);
  const third = limiter.check(agent('bot'), now + 2, { scope: '/ws/a' });
  assert.equal(third.allowed, false);
  assert.equal(third.retryAfterSec, 60);
  assert.equal(limiter.check(agent('bot'), now + 60_001, { scope: '/ws/a' }).allowed, true, 'the window moved on');
  assert.equal(limiter.check({ id: 'free' }, now).allowed, true, 'an agent without a limit is never counted');
});

test('two workspaces with an agent of the same name have separate budgets, and actor headers cannot bypass the aggregate cap', () => {
  const limiter = new AgentRateLimiter({ windowMs: 60_000 });
  const now = 1_000_000;
  limiter.check(agent('claude_code'), now, { scope: '/ws/a' });
  limiter.check(agent('claude_code'), now, { scope: '/ws/a' });
  assert.equal(limiter.check(agent('claude_code'), now, { scope: '/ws/a' }).allowed, false);
  assert.equal(limiter.check(agent('claude_code'), now, { scope: '/ws/b' }).allowed, true, 'the other workspace is not affected');
  assert.equal(
    limiter.check(agent('claude_code'), now, { scope: '/ws/a', actor: '+15550100' }).allowed,
    false,
    'a caller-supplied actor label cannot bypass the aggregate agent rateLimitPerMin',
  );
  // With a tighter per-actor limit inside a higher aggregate limit, two actors get separate sub-budgets.
  const sharedBot = agent('shared_bot', 10, 2);
  assert.equal(limiter.check(sharedBot, now, { scope: '/ws/a', actor: 'alice' }).allowed, true);
  assert.equal(limiter.check(sharedBot, now, { scope: '/ws/a', actor: 'alice' }).allowed, true);
  assert.equal(limiter.check(sharedBot, now, { scope: '/ws/a', actor: 'alice' }).allowed, false);
  assert.equal(limiter.check(sharedBot, now, { scope: '/ws/a', actor: 'bob' }).allowed, true);
});

test('buckets without a call in the window go, and at most maxKeys stay', () => {
  const limiter = new AgentRateLimiter({ windowMs: 1_000, maxKeys: 3 });
  const now = 1_000_000;
  for (const id of ['a', 'b', 'c']) limiter.check(agent(id), now, { scope: '/ws' });
  limiter.check(agent('a'), now + 10, { scope: '/ws' }); // 'a' is now the most recently used
  limiter.check(agent('d'), now + 20, { scope: '/ws' });
  assert.equal(limiter.buckets.size, 3);
  assert.deepEqual([...limiter.buckets.keys()].map((key) => key.split('\u0000')[1]), ['c', 'a', 'd'], 'the least recently used went first');

  limiter.check(agent('e'), now + 5_000, { scope: '/ws' });
  assert.deepEqual([...limiter.buckets.keys()].map((key) => key.split('\u0000')[1]), ['e'], 'old buckets went at the sweep');
});

test('an agent with actorRateLimitPerMin gets at most 8 actor budgets, then new actors share one overflow budget', () => {
  const limiter = new AgentRateLimiter({ windowMs: 60_000 });
  const now = 1_000_000;
  const bot = agent('shared', 100, 2);
  for (let i = 0; i < 8; i += 1) {
    const actor = `actor-${i}`;
    assert.equal(limiter.check(bot, now, { scope: '/ws', actor }).allowed, true);
    assert.equal(limiter.check(bot, now + 1, { scope: '/ws', actor }).allowed, true);
    assert.equal(limiter.check(bot, now + 2, { scope: '/ws', actor }).allowed, false, `${actor} has its own two calls`);
  }
  assert.equal(limiter.check(bot, now, { scope: '/ws', actor: 'actor-8' }).allowed, true, 'the 9th actor uses the shared overflow budget');
  assert.equal(limiter.check(bot, now, { scope: '/ws', actor: 'actor-9' }).allowed, true, 'the 10th actor uses the same shared overflow budget');
  assert.equal(limiter.check(bot, now, { scope: '/ws', actor: 'actor-10' }).allowed, false);
  assert.equal(limiter.check(bot, now, { scope: '/ws', actor: 'actor-11' }).allowed, false);
});

test('an active actor keeps its own budget after the maximum is reached', () => {
  const limiter = new AgentRateLimiter({ windowMs: 60_000 });
  const now = 1_000_000;
  const bot = agent('bot', 100, 2);
  for (let i = 0; i < 8; i += 1) {
    assert.equal(limiter.check(bot, now, { scope: '/ws', actor: `actor-${i}` }).allowed, true);
  }
  assert.equal(limiter.check(bot, now, { scope: '/ws', actor: 'new-1' }).allowed, true, 'a new actor uses the shared overflow budget');
  assert.equal(limiter.check(bot, now, { scope: '/ws', actor: 'actor-0' }).allowed, true, 'the active actor still has its own second call');
  assert.equal(limiter.check(bot, now, { scope: '/ws', actor: 'actor-0' }).allowed, false, 'and then its own budget is full');
  assert.equal(limiter.check(bot, now, { scope: '/ws', actor: 'new-2' }).allowed, true, 'the shared overflow budget still has one call');
  assert.equal(limiter.check(bot, now, { scope: '/ws', actor: 'new-3' }).allowed, false);
});

test('new actor labels get budgets again after the window passes', () => {
  const limiter = new AgentRateLimiter({ windowMs: 1_000 });
  const now = 1_000_000;
  const bot = agent('bot', 100, 1);
  for (let i = 0; i < 8; i += 1) {
    assert.equal(limiter.check(bot, now, { scope: '/ws', actor: `actor-${i}` }).allowed, true);
  }
  assert.equal(limiter.check(bot, now, { scope: '/ws', actor: 'new' }).allowed, true, 'a new actor uses the shared overflow budget');
  assert.equal(limiter.check(bot, now, { scope: '/ws', actor: 'newer' }).allowed, false);
  const later = now + 1_001;
  for (let i = 0; i < 8; i += 1) {
    assert.equal(limiter.check(bot, later, { scope: '/ws', actor: `fresh-${i}` }).allowed, true, 'the window moved on');
  }
  assert.equal(limiter.check(bot, later, { scope: '/ws', actor: 'new' }).allowed, true, 'the shared overflow budget is new too');
  assert.equal(limiter.check(bot, later, { scope: '/ws', actor: 'newer' }).allowed, false);
});

test('two agents and two scopes do not share actor label counts, and aggregate limit caps total across actors', () => {
  const limiter = new AgentRateLimiter({ windowMs: 60_000 });
  const now = 1_000_000;
  const first = agent('same', 100, 1);
  const second = agent('other', 100, 1);
  for (let i = 0; i < 8; i += 1) {
    assert.equal(limiter.check(first, now, { scope: '/ws/a', actor: `actor-${i}` }).allowed, true);
  }
  assert.equal(limiter.check(first, now, { scope: '/ws/a', actor: 'overflow' }).allowed, true);
  assert.equal(limiter.check(first, now, { scope: '/ws/a', actor: 'overflow-2' }).allowed, false);

  for (let i = 0; i < 8; i += 1) {
    assert.equal(limiter.check(second, now, { scope: '/ws/a', actor: `actor-${i}` }).allowed, true, 'another agent has its own labels');
  }
  assert.equal(limiter.check(second, now, { scope: '/ws/a', actor: 'overflow' }).allowed, true, 'another agent has its own shared budget');
  assert.equal(limiter.check(second, now, { scope: '/ws/a', actor: 'overflow-2' }).allowed, false);

  for (let i = 0; i < 8; i += 1) {
    assert.equal(limiter.check(first, now, { scope: '/ws/b', actor: `actor-${i}` }).allowed, true, 'another scope has its own labels');
  }
  assert.equal(limiter.check(first, now, { scope: '/ws/b', actor: 'overflow' }).allowed, true, 'another scope has its own shared budget');
  assert.equal(limiter.check(first, now, { scope: '/ws/b', actor: 'overflow-2' }).allowed, false);

  // Aggregate rateLimitPerMin always caps total calls even when per-actor sub-buckets still have room.
  const capped = agent('capped', 3, 2);
  assert.equal(limiter.check(capped, now, { scope: '/ws/c', actor: 'a1' }).allowed, true);
  assert.equal(limiter.check(capped, now, { scope: '/ws/c', actor: 'a1' }).allowed, true);
  assert.equal(limiter.check(capped, now, { scope: '/ws/c', actor: 'a2' }).allowed, true);
  assert.equal(limiter.check(capped, now, { scope: '/ws/c', actor: 'a2' }).allowed, false, 'aggregate cap stops a2 at 3 total calls');
});
