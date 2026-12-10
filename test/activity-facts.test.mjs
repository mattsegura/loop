// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { ActivityLog } from '../lib/activity.mjs';
import { factsOf, foundIn } from '../lib/activity-facts.mjs';

const EMAIL = {
  to: ['sam@example.com', 'a@example.com', 'b@example.com', 'c@example.com'],
  subject: 'Your invoice',
  body: 'The private text of the message',
  amount: '$1,200.00',
  password: 'correct horse battery staple',
  reply_to: 'me@example.com',
};

describe('the facts of a call that Activity keeps', () => {
  let dir;
  before(async () => { dir = await mkdtemp(path.join(os.tmpdir(), 'loop-facts-')); });
  after(() => rm(dir, { recursive: true, force: true }));

  it('reads only the fields of the list', () => {
    assert.deepEqual(factsOf('send_email', EMAIL), {
      to: ['sam@example.com', 'a@example.com', 'b@example.com'], people: 4, title: 'Your invoice', amount: '$1,200.00',
    });
    assert.deepEqual(factsOf('search_issues', { query: 'login', limit: 5 }), { search: 'login' });
    assert.deepEqual(factsOf('create_page', { title: 'A'.repeat(200) }), { title: 'A'.repeat(80) });
    assert.deepEqual(foundIn({ structuredContent: { items: [1, 2, 3], next: null } }), 3);
  });

  it('never keeps a value of the Vault, a key, a card, a text of a message or code', () => {
    for (const secret of ['{{vault:STRIPE_KEY}}', 'for {{vault:LOGIN:code}}', '%7B%7Bvault%3AKEY%7D%7D', `loop_${'a'.repeat(40)}`, 'api_key=0123456789abcdef', '4242 4242 4242 4242']) {
      assert.deepEqual(factsOf('send_email', { to: secret, subject: secret, query: secret, amount: secret }), {}, secret);
    }
    assert.deepEqual(factsOf('run_sql', { query: "update users set password = 'x'" }), {});
    assert.deepEqual(factsOf('send_email', { subject: 'One\nTwo', text: 'a text', auth: { to: 'sam@example.com' } }), {});
  });

  it('keeps nothing while it is off, keeps it in the log only while it is on, and forgets it', async () => {
    let on = false;
    const log = new ActivityLog(dir, { keepsFacts: async () => on });
    const send = (agentId) => log.record({ agentId, method: 'tools/call', target: 'gmail__send_email', ok: true, facts: factsOf('send_email', EMAIL) });
    const factsIn = async () => (await log.list()).map((e) => e.facts);
    await send('one');
    assert.deepEqual(await factsIn(), [undefined]);
    on = true;
    const entry = await send('two');
    assert.equal(entry.facts, undefined);
    assert.deepEqual((await factsIn())[0].to, ['sam@example.com', 'a@example.com', 'b@example.com']);
    assert.equal((await log.list({ query: 'sam@example' })).length, 1);
    assert.doesNotMatch(await readFile(path.join(dir, 'activity.jsonl'), 'utf8'), /sam@example|invoice/);
    await log.forgetFacts();
    assert.deepEqual(await factsIn(), [undefined, undefined]);
    assert.equal((await log.list()).length, 2);
  });

  it('keeps nothing when Loop cannot read the setting', async () => {
    const log = new ActivityLog(dir, { keepsFacts: () => { throw new Error('no'); } });
    await log.record({ agentId: 'three', method: 'tools/call', target: 'gmail__send_email', ok: true, facts: { to: ['sam@example.com'] } });
    assert.deepEqual((await log.list({ agentId: 'three' })).map((e) => e.facts), [undefined]);
  });
});
