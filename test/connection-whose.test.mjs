// Whose account is it? (lib/connection-whose.mjs): one read-only call after a sign-in, and never over a name of the owner.
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { nameAccount, nameIn } from '../lib/connection-whose.mjs';
import { assertPersonalStoredConnection } from '../lib/personal-upstreams.mjs';
import { LoopStore } from '../lib/store.mjs';

const says = (data) => ({ content: [{ type: 'text', text: typeof data === 'string' ? data : JSON.stringify(data) }] });

test('the name of an account is one email or one plain name, and nothing else', () => {
  assert.equal(nameIn(says({ login: 'octocat', name: 'The Octocat' }), 'login'), 'octocat');
  assert.equal(nameIn(says({ successful: true, data: { response_data: { emailAddress: 'sam@example.com', messagesTotal: 3 } } }), 'email'), 'sam@example.com');
  assert.equal(nameIn(says('You are authenticated as Sam (sam@example.com).'), 'email'), 'sam@example.com');
  assert.equal(nameIn({ structuredContent: [{ id: 'a', name: 'Acme' }] }, 'name'), 'Acme');
  assert.equal(nameIn(says([{ name: 'Acme' }, { name: 'Other' }]), 'name'), '', 'two organizations');
  assert.equal(nameIn(says('From ann@example.com to bob@example.com'), 'email'), '', 'two emails');
  assert.equal(nameIn(says({ display_name: 'Acme <b>now</b>' }), 'display_name'), '');
  assert.equal(nameIn(says({ display_name: 'a'.repeat(80) }), 'display_name'), '');
  assert.equal(nameIn({ ...says({ login: 'octocat' }), isError: true }, 'login'), '');
});

test('Loop asks one time for each sign-in, and a name that the owner gave stays', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-whose-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const store = new LoopStore(dir);
  const calls = [];
  let answer = { login: 'octocat' };
  const pool = { callTool: async (id, tool) => { calls.push(tool); if (!answer) throw new Error('down'); return says(answer); } };
  const look = async () => nameAccount(await store.get('github'), { store, pool, vault: null });
  const grant = (n) => ({ grantId: `${n}`.repeat(8), clientId: 'c', tokenEndpoint: 'https://github.com/t', accessTokenVaultKey: `__oauth_access_github_${`${n}`.repeat(8)}` });
  await store.add({ name: 'GitHub', url: 'https://api.githubcopilot.com/mcp/' });
  await store.update('github', { oauth: grant(1), lastSyncAt: new Date().toISOString(), tools: [{ name: 'get_me', inputSchema: { type: 'object' } }] });

  answer = null;
  assert.equal(await look().catch(() => ''), '');
  answer = { login: 'octocat' };
  assert.equal(await look(), '', 'a failed call is not tried again');
  await store.update('github', { oauth: grant(2) });
  assert.equal(await look(), 'octocat');
  const saved = await store.get('github');
  assert.equal(saved.accountLabel, 'octocat');
  assertPersonalStoredConnection({ ...saved, oauth: null });
  assert.equal(await look(), '');
  assert.equal(calls.length, 2);

  answer = { login: 'hubot' };
  await store.update('github', { oauth: grant(3) });
  assert.equal(await look(), 'hubot', 'another person signed in: the name that Loop found changes');
  await store.update('github', { oauth: grant(4), accountLabel: 'Work' });
  assert.equal(await look(), '');
  assert.equal((await store.get('github')).accountLabel, 'Work');

  await store.update('github', { oauth: grant(5), accountLabel: '', tools: [{ name: 'get_me', inputSchema: { type: 'object' }, annotations: { readOnlyHint: false } }] });
  assert.equal(await look(), '', 'the app says that the tool changes something');
  assert.equal(calls.length, 3);
});
