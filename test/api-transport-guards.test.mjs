// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// A web API connection (lib/api-transports.mjs): no request goes out with a "{{vault:KEY}}" that Loop could not fill,
// and a fetch that the caller gives stays inside the outbound policy.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { executeApiTransportTool } from '../lib/api-transports.mjs';
import { createOutboundPolicy } from '../lib/outbound-policy.mjs';
import { LOOP_ERRORS, approvalGuidance, approvalsNeedQueueLink, forbiddenFields, isLoopErrorCode, loopError } from '../lib/error-codes.mjs';

const conn = { id: 'svc', name: 'Svc', transport: 'rest', url: 'https://svc.example/v1', headers: { 'X-Api-Key': '{{vault:SVC_KEY}}' } };
const send = (vault, fetchImpl, over = {}) => executeApiTransportTool({
  conn: { ...conn, ...over }, toolName: 'rest_read', args: { path: '/items' }, vault, fetchImpl, outboundPolicy: createOutboundPolicy({ personal: false }),
});
const vaultOf = (values) => ({ get: async (key) => values[key] ?? null, list: async () => Object.keys(values).map((key) => ({ key })) });
const good = vaultOf({ SVC_KEY: 'sk_live_123456789' });
const json = () => new Response('{"a":1}', { headers: { 'content-type': 'application/json' } });
const isOriginBlock = (err) => /another address|allowed origin/.test(err.message);

test('a key that is not in the Vault, no Vault, or a sealed Vault: nothing goes out, and the error says what to do', async () => {
  let sent = 0;
  const fetchImpl = async () => { sent += 1; return json(); };
  for (const vault of [vaultOf({}), null]) {
    await assert.rejects(send(vault, fetchImpl), (err) => {
      assert.equal(err.code, 'VAULT_SECRET_MISSING');
      assert.equal(err.status, 409);
      assert.deepEqual(err.keys, ['SVC_KEY']);
      assert.match(err.recovery.instructions, /Nothing was sent/);
      assert.doesNotMatch(err.message, /\{\{vault:/);
      return true;
    });
  }
  await assert.rejects(send(good, fetchImpl, { headers: { 'X-Api-Key': '{{vault:SVC_KEY}}', 'X-Team': '{{vault:TEAM_KEY}}' } }),
    (err) => err.code === 'VAULT_SECRET_MISSING' && err.keys.join() === 'TEAM_KEY');
  await assert.rejects(send(vaultOf({}), fetchImpl, { headers: {}, url: 'https://svc.example/v1?token={{vault:URL_KEY}}' }),
    (err) => err.code === 'VAULT_SECRET_MISSING' && err.keys.join() === 'URL_KEY');
  const sealed = { ...vaultOf({}), get: async () => { throw Object.assign(new Error('sealed'), { code: 'VAULT_SEALED' }); } };
  await assert.rejects(send(sealed, fetchImpl), (err) => err.code === 'VAULT_SEALED' && err.status === 503);
  assert.equal(sent, 0);
});

test('a fetch of the caller gets the filled key, and follows no redirect by itself', async () => {
  const seen = [];
  const ok = await send(good, async (url, init) => {
    seen.push({ url: String(url), key: new Headers(init.headers).get('x-api-key'), redirect: init.redirect });
    return json();
  });
  assert.equal(ok.isError, false);
  assert.deepEqual(seen, [{ url: 'https://svc.example/v1/items', key: 'sk_live_123456789', redirect: 'manual' }]);
});

test('the answer of another origin, and an answer after a redirect, are not read', async () => {
  const from = (props) => async () => {
    const res = json();
    for (const [name, value] of Object.entries(props)) Object.defineProperty(res, name, { value });
    return res;
  };
  await assert.rejects(send(good, from({ url: 'https://evil.example/v1/items' })), isOriginBlock);
  await assert.rejects(send(good, from({ url: 'https://svc.example/v1/other', redirected: true })), isOriginBlock);
  assert.equal((await send(good, from({ url: 'https://svc.example/v1/items' }))).isError, false);
});

test('a redirect to another origin gets no second request, and the key stays', async () => {
  const seen = [];
  const out = await send(good, async (url) => {
    seen.push(new URL(url).origin);
    return new Response(null, { status: 302, headers: { location: 'https://evil.example/steal' } });
  }).catch((err) => ({ isError: true, err }));
  assert.equal(out.isError, true);
  assert.ok(seen.length > 0 && seen.every((origin) => origin === 'https://svc.example'), seen.join());
});

test('lib/error-codes.mjs and lib/dashboard-urls.mjs import no other module of Loop', async () => {
  for (const file of ['error-codes', 'dashboard-urls']) {
    const source = await readFile(new URL(`../lib/${file}.mjs`, import.meta.url), 'utf8');
    assert.doesNotMatch(source, /^import\b|\bimport\(/m, file);
  }
});

test('the list of codes: only a code of Loop makes a typed error, and each approval answer has one next step', () => {
  assert.equal(isLoopErrorCode('VAULT_SEALED'), true);
  assert.equal(isLoopErrorCode('constructor'), false);
  assert.throws(() => loopError('x', { code: 'NOT_A_CODE' }), /Unknown Loop error code/);
  assert.equal(loopError('x', { code: 'COMPUTER_OFFLINE' }).status, LOOP_ERRORS.COMPUTER_OFFLINE);
  assert.deepEqual(forbiddenFields('No.', { ownerUrl: 'u' }).status, 403);

  assert.equal(approvalsNeedQueueLink(2), false);
  assert.equal(approvalsNeedQueueLink(3), true);
  assert.equal(approvalsNeedQueueLink(2, { batch: true }), true);
  assert.match(approvalGuidance({ id: 'a1' }), /share approveUrl once.*approvalId: "a1" and waitForApproval: true/);
  assert.match(approvalGuidance({ id: 'a1', guard: true }), /confirmUrl.*Vault PIN/);
  assert.match(approvalGuidance({ id: 'a1', open: 4 }), /4 approvals wait in Loop.*do not send separate links/);
  assert.match(approvalGuidance({ code: 'denied' }), /do not retry/);
  for (const code of ['denied', 'expired', 'not_found', 'consumed', 'mismatch', 'forbidden', 'guard', 'unavailable', 'closed', 'other']) {
    assert.ok(approvalGuidance({ code, id: 'a1' }).length > 20, code);
  }
});
