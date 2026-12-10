// arch-v2 workstream 5A.3: a typed text approval needs the one-time code of that approval ("YES 482913";
// lib/text-approval-codes.mjs). The signed approval link and a "no" need none. A Guard approval (also each use of a
// Step-up credential) is never approved by a text or a link.
import assert from 'node:assert/strict';
import { HAS_CLOUD_EXTENSION } from '../lib/cloud.mjs';
import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { TEXT_CODE_TRIES, TEXT_CODE_TTL_MS, TextApprovalCodes, codeOfReply } from '../lib/text-approval-codes.mjs';
import { startServer } from '../server.mjs';

/** Another 6-digit code than `code`. */
const otherThan = (code) => String((Number(code) + 1) % 1_000_000).padStart(6, '0');

function clockCodes(start = Date.parse('2026-12-04T16:00:00Z')) {
  const clock = { now: start };
  return { clock, codes: new TextApprovalCodes({ now: () => clock.now }) };
}

const approvalAt = (clock, id, { ms = 3_600_000, fingerprint = `fp-${id}` } = {}) => ({
  id,
  fingerprint,
  expiresAt: new Date(clock.now + ms).toISOString(),
});

test('the code of a reply: exactly one group of 6 digits', () => {
  assert.equal(codeOfReply('YES 482913'), '482913');
  assert.equal(codeOfReply('482913'), '482913');
  assert.equal(codeOfReply('yes, 000123!'), '000123');
  assert.equal(codeOfReply('4829131'), '', 'seven digits are no code');
  assert.equal(codeOfReply('48291'), '');
  assert.equal(codeOfReply('482913 or 123456'), '', 'two codes are no code');
  assert.equal(codeOfReply('YES'), '');
  assert.equal(codeOfReply(undefined), '');
  assert.equal(TEXT_CODE_TRIES, 3);
  assert.equal(TEXT_CODE_TTL_MS, 10 * 60_000);
});

test('a code has 6 digits, is used once, lasts 10 minutes but not past the approval, and is bound to its request', () => {
  const { clock, codes } = clockCodes();
  const approval = approvalAt(clock, 'apr_1');
  const first = codes.issue(approval);
  assert.equal(first.ok, true);
  assert.match(first.code, /^\d{6}$/);
  assert.deepEqual([first.triesLeft, first.expiresAt], [3, new Date(clock.now + TEXT_CODE_TTL_MS).toISOString()]);
  assert.equal(codes.check({ ...approval, fingerprint: 'fp-other' }, first.code).reason, 'wrong', 'the code is for this request only');
  assert.deepEqual(codes.check(approval, `YES ${first.code}`), { ok: true });
  assert.equal(codes.check(approval, first.code).reason, 'expired', 'a code is used once');

  // Ten minutes.
  const second = codes.issue(approval);
  clock.now += TEXT_CODE_TTL_MS;
  assert.equal(codes.check(approval, second.code).reason, 'expired');

  // Not past the approval.
  const short = approvalAt(clock, 'apr_2', { ms: 5 * 60_000 });
  assert.equal(codes.issue(short).expiresAt, short.expiresAt);

  // A new code replaces the code before it.
  const a = codes.issue(approval);
  let b = codes.issue(approval);
  while (b.code === a.code) b = codes.issue(approval);
  assert.equal(codes.check(approval, a.code).reason, 'wrong');
  assert.deepEqual(codes.check(approval, b.code), { ok: true });

  // A reply without a digit asks for the code and uses no try; nothing at all, too.
  const c = codes.issue(approval);
  for (const reply of ['YES', 'yes please', '', undefined]) assert.equal(codes.check(approval, reply).reason, 'required');
  assert.deepEqual(codes.check(approval, c.code), { ok: true });

  // Two codes in one reply: Loop does not know which one the person means. It uses no try, also when one is right.
  const e = codes.issue(approval);
  const other = e.code === '111111' ? '222222' : '111111';
  for (let i = 0; i < TEXT_CODE_TRIES + 1; i += 1) {
    assert.deepEqual(codes.check(approval, `YES ${e.code} or ${other}`), { ok: false, reason: 'ambiguous', triesLeft: e.triesLeft });
  }
  assert.deepEqual(codes.check(approval, `YES ${e.code} ${e.code}`), { ok: true }, 'the same code two times is one code');

  // A decided approval: its code goes.
  const d = codes.issue(approval);
  codes.forget(approval.id);
  assert.equal(codes.check(approval, d.code).reason, 'expired');
});

test('3 wrong codes close the typed way for that approval, also over new codes', () => {
  const { clock, codes } = clockCodes();
  const approval = approvalAt(clock, 'apr_1');
  const first = codes.issue(approval);
  assert.deepEqual(codes.check(approval, otherThan(first.code)), { ok: false, reason: 'wrong', triesLeft: 2 });
  const second = codes.issue(approval);
  assert.equal(second.triesLeft, 2, 'a new code does not give new tries');
  assert.deepEqual(codes.check(approval, otherThan(second.code)), { ok: false, reason: 'wrong', triesLeft: 1 });
  assert.deepEqual(codes.check(approval, '12345678'), { ok: false, reason: 'locked', triesLeft: 0 }, 'digits that are no code are a wrong try');
  assert.deepEqual(codes.check(approval, second.code), { ok: false, reason: 'locked', triesLeft: 0 });
  assert.deepEqual(codes.issue(approval), { ok: false, reason: 'locked' });

  // Another approval has its own tries.
  const other = approvalAt(clock, 'apr_2');
  const code = codes.issue(other);
  assert.deepEqual(codes.check(other, code.code), { ok: true });
});

test('the codes of approvals that ended go', () => {
  const { clock, codes } = clockCodes();
  const approval = approvalAt(clock, 'apr_1', { ms: 60_000 });
  const issued = codes.issue(approval);
  codes.check(approval, otherThan(issued.code));
  clock.now += 61_000;
  codes.issue(approvalAt(clock, 'apr_2'));
  assert.equal(codes._codes.has('apr_1'), false);
  assert.equal(codes._codes.size, 1);
});

/* ---------------- Through a running Loop ---------------- */

const OWNER_PASSWORD = 'text-code-test-pw';
const SECRET = 'loop-text-code-secret';

function request(port, route, { method = 'GET', headers = {}, body } = {}) {
  const payload = body === undefined ? null : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, path: route, method, headers: { ...(payload !== null ? { 'Content-Type': 'application/json' } : {}), ...headers } },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try { json = text ? JSON.parse(text) : null; } catch { json = null; }
          resolve({ status: res.statusCode, json, text });
        });
      },
    );
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

test('a running Loop: a yes by text needs the code of the approval, also from a link; a no needs none; Guard stays on the Loop page', { timeout: 60_000, skip: !HAS_CLOUD_EXTENSION && 'requires cloud/ sms-bridge' }, async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-text-codes-'));
  const srv = await startServer({
    port: 0, dataDir: dir, authMode: 'local-test', autoSync: false, detectLocalAgents: false,
    smsAgentEnv: { LOOP_TEXT_INTERNAL_SECRET: SECRET }, billingEnv: {},
  });
  t.after(() => srv.close());
  t.after(() => rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }).catch(() => {}));
  const setup = await new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port: srv.port, path: '/api/auth/setup', method: 'POST', headers: { 'Content-Type': 'application/json' } }, (res) => {
      res.resume();
      res.on('end', () => resolve({ status: res.statusCode, cookie: String([].concat(res.headers['set-cookie'])[0] || '').split(';')[0] }));
    });
    req.on('error', reject);
    req.end(JSON.stringify({ password: OWNER_PASSWORD }));
  });
  assert.equal(setup.status, 200);
  const api = (route, opts = {}) => request(srv.port, route, { ...opts, headers: { Cookie: setup.cookie, ...(opts.headers || {}) } });
  const addAgent = async (name, extra = {}) => {
    const res = await api('/api/agents', { method: 'POST', body: { name, canManage: true, ...extra } });
    assert.equal(res.status, 201, res.text);
    return { id: res.json.agent.id, token: res.json.token };
  };
  const bridge = (agent, route, { method = 'POST', body } = {}) =>
    request(srv.port, `/api/sms-bridge${route}`, { method, body, headers: { Authorization: `Bearer ${agent.token}`, 'X-Loop-Text-Secret': SECRET } });
  let rpcId = 0;
  const save = async (agent, args) => {
    rpcId += 1;
    const res = await request(srv.port, '/mcp', {
      method: 'POST',
      headers: { Authorization: `Bearer ${agent.token}` },
      body: { jsonrpc: '2.0', id: rpcId, method: 'tools/call', params: { name: 'loop__save', arguments: args } },
    });
    const text = res.json.result.content[0].text;
    try { return JSON.parse(text); } catch { return { text }; }
  };
  const claude = await addAgent('Claude Code', { kind: 'claude-code' });
  const texter = await addAgent('Loop Text', { kind: 'imessage' });
  assert.equal((await api('/api/policies', { method: 'PATCH', body: { actions: { save: 'always_ask' } } })).status, 200);
  let n = 0;
  const ask = async () => {
    n += 1;
    const args = { type: 'api_key', action: 'save', data: { key: `TEXT_CODE_KEY_${n}`, value: `value-${n}-abcdef` } };
    const paused = await save(claude, args);
    assert.equal(paused.status, 'approval_required', JSON.stringify(paused));
    return { id: paused.approvalId, args };
  };
  const decide = (id, body) => bridge(texter, `/approvals/${id}/decide`, { body });
  const issue = (id) => bridge(texter, `/approvals/${id}/code`, { body: {} });
  const statusOf = async (id) => (await bridge(texter, `/approvals/${id}`, { method: 'GET' })).json.approval.status;

  // 1. A typed yes: no code, a code that Loop did not make, a wrong code, then the code.
  const first = await ask();
  const listed = await bridge(texter, '/approvals', { method: 'GET' });
  assert.equal(listed.json.pending.find((a) => a.id === first.id).textYes, 'needs_code');
  const plain = await decide(first.id, { decision: 'approve' });
  assert.deepEqual([plain.status, plain.json.error], [403, 'code_required']);
  assert.match(plain.json.message, /Reply YES <code> to approve/);
  assert.deepEqual([(await decide(first.id, { decision: 'approve', code: 'YES' })).json.error], ['code_required']);
  assert.equal((await decide(first.id, { decision: 'approve', code: '123456' })).json.error, 'code_expired');
  assert.equal(await statusOf(first.id), 'pending');
  const issued = await issue(first.id);
  assert.equal(issued.status, 200, issued.text);
  assert.match(issued.json.code, /^\d{6}$/);
  assert.equal(issued.json.reply, `YES ${issued.json.code}`);
  assert.equal(issued.json.triesLeft, 3);
  assert.ok(Date.parse(issued.json.expiresAt) <= Date.now() + TEXT_CODE_TTL_MS);
  const wrong = await decide(first.id, { decision: 'approve', code: otherThan(issued.json.code) });
  assert.deepEqual([wrong.status, wrong.json.error, wrong.json.triesLeft], [403, 'code_wrong', 2]);
  assert.match(wrong.json.message, /2 more tries are left/);
  const yes = await decide(first.id, { decision: 'approve', code: `Yes ${issued.json.code}` });
  assert.deepEqual([yes.status, yes.json.status], [200, 'approved']);
  const resumed = await save(claude, { ...first.args, approvalId: first.id });
  assert.equal(resumed.saved, true, JSON.stringify(resumed));
  assert.equal((await issue(first.id)).status, 409, 'a decided approval gets no code');

  // 2. The code of one approval does not approve another.
  const [one, two] = [await ask(), await ask()];
  const codeOne = (await issue(one.id)).json.code;
  let codeTwo = (await issue(two.id)).json.code;
  while (codeTwo === codeOne) codeTwo = (await issue(two.id)).json.code;
  assert.equal((await decide(two.id, { decision: 'approve', code: codeOne })).json.error, 'code_wrong');
  assert.equal((await decide(one.id, { decision: 'approve', code: codeOne })).status, 200);

  // 3. A tapped link is not a yes by itself: it opens the Loop page, where the owner says yes. A no needs no code.
  const viaLink = await decide(two.id, { decision: 'approve', source: 'link' });
  assert.equal(viaLink.status, 403, viaLink.text);
  assert.equal(await statusOf(two.id), 'pending');
  assert.equal((await api(`/api/approvals/${two.id}/approve`, { method: 'POST', body: {} })).status, 200);
  const third = await ask();
  const no = await decide(third.id, { decision: 'deny' });
  assert.deepEqual([no.status, no.json.status], [200, 'denied']);

  // 4. Three wrong codes: the typed way is closed, also for a new code, the right code and a link; the Loop page still works.
  const fourth = await ask();
  const code4 = (await issue(fourth.id)).json.code;
  assert.equal((await decide(fourth.id, { decision: 'approve', code: otherThan(code4) })).json.triesLeft, 2);
  assert.equal((await decide(fourth.id, { decision: 'approve', code: otherThan(otherThan(code4)) })).json.triesLeft, 1);
  const locked = await decide(fourth.id, { decision: 'approve', code: otherThan(otherThan(otherThan(code4))) });
  assert.deepEqual([locked.status, locked.json.error], [403, 'code_locked']);
  assert.equal((await issue(fourth.id)).json.error, 'code_locked');
  assert.equal((await decide(fourth.id, { decision: 'approve', code: code4 })).json.error, 'code_locked');
  assert.equal(await statusOf(fourth.id), 'pending');
  assert.equal((await decide(fourth.id, { decision: 'approve', source: 'link' })).status, 403);
  assert.equal((await api(`/api/approvals/${fourth.id}/approve`, { method: 'POST', body: {} })).status, 200);

  // 5. Guard: no code, and a typed yes stays refused with the reason Guard. Guard needs a Vault PIN first.
  assert.equal((await api('/api/auth/vault-pin', { method: 'POST', body: { next: '2468' } })).status, 200);
  assert.equal((await api('/api/policies', { method: 'PATCH', body: { actions: { save: 'guard' } } })).status, 200);
  const guarded = await ask();
  const pendingGuard = (await bridge(texter, '/approvals', { method: 'GET' })).json.pending.find((a) => a.id === guarded.id);
  assert.equal(pendingGuard.textYes, 'web_only');
  const guardCode = await issue(guarded.id);
  assert.deepEqual([guardCode.status, guardCode.json.error], [403, 'guard']);
  const guardYes = await decide(guarded.id, { decision: 'approve', code: '123456' });
  assert.deepEqual([guardYes.status, guardYes.json.error], [403, 'guard']);
  assert.equal(await statusOf(guarded.id), 'pending');

  // The activity shows each code and each refused reply, and never the code itself.
  const activity = (await api('/api/activity?limit=100')).json.entries;
  const codeEntries = activity.filter((e) => e.method === 'approval/text-code');
  assert.ok(codeEntries.some((e) => e.ok === true) && codeEntries.some((e) => e.ok === false && e.error === 'code_wrong'));
  assert.ok(codeEntries.some((e) => e.error === 'code_locked') && codeEntries.some((e) => e.error === 'code_required'));
  assert.doesNotMatch(JSON.stringify(activity), new RegExp(`${issued.json.code}|${code4}`));
});
