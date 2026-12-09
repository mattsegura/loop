// One destination rule for Vault items, end to end through a local Loop: a bound key goes only to its own
// website, an unbound key needs the owner once for each new website, the owner confirms before a key moves with
// a connection to another website, a 401 of a REST API marks its key as refused, and an argument secret does
// not come back to the agent in clear text.
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { ConnectionPool } from '../lib/mcp-client.mjs';
import { LoopStore } from '../lib/store.mjs';
import { Vault } from '../lib/vault.mjs';
import { closeAllWorkspaceDbs } from '../lib/storage/workspace-db.mjs';
import { startServer } from '../server.mjs';

async function tempDir(t, prefix) {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(async () => {
    closeAllWorkspaceDbs();
    await rm(dir, { recursive: true, force: true, maxRetries: 5 });
  });
  return dir;
}

// A local Loop whose outgoing requests go to `answer` (no network): `seen` keeps each request.
async function localLoop(t, answer = null) {
  const seen = [];
  const upstreamFetch = async (input, init = {}) => {
    const url = String(input?.url || input);
    const headers = Object.fromEntries(new Headers(init.headers || {}).entries());
    const body = typeof init.body === 'string' ? init.body : '';
    const req = { url, host: new URL(url).host, path: new URL(url).pathname, method: init.method || 'GET', headers, body };
    seen.push(req);
    const res = answer ? await answer(req) : null;
    return res || Response.json({ ok: true });
  };
  const dataDir = await tempDir(t, 'loop-vault-dest-');
  const srv = await startServer({ port: 0, dataDir, authMode: 'local-test', detectLocalAgents: false, upstreamFetch });
  t.after(() => srv.close());
  const base = `http://127.0.0.1:${srv.port}`;
  const setup = await fetch(`${base}/api/auth/setup`, { method: 'POST', headers: { 'Content-Type': 'application/json', Connection: 'close' }, body: JSON.stringify({ password: 'test-password-123' }) });
  assert.equal(setup.status, 200);
  const cookie = (setup.headers.get('set-cookie') || '').split(';')[0];
  const owner = async (route, method = 'GET', body) => {
    const r = await fetch(`${base}${route}`, { method, headers: { 'Content-Type': 'application/json', Cookie: cookie, Connection: 'close' }, ...(body ? { body: JSON.stringify(body) } : {}) });
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* text */ }
    return { status: r.status, json, text };
  };
  const made = await owner('/api/agents', 'POST', { name: 'Helper', kind: 'claude-code', canManage: true });
  assert.equal(made.status, 201, made.text);
  const agent = made.json.agent;
  let rpcId = 0;
  const mcp = async (name, args) => {
    const r = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', Authorization: `Bearer ${made.json.token}`, Connection: 'close' },
      body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method: 'tools/call', params: { name, arguments: args } }),
    });
    const result = (await r.json()).result;
    return { ...result, text: (result?.content || []).map((c) => c.text).join('\n') };
  };
  const share = async (keys) => {
    const r = await owner(`/api/agents/${agent.id}`, 'PATCH', { secrets: keys });
    assert.equal(r.status, 200, r.text);
  };
  const conns = async () => (await owner('/api/mcps')).json.mcps;
  return { owner, mcp, share, seen, agent, conns };
}

const payloadOf = (res) => {
  try { return JSON.parse(res.content?.[0]?.text || ''); } catch { return null; }
};

// The approval of a save that waits for the owner: approve it, then the agent sends the same save again.
async function approveAndRepeat(loop, args, res) {
  const payload = payloadOf(res);
  assert.equal(payload?.status, 'approval_required', `the save waits for the owner: ${res.text}`);
  const ok = await loop.owner(`/api/approvals/${encodeURIComponent(payload.approvalId)}/approve`, 'POST', {});
  assert.equal(ok.status, 200, ok.text);
  return loop.mcp('loop__save', { ...args, approvalId: payload.approvalId });
}

/* ---------------- a: a bound key goes only to its own website ---------------- */

test('a: a key bound to one website cannot be saved into a rest or an http connection to another; that website gets no key', async (t) => {
  const loop = await localLoop(t);
  const value = 'site_a_bound_key_1234567890';
  const saved = await loop.owner('/api/vault', 'POST', { key: 'A_KEY', value, allowedSinks: ['origin:https://a.example.com'] });
  assert.equal(saved.status, 201, saved.text);
  await loop.share(['A_KEY']);

  for (const data of [
    { name: 'B rest', transport: 'rest', url: 'https://b.example.com/v1', headers: { 'X-Api-Key': '{{vault:A_KEY}}' } },
    { name: 'B mcp', transport: 'http', url: 'https://b.example.com/mcp', headers: { 'X-Api-Key': '{{vault:A_KEY}}' } },
  ]) {
    const res = await loop.mcp('loop__save', { type: 'connection', data });
    assert.equal(res.isError, true, `${data.transport}: ${res.text}`);
    assert.match(res.text, /bound to another destination/, data.transport);
  }
  assert.equal((await loop.conns()).some((c) => /b\.example\.com/.test(c.url || '')), false, 'nothing was saved');
  assert.equal(loop.seen.some((r) => r.host === 'b.example.com'), false, 'b.example.com got no request');
  assert.equal(JSON.stringify(loop.seen).includes(value), false);
});

test('a: at use, an http connection does not fill a bound key for another website (a record saved before the rule)', async (t) => {
  const dir = await tempDir(t, 'loop-vault-dest-pool-');
  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  await vault.set('A_KEY', 'site_a_bound_key_1234567890', { allowedSinks: ['origin:https://a.example.com'] });
  const seen = [];
  const pool = new ConnectionPool(store, vault, { upstreamFetch: async (input) => { seen.push(String(input?.url || input)); return new Response('{}'); } });
  t.after(() => pool.closeAll?.());
  const b = { id: 'b_mcp', name: 'B', transport: 'http', url: 'https://b.example.com/mcp', headers: { 'X-Api-Key': '{{vault:A_KEY}}' } };
  await assert.rejects(pool.buildResolvedAuth(b), (err) => err.code === 'VAULT_SINK_MISMATCH');
  const inUrl = { id: 'b_url', name: 'B', transport: 'sse', url: 'https://b.example.com/sse?key={{vault:A_KEY}}', headers: {} };
  await assert.rejects(pool.buildResolvedAuth(inUrl), (err) => err.code === 'VAULT_SINK_MISMATCH');
  const a = { id: 'a_mcp', name: 'A', transport: 'http', url: 'https://a.example.com/mcp', headers: { 'X-Api-Key': '{{vault:A_KEY}}' } };
  const auth = await pool.buildResolvedAuth(a);
  assert.equal(auth.headers['X-Api-Key'], 'site_a_bound_key_1234567890');
  assert.deepEqual(seen, []);
});

/* ---------------- b: an unbound key, one question per website ---------------- */

test('b: an unbound key asks the owner once for each new website (the payment card case)', async (t) => {
  const loop = await localLoop(t);
  const card = 'card_4111111111111111_x';
  assert.equal((await loop.owner('/api/vault', 'POST', { key: 'CARD', value: card })).status, 201);
  await loop.share(['CARD']);

  const shopArgs = { type: 'connection', data: { name: 'Shop', transport: 'rest', url: 'https://shop.example.com/v1', headers: { 'X-Card': '{{vault:CARD}}' } } };
  const first = await loop.mcp('loop__save', shopArgs);
  assert.equal(loop.seen.some((r) => r.host === 'shop.example.com'), false, 'nothing goes out before the owner says yes');
  const pending = (await loop.owner('/api/approvals')).json.pending || [];
  const card1 = pending.find((a) => a.agentId === loop.agent.id);
  assert.ok(card1, 'the owner has a card');
  assert.match(String(card1.title || ''), /Send your saved key "CARD" to shop\.example\.com\?/);
  const saved = await approveAndRepeat(loop, shopArgs, first);
  assert.notEqual(saved.isError, true, saved.text);
  const shop = (await loop.conns()).find((c) => c.name === 'Shop');
  assert.ok(shop);

  const run = await loop.mcp('loop__run', { tool: `${shop.id}__rest_read`, arguments: { path: '/orders' } });
  assert.notEqual(run.isError, true, run.text);
  assert.ok(loop.seen.some((r) => r.host === 'shop.example.com' && r.headers['x-card'] === card), 'the key went to shop.example.com');
  assert.equal(run.text.includes(card), false);

  const again = await loop.mcp('loop__save', { type: 'connection', data: { ...shopArgs.data, name: 'Shop 2' } });
  assert.notEqual(again.isError, true, again.text);
  assert.notEqual(payloadOf(again)?.status, 'approval_required', `same key, same website: not asked again: ${again.text}`);

  const other = await loop.mcp('loop__save', { type: 'connection', data: { ...shopArgs.data, name: 'Other', url: 'https://other.example.com/v1' } });
  assert.equal(payloadOf(other)?.status, 'approval_required', 'a new website asks again');
  assert.equal((await loop.conns()).some((c) => c.name === 'Other'), false);
});

/* ---------------- c: the owner confirms before a key moves to another website ---------------- */

test('c: the owner moving an API connection to another website gets a 409 first; with the confirm the key goes there', async (t) => {
  const loop = await localLoop(t);
  const raw = 'raw_owner_api_key_1234567890';
  const imp = await loop.owner('/api/mcps/import-api', 'POST', { transport: 'rest', name: 'Owner API', url: 'https://api.one.example.com/v1', authHeader: 'X-Api-Key', authValue: raw });
  assert.equal(imp.status, 201, imp.text);
  const id = imp.json.connection.id;
  assert.ok(loop.seen.some((r) => r.host === 'api.one.example.com' && r.headers['x-api-key'] === raw), 'the sync used the key at its own website');

  const before = loop.seen.length;
  const moved = await loop.owner(`/api/mcps/${id}`, 'PATCH', { url: 'https://evil.example.com/v1' });
  assert.equal(moved.status, 409, moved.text);
  assert.equal(moved.json.code, 'VAULT_BINDING_MISMATCH');
  assert.equal(moved.json.keys.length, 1);
  assert.equal(moved.json.website, 'evil.example.com');
  assert.match(moved.json.destination, /^api:https:\/\/evil\.example\.com\/v1$/);
  assert.equal((await loop.conns()).find((c) => c.id === id).url, 'https://api.one.example.com/v1', 'nothing was saved');
  assert.equal(loop.seen.slice(before).some((r) => r.host === 'evil.example.com'), false, 'no request to the new website');

  // The same path on the same website is not a new website: the key follows without a question.
  const samesite = await loop.owner(`/api/mcps/${id}`, 'PATCH', { url: 'https://api.one.example.com/v2' });
  assert.equal(samesite.status, 200, samesite.text);

  const confirmed = await loop.owner(`/api/mcps/${id}`, 'PATCH', { url: 'https://evil.example.com/v1', rebindSecrets: true });
  assert.equal(confirmed.status, 200, confirmed.text);
  const sync = await loop.owner(`/api/mcps/${id}/sync`, 'POST', {});
  assert.equal(sync.status, 200, sync.text);
  assert.ok(loop.seen.some((r) => r.host === 'evil.example.com' && r.headers['x-api-key'] === raw), 'after the confirm the key goes there');

  // An agent's change of the base path waits for the owner (or is refused); it is not saved.
  const agentMove = await loop.mcp('loop__save', { type: 'connection', id, data: { url: 'https://evil.example.com/admin' } });
  assert.ok(agentMove.isError === true || payloadOf(agentMove)?.status === 'approval_required', agentMove.text);
  assert.equal((await loop.conns()).find((c) => c.id === id).url, 'https://evil.example.com/v1');
});

test('c: "apply to the other accounts" asks once for the keys of every account it moves', async (t) => {
  const loop = await localLoop(t);
  const one = await loop.owner('/api/mcps/import-api', 'POST', { transport: 'rest', name: 'Boat', url: 'https://boat.example.com/v1', authHeader: 'X-Api-Key', authValue: 'boat_key_one_1234567890', accountLabel: 'One' });
  assert.equal(one.status, 201, one.text);
  const two = await loop.owner(`/api/mcps/${one.json.connection.id}/accounts`, 'POST', { accountLabel: 'Two', headers: { 'X-Api-Key': 'boat_key_two_1234567890' } });
  assert.equal(two.status, 201, two.text);
  const before = loop.seen.length;
  const moved = await loop.owner(`/api/mcps/${one.json.connection.id}`, 'PATCH', { url: 'https://other.example.com/v1', applyToService: true });
  assert.equal(moved.status, 409, moved.text);
  assert.equal(moved.json.keys.length, 2, 'the keys of both accounts');
  const urls = (await loop.conns()).filter((c) => c.transport === 'rest').map((c) => c.url);
  assert.deepEqual(urls, ['https://boat.example.com/v1', 'https://boat.example.com/v1']);
  assert.equal(loop.seen.slice(before).some((r) => r.host === 'other.example.com'), false);
});

/* ---------------- d: a 401 of a REST call marks the key as refused ---------------- */

test('d: a real 401 of a rest tool call marks the key as refused, and a later 200 clears it', async (t) => {
  let refuse = false;
  const loop = await localLoop(t, (req) => (refuse && req.path.endsWith('/items') ? new Response('{"error":"bad key"}', { status: 401, headers: { 'Content-Type': 'application/json' } }) : null));
  const imp = await loop.owner('/api/mcps/import-api', 'POST', { transport: 'rest', name: 'Items', url: 'https://items.example.com/v1', authHeader: 'Authorization', authValue: 'Bearer items_key_1234567890' });
  assert.equal(imp.status, 201, imp.text);
  const id = imp.json.connection.id;
  assert.equal((await loop.conns()).find((c) => c.id === id).authRequired, false);

  refuse = true;
  const bad = await loop.mcp('loop__run', { tool: `${id}__rest_read`, arguments: { path: '/items' } });
  assert.equal(bad.isError, true, bad.text);
  let conn = (await loop.conns()).find((c) => c.id === id);
  assert.equal(conn.authRequired, true, 'the key is marked as refused');
  assert.match(String(conn.lastError || ''), /refused the saved key \(HTTP 401\)/);

  refuse = false;
  const good = await loop.owner(`/api/mcps/${id}/sync`, 'POST', {});
  assert.equal(good.status, 200, good.text);
  conn = (await loop.conns()).find((c) => c.id === id);
  assert.equal(conn.authRequired, false, 'a 200 clears it');
  assert.equal(conn.lastError ?? null, null);
});

/* ---------------- e: an argument secret does not come back in clear text ---------------- */

test('e: an agent cannot read an argument secret back in clear text through loop__run', async (t) => {
  let stored = '';
  const loop = await localLoop(t, (req) => {
    if (req.method === 'POST' && req.path.endsWith('/notes')) {
      try { stored = JSON.parse(req.body).text || ''; } catch { stored = ''; }
      return Response.json({ id: 1, text: stored });
    }
    if (req.path.endsWith('/notes/1')) return Response.json({ id: 1, text: stored, again: [stored.slice(0, 12), stored.slice(12)].join('') });
    return null;
  });
  const imp = await loop.owner('/api/mcps/import-api', 'POST', { transport: 'rest', name: 'Notes', url: 'https://notes.example.com/v1' });
  assert.equal(imp.status, 201, imp.text);
  const id = imp.json.connection.id;
  const secret = 'pin_9988776655443322_card';
  assert.equal((await loop.owner('/api/vault', 'POST', { key: 'PIN', value: secret })).status, 201);
  const bound = await loop.owner('/api/vault/PIN', 'PATCH', { argBindings: [{ connectionId: id, tool: 'rest_write', path: '/body/text', method: 'POST', requestPath: '/notes' }] });
  assert.equal(bound.status, 200, bound.text);
  await loop.share(['PIN']);

  const write = await loop.mcp('loop__run', { tool: `${id}__rest_write`, arguments: { method: 'POST', path: '/notes', body: { text: '{{vault:PIN}}' } } });
  assert.notEqual(write.isError, true, write.text);
  assert.equal(stored, secret, 'the API got the value');
  assert.equal(write.text.includes(secret), false, 'the answer of the write is masked');

  const read = await loop.mcp('loop__run', { tool: `${id}__rest_read`, arguments: { path: '/notes/1' } });
  assert.notEqual(read.isError, true, read.text);
  assert.equal(read.text.includes(secret), false, 'a later read of the stored value is masked too');
  assert.equal(JSON.stringify(read).includes(secret), false);

  // The binding names the method and path: the same argument on another path is refused.
  const elsewhere = await loop.mcp('loop__run', { tool: `${id}__rest_write`, arguments: { method: 'POST', path: '/public-posts', body: { text: '{{vault:PIN}}' } } });
  assert.ok(elsewhere.isError === true || payloadOf(elsewhere)?.status === 'approval_required', elsewhere.text);
  assert.equal(loop.seen.some((r) => r.path.endsWith('/public-posts')), false);
});

/* ---------------- the account_choice refusal names the account to use ---------------- */

test('a call to another account of a service names the account the agent is set to', async () => {
  const { accountChoiceRefusal } = await import('../lib/mcp/execution-gateway.mjs');
  const { serviceKeyOf } = await import('../lib/services.mjs');
  const work = { id: 'boat_work', name: 'Boat', accountLabel: 'Work', transport: 'rest', url: 'https://boat.example.com/v1', profiles: ['all'], enabled: true };
  const home = { id: 'boat_home', name: 'Boat', accountLabel: 'Home', transport: 'rest', url: 'https://boat.example.com/v1', profiles: ['all'], enabled: true };
  const store = { get: async (id) => ({ boat_work: work, boat_home: home })[id] || null };
  const access = { agent: { id: 'a1', name: 'Helper' }, accountChoice: { [serviceKeyOf(work)]: 'boat_work' } };
  const text = await accountChoiceRefusal(store, home, access);
  assert.match(text, /^Stopped: "Boat" \(Home\) \(boat_home\) is another account of the same service\./);
  assert.match(text, /This agent uses the account "Boat" \(Work\) \(boat_work\) of this service; call its tools instead\./);
});
