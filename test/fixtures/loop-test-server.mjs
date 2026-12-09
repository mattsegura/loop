// Helpers for tests that start a real Loop server and talk to it as the owner and as Agents: a local Loop
// with an owner password, a hosted Loop with two signed-in people (owner and friend), plain HTTP calls,
// MCP sessions with their event stream. Used by test/agent-removal.test.mjs and test/guest-identity.test.mjs.
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { startServer } from '../../server.mjs';

export const PASSWORD = 'fixture-owner-pass-1';
export const HOSTED_HOST = 'fixture.hosted.dev';
const ISSUER = 'https://fixture-test.clerk.accounts.dev';

export function request(port, route, { method = 'GET', body, headers = {} } = {}) {
  const payload = body === undefined ? null : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      path: route,
      method,
      headers: { ...(payload !== null ? { 'Content-Type': 'application/json' } : {}), ...headers },
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = text ? JSON.parse(text) : null; } catch { /* an event stream or plain text */ }
        resolve({ status: res.statusCode, headers: res.headers, text, json, at: Date.now() });
      });
    });
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

// Opens the event stream of an MCP session. `ended` gives the time when the server closed it.
function openStream(port, headers) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: '/mcp', method: 'GET', headers: { Accept: 'text/event-stream', ...headers } }, (res) => {
      const ended = new Promise((done) => {
        res.on('end', () => done(Date.now()));
        res.on('close', () => done(Date.now()));
        res.on('error', () => done(Date.now()));
      });
      res.resume();
      resolve({ status: res.statusCode, ended, stop: () => req.destroy() });
    });
    req.on('error', reject);
    req.end();
  });
}

/** The promise, or null when it takes longer than `ms`. */
export const within = (promise, ms) => Promise.race([promise, new Promise((resolve) => setTimeout(() => resolve(null), ms).unref())]);

/** The JSON-RPC message of a reply that came as JSON or as an event stream. */
export function rpcMessage(reply) {
  if (reply?.json) return reply.json;
  const line = String(reply?.text || '').split('\n').reverse().find((l) => l.startsWith('data: '));
  return line ? JSON.parse(line.slice(6)) : null;
}

/** The parsed JSON text of a tool result, or null. */
export function toolJson(reply) {
  const text = rpcMessage(reply)?.result?.content?.find((c) => c?.type === 'text')?.text || '';
  try { return JSON.parse(text); } catch { return null; }
}

export function mcpClient(port, token, extraHeaders = {}) {
  let sessionId = null;
  const rpc = (method, params, id = 1) => request(port, '/mcp', {
    method: 'POST',
    headers: {
      Accept: 'application/json, text/event-stream',
      Authorization: `Bearer ${token}`,
      ...(sessionId ? { 'Mcp-Session-Id': sessionId } : {}),
      ...extraHeaders,
    },
    body: { jsonrpc: '2.0', id, method, params },
  });
  return {
    rpc,
    call: (name, args, id = 2) => rpc('tools/call', { name, arguments: args }, id),
    async start() {
      const init = await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'fixture-test', version: '1' } });
      assert.equal(init.status, 200, init.text);
      sessionId = init.headers['mcp-session-id'];
      assert.ok(sessionId, 'the server starts a session');
    },
    stream: () => openStream(port, { Authorization: `Bearer ${token}`, 'Mcp-Session-Id': sessionId, ...extraHeaders }),
    rest: (name, args) => request(port, `/api/v1/tools/${encodeURIComponent(name)}/call`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, ...extraHeaders },
      body: { arguments: args },
    }),
    whoami: () => request(port, '/mcp/whoami', { headers: { Authorization: `Bearer ${token}`, ...extraHeaders } }),
  };
}

/** A local Loop with an owner password. `owner(route, opts)` calls it with the owner's session. */
export async function localLoop(t) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'loop-fixture-'));
  const srv = await startServer({ port: 0, dataDir, authMode: 'local-test', detectLocalAgents: false });
  t.after(async () => {
    await srv.close().catch(() => {});
    await rm(dataDir, { recursive: true, force: true });
  });
  const setup = await request(srv.port, '/api/auth/setup', { method: 'POST', body: { password: PASSWORD } });
  assert.equal(setup.status, 200, setup.text);
  const cookie = String([].concat(setup.headers['set-cookie'])[0] || '').split(';')[0];
  const owner = (route, opts = {}) => request(srv.port, route, { ...opts, headers: { Cookie: cookie, ...(opts.headers || {}) } });
  return { port: srv.port, owner };
}

/** A sign-in service for tests. `claims`: more fields of the identity of a user, e.g. { friend: { email } }. */
export function fakeClerk(users, claims = {}) {
  return {
    publishableKey: 'pk_test_fixture',
    frontendApi: ISSUER,
    async verifyRequest(req) {
      const userId = req.headers['x-fixture-auth'];
      if (!users.includes(userId)) return null;
      return { userId, sessionId: `sess_${userId}`, issuer: ISSUER, expiresAt: Date.now() + 60_000, ...(claims[userId] || {}) };
    },
  };
}

/**
 * A hosted Loop on `dataDir`, for a test that stops Loop and starts it again on the same data. The caller sets
 * LOOP_HUB_ALLOWED_HOSTS to HOSTED_HOST, calls `close()`, and removes the folder. `extra` goes to startServer.
 */
export const HOSTED_TEST_VAULT_KEK = Buffer.alloc(32, 0x4b);

export async function startHostedLoop(dataDir, extra = {}) {
  const srv = await startServer({
    port: 0,
    dataDir,
    detectLocalAgents: false,
    hosted: true,
    vaultKek: HOSTED_TEST_VAULT_KEK,
    clerkApp: fakeClerk(['owner', 'friend']),
    ...extra,
  });
  const as = (user) => (route, opts = {}) => request(srv.port, route, { ...opts, headers: { Host: HOSTED_HOST, 'X-Fixture-Auth': user, ...(opts.headers || {}) } });
  return { port: srv.port, owner: as('owner'), friend: as('friend'), close: () => srv.close() };
}

/** A hosted Loop (Loop Cloud) where "owner" and "friend" are signed in. */
export async function hostedLoop(t) {
  const prev = process.env.LOOP_HUB_ALLOWED_HOSTS;
  process.env.LOOP_HUB_ALLOWED_HOSTS = HOSTED_HOST;
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'loop-fixture-hosted-'));
  const loop = await startHostedLoop(dataDir);
  t.after(async () => {
    await loop.close().catch(() => {});
    await rm(dataDir, { recursive: true, force: true });
    if (prev === undefined) delete process.env.LOOP_HUB_ALLOWED_HOSTS;
    else process.env.LOOP_HUB_ALLOWED_HOSTS = prev;
  });
  return { port: loop.port, owner: loop.owner, friend: loop.friend };
}

/** The owner shares a new Project; the friend joins it and connects an Agent. */
export async function joinAsGuest({ port, owner, friend }, projectName, kind) {
  const made = await owner('/api/profiles', { method: 'POST', body: { name: projectName } });
  assert.equal(made.status, 201, made.text);
  const link = await owner('/api/shares', { method: 'POST', body: { profile: made.json.profile.id, kind: 'other', ownerName: 'Owner' } });
  assert.equal(link.status, 200, link.text);
  const minted = await friend(`/api/join/${link.json.code}/agents`, { method: 'POST', body: { kind, name: 'Friend' } });
  assert.equal(minted.status, 201, minted.text);
  return {
    projectId: made.json.profile.id,
    code: link.json.code,
    agentId: minted.json.agentId,
    token: minted.json.token,
    mcp: mcpClient(port, minted.json.token, { Host: HOSTED_HOST }),
  };
}
