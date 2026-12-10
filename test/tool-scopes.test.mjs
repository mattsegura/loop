// Tier 4 item 21: Loop records the OAuth scopes that a sign-in granted, marks the tools that need
// scopes it did not grant, and answers an upstream's `insufficient_scope` with a step-up sign-in that
// keeps the operationId, so the same call is safe to repeat after the user consents.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

import { ApprovalQueue } from '../lib/policies.mjs';
import { handleMcpRequest } from '../lib/mcp-server.mjs';
import { SCOPE_STEP_UP_STATUS, scopeChallengePatch, scopeStepUpResult } from '../lib/mcp/scope-step-up.mjs';
import {
  grantedScopesOf,
  hidesUngrantedScopeTools,
  missingScopesFor,
  normalizeScopeChallenge,
  normalizeScopeList,
  parseScopeChallengeHeader,
  scopeChallengeOfError,
  scopeChallengeOfResult,
  signInScope,
  toolScopeFlag,
  toolScopeMetadata,
  unionScopes,
} from '../lib/mcp/tool-scopes.mjs';
import { finishOAuthFlow, refreshOAuthToken, startOAuthFlow } from '../lib/oauth.mjs';
import { assertPersonalStoredConnection, assertPersonalStoredOAuth } from '../lib/personal-upstreams.mjs';
import { LoopStore } from '../lib/store.mjs';
import { completeOperation, releaseOperation, reserveOperation } from '../lib/upstream-operations.mjs';
import { startSafetyUpstream, storeAndPool, tempDir, textOf, tool } from './fixtures/mcp-safety-upstream.mjs';

/* ---------------- Scope lists and challenges ---------------- */

test('scope lists come from text or lists, keep their order and drop what is not a scope token', () => {
  assert.deepEqual(normalizeScopeList('repo  read:org repo\tgist'), ['repo', 'read:org', 'gist']);
  assert.deepEqual(normalizeScopeList(['a b', 'c', 7, null, 'a']), ['a', 'b', 'c']);
  assert.deepEqual(normalizeScopeList('https://www.googleapis.com/auth/drive.readonly,openid'), ['https://www.googleapis.com/auth/drive.readonly', 'openid']);
  assert.deepEqual(normalizeScopeList(['ok', 'has"quote', 'back\\slash', 'x'.repeat(300), 'ünï']), ['ok']);
  assert.deepEqual(normalizeScopeList(undefined), []);
  assert.equal(normalizeScopeList(Array.from({ length: 500 }, (_, i) => `s${i}`)).length, 100);
  assert.deepEqual(unionScopes('a b', ['b', 'c'], null, 'a d'), ['a', 'b', 'c', 'd']);
});

test('a WWW-Authenticate challenge gives the error and the scopes (RFC 6750)', () => {
  assert.deepEqual(parseScopeChallengeHeader('Bearer error="insufficient_scope", scope="notes.read notes.write", error_description="Needs \\"write\\" access"'), {
    error: 'insufficient_scope', scopes: ['notes.read', 'notes.write'], description: 'Needs "write" access',
  });
  assert.deepEqual(parseScopeChallengeHeader('Bearer realm="api", error=insufficient_scope, scope=repo'), { error: 'insufficient_scope', scopes: ['repo'], description: '' });
  assert.deepEqual(parseScopeChallengeHeader('Bearer error="INSUFFICIENT_SCOPE"'), { error: 'insufficient_scope', scopes: [], description: '' });
  assert.equal(parseScopeChallengeHeader('Bearer error="invalid_token", scope="a"').error, 'invalid_token');
  // No error parameter (a plain 401 hint), nothing, or not text: no challenge.
  assert.equal(parseScopeChallengeHeader('Bearer resource_metadata="https://x.test/prm", scope="a"'), null);
  assert.equal(parseScopeChallengeHeader(''), null);
  assert.equal(parseScopeChallengeHeader(null), null);
  // "scope" inside another parameter name is not the scope.
  assert.deepEqual(parseScopeChallengeHeader('Bearer error="insufficient_scope", xscope="evil", scope="good"').scopes, ['good']);
});

test('an upstream can also say it in a JSON-RPC error or in a short error result', () => {
  // The pool marks an HTTP 403 that came with the header.
  assert.deepEqual(scopeChallengeOfError(Object.assign(new Error('HTTP 403'), { scopeChallenge: { scopes: ['a', 'b'] } })), { scopes: ['a', 'b'], source: 'www-authenticate' });
  assert.deepEqual(scopeChallengeOfError(Object.assign(new Error('Forbidden'), { data: { error: 'insufficient_scope', required_scopes: ['calendar.write'] } })), { scopes: ['calendar.write'], source: 'error' });
  assert.deepEqual(scopeChallengeOfError(new Error('MCP error -32001: insufficient_scope, scope="mail.send mail.read"')), { scopes: ['mail.send', 'mail.read'], source: 'error' });
  assert.deepEqual(scopeChallengeOfError(new Error('Insufficient scope for this action')), { scopes: [], source: 'error' });
  for (const other of [new Error('HTTP 403 Forbidden'), new Error('rate limited'), null, 'insufficient_scope', Object.assign(new Error('x'), { data: { error: 'invalid_token' } })]) {
    assert.equal(scopeChallengeOfError(other), null);
  }

  assert.deepEqual(scopeChallengeOfResult({ isError: true, structuredContent: { error: 'insufficient_scope', requiredScopes: ['files.write'] }, content: [] }), { scopes: ['files.write'], source: 'result' });
  assert.deepEqual(scopeChallengeOfResult({ isError: true, content: [{ type: 'text', text: '{"error":"insufficient_scope","scope":"repo workflow"}' }] }), { scopes: ['repo', 'workflow'], source: 'result' });
  assert.deepEqual(scopeChallengeOfResult({ isError: true, content: [{ type: 'text', text: 'Error: insufficient_scope. Required scopes: channels:read, chat:write' }] }).scopes, ['channels:read', 'chat:write']);
  // A successful result, a long text, or several texts that hold the words are the output of a tool.
  assert.equal(scopeChallengeOfResult({ content: [{ type: 'text', text: 'insufficient_scope' }] }), null);
  assert.equal(scopeChallengeOfResult({ isError: true, content: [{ type: 'text', text: `log: insufficient_scope ${'x'.repeat(3000)}` }] }), null);
  assert.equal(scopeChallengeOfResult({ isError: true, content: [{ type: 'text', text: 'insufficient_scope' }, { type: 'text', text: 'more' }] }), null);
  assert.equal(scopeChallengeOfResult({ isError: true, content: [{ type: 'text', text: 'Not found' }] }), null);
});

/* ---------------- What a tool needs, what a sign-in granted ---------------- */

test('the scopes of a tool are read from the places upstreams use', () => {
  const base = { name: 't', description: 'd', inputSchema: { type: 'object' } };
  assert.deepEqual(toolScopeMetadata({ ...base, _meta: { requiredScopes: ['repo'] } }), { requiredScopes: ['repo'] });
  assert.deepEqual(toolScopeMetadata({ ...base, _meta: { required_scopes: 'repo read:org' } }), { requiredScopes: ['repo', 'read:org'] });
  assert.deepEqual(toolScopeMetadata({ ...base, _meta: { scopes: ['mail.send'] } }), { requiredScopes: ['mail.send'] });
  assert.deepEqual(toolScopeMetadata({ ...base, annotations: { requiredScopes: ['a'] } }), { requiredScopes: ['a'] });
  assert.deepEqual(toolScopeMetadata({ ...base, securitySchemes: [{ type: 'oauth2', scopes: ['calendar.write'] }] }), { requiredScopes: ['calendar.write'] });
  assert.deepEqual(toolScopeMetadata({ ...base, _meta: { securitySchemes: [{ type: 'oauth2', scopes: ['x'] }] } }), { requiredScopes: ['x'] });
  assert.deepEqual(toolScopeMetadata({ ...base, _meta: { requiredScopes: ['repo:status'], acceptedScopes: ['repo', 'repo:status'] } }), { requiredScopes: ['repo:status'], acceptedScopes: ['repo', 'repo:status'] });
  // No scopes named, a tool that says it needs no sign-in, or nonsense: nothing.
  assert.deepEqual(toolScopeMetadata(base), {});
  assert.deepEqual(toolScopeMetadata({ ...base, securitySchemes: [{ type: 'noauth' }, { type: 'oauth2', scopes: ['x'] }] }), {});
  assert.deepEqual(toolScopeMetadata({ ...base, _meta: { requiredScopes: [42, {}] } }), {});
  assert.deepEqual(toolScopeMetadata(null), {});
});

test('a tool is marked only when Loop knows the grant and the grant lacks a scope', () => {
  const write = { name: 'write', requiredScopes: ['notes.read', 'notes.write'] };
  const signed = { id: 'notes', oauth: { grantedScopes: ['notes.read'] } };
  assert.deepEqual(grantedScopesOf(signed), ['notes.read']);
  assert.deepEqual(missingScopesFor(signed, write), ['notes.write']);
  assert.deepEqual(toolScopeFlag(signed, write), {
    missingScopes: ['notes.write'],
    scopeNote: 'The sign-in of this connection did not grant these permissions. A call asks the user to sign in again with them.',
  });
  assert.equal(toolScopeFlag({ oauth: { grantedScopes: ['notes.read', 'notes.write', 'other'] } }, write), null);
  // A wider accepted scope is enough.
  assert.equal(toolScopeFlag({ oauth: { grantedScopes: ['repo'] } }, { requiredScopes: ['repo:status'], acceptedScopes: ['repo', 'repo:status'] }), null);
  // Unknown grant (an API key, an old sign-in): Loop does not guess, the tool is not marked.
  assert.equal(grantedScopesOf({ id: 'k', headers: { Authorization: 'x' } }), null);
  assert.equal(toolScopeFlag({ id: 'k' }, write), null);
  assert.equal(toolScopeFlag({ oauth: {} }, write), null);
  // A tool that names no scopes is never marked.
  assert.equal(toolScopeFlag(signed, { name: 'plain' }), null);
  assert.equal(hidesUngrantedScopeTools({}), false);
  assert.equal(hidesUngrantedScopeTools({ LOOP_HIDE_UNGRANTED_SCOPE_TOOLS: '1' }), true);
});

test('the next sign-in asks for the challenged scopes and keeps the granted ones', () => {
  assert.equal(signInScope('notes.read', { id: 'n' }), 'notes.read', 'no challenge: as discovery gives it');
  assert.equal(signInScope('', {}), '');
  const conn = { oauth: { grantedScopes: ['notes.read', 'profile'] }, scopeChallenge: { scopes: ['notes.write'] } };
  assert.equal(signInScope('notes.read', conn), 'notes.read profile notes.write');
  assert.equal(signInScope('', { scopeChallenge: { scopes: ['a', 'b'] } }), 'a b');
  // A challenge that names no scope adds nothing.
  assert.equal(signInScope('notes.read', { scopeChallenge: { scopes: [] } }), 'notes.read');

  assert.deepEqual(normalizeScopeChallenge({ scopes: 'a b', tool: 'write\u0000_note', at: '2026-12-06T00:00:00.000Z', extra: 1 }), { scopes: ['a', 'b'], tool: 'write_note', at: '2026-12-06T00:00:00.000Z' });
  assert.equal(normalizeScopeChallenge('x'), null);
  assert.deepEqual(scopeChallengePatch({ scopeChallenge: { scopes: ['a'] } }, { scopes: ['b', 'a'] }, 'write_note', Date.UTC(2026, 11, 6)), {
    scopeChallenge: { scopes: ['a', 'b'], tool: 'write_note', at: '2026-12-06T00:00:00.000Z' },
  });
});

/* ---------------- The receipt of a refused call ---------------- */

test('a released receipt lets the same operationId run the same request again; a completed one stays', async (t) => {
  const dir = await tempDir(t, 'loop-release-');
  const scope = ['agent', 'conn', 'tool'];
  const first = reserveOperation(dir, scope, 'op-1', { a: 1 });
  assert.equal(first.state, 'reserved');
  assert.equal(reserveOperation(dir, scope, 'op-1', { a: 1 }).state, 'uncertain', 'while the call is out, a second one waits');

  assert.equal(releaseOperation(dir, first), true);
  assert.equal(releaseOperation(dir, first), false, 'only once');
  const again = reserveOperation(dir, scope, 'op-1', { a: 1 });
  assert.equal(again.state, 'reserved', 'the same operationId is free again');
  assert.notEqual(again.ticket, first.ticket);
  // The ticket of the first try cannot release or complete the second.
  assert.equal(releaseOperation(dir, first), false);
  assert.equal(completeOperation(dir, first), false);

  assert.equal(completeOperation(dir, again), true);
  assert.equal(releaseOperation(dir, again), false, 'a completed receipt is never released');
  assert.equal(reserveOperation(dir, scope, 'op-1', { a: 1 }).state, 'completed');
  assert.equal(reserveOperation(dir, scope, 'op-1', { a: 2 }).state, 'conflict');
});

/* ---------------- Stored on the Connection ---------------- */

test('the Connection keeps granted scopes and the challenge; a new grant or a sign-out clears the challenge', async (t) => {
  const dir = await tempDir(t, 'loop-scope-store-');
  const store = new LoopStore(dir);
  const oauth = (grantId, grantedScopes) => ({
    grantId, clientId: 'cid', tokenEndpoint: 'https://auth.example.test/token', accessTokenVaultKey: `__oauth_access_notes_${grantId.slice(0, 8)}`,
    ...(grantedScopes ? { grantedScopes, scopeSource: 'token' } : {}),
  });
  const conn = await store.add({ name: 'Notes', transport: 'http', url: 'https://notes.example.test/mcp' });
  let current = await store.update(conn.id, { oauth: oauth('aaaaaaaa-0000-4000-8000-000000000001', ['notes.read', 'bad"scope']) });
  assert.deepEqual(current.oauth.grantedScopes, ['notes.read']);
  assert.equal(current.oauth.scopeSource, 'token');

  current = await store.update(conn.id, { scopeChallenge: { scopes: ['notes.read', 'notes.write'], tool: 'write_note', at: '2026-12-06T00:00:00.000Z', junk: true } });
  assert.deepEqual(current.scopeChallenge, { scopes: ['notes.read', 'notes.write'], tool: 'write_note', at: '2026-12-06T00:00:00.000Z' });
  // It is on disk, and a write of something else keeps it.
  assert.deepEqual((await new LoopStore(dir).get(conn.id)).scopeChallenge.scopes, ['notes.read', 'notes.write']);
  current = await store.update(conn.id, { description: 'My notes' });
  assert.ok(current.scopeChallenge);
  // A refresh of the same grant keeps it too.
  current = await store.update(conn.id, { oauth: { ...current.oauth, expiresAt: Date.now() + 1000 } });
  assert.ok(current.scopeChallenge, 'the same grant');

  // A new grant answers the question.
  current = await store.update(conn.id, { oauth: oauth('bbbbbbbb-0000-4000-8000-000000000002', ['notes.read', 'notes.write']) });
  assert.equal(current.scopeChallenge, undefined);
  assert.deepEqual(current.oauth.grantedScopes, ['notes.read', 'notes.write']);

  // So does a sign-out, and an explicit null.
  await store.update(conn.id, { scopeChallenge: { scopes: ['x'] } });
  current = await store.update(conn.id, { oauth: null });
  assert.equal(current.scopeChallenge, undefined);
  await store.update(conn.id, { scopeChallenge: { scopes: ['x'] } });
  assert.equal((await store.update(conn.id, { scopeChallenge: null })).scopeChallenge, undefined);

  // A hosted workspace accepts the new fields on a stored Connection, and still refuses junk in them.
  const grantId = '12345678-aaaa-4bbb-8ccc-1234567890ab';
  const hostedOAuth = (extra = {}) => ({
    grantId, boundOrigin: 'https://mcp.linear.app', clientId: 'cid', tokenEndpoint: 'https://mcp.linear.app/token',
    accessTokenVaultKey: '__oauth_access_linear_12345678', ...extra,
  });
  const hosted = (extra = {}, oauthExtra = {}) => ({ id: 'linear', name: 'Linear', transport: 'http', url: 'https://mcp.linear.app/mcp', oauth: hostedOAuth(oauthExtra), ...extra });
  assert.doesNotThrow(() => assertPersonalStoredOAuth(hosted({}, { grantedScopes: ['read', 'write'], scopeSource: 'token' })));
  assert.doesNotThrow(() => assertPersonalStoredOAuth(hosted({}, { grantedScopes: ['read'], scopeSource: 'requested' })));
  assert.throws(() => assertPersonalStoredOAuth(hosted({}, { grantedScopes: 'read write' })), /sign-in record/);
  assert.throws(() => assertPersonalStoredOAuth(hosted({}, { grantedScopes: ['read'], scopeSource: 'guess' })), /sign-in record/);
  assert.throws(() => assertPersonalStoredOAuth(hosted({}, { unknownField: 1 })), /sign-in record/);
  const pin = `sha256:${'a'.repeat(64)}`;
  assert.doesNotThrow(() => assertPersonalStoredConnection(hosted({
    scopeChallenge: { scopes: ['write'], tool: 'create_issue', at: '2026-12-06T00:00:00.000Z' },
    toolPins: { create_issue: pin },
    heldTools: { create_issue: { reason: 'changed', status: 'pending', pendingDigest: pin, pending: { name: 'create_issue' }, diff: [] } },
  }, { grantedScopes: ['read'], scopeSource: 'token' })));
  assert.throws(() => assertPersonalStoredConnection(hosted({ scopeChallenge: { scopes: 'write' } })), /"scopeChallenge", as saved by Loop, is not valid/);
});

/* ---------------- End to end ---------------- */

// One server that is both the authorization server and the MCP resource. A token carries the scopes
// that its sign-in asked for; `write_note` needs notes.write and answers 403 insufficient_scope without it.
async function startScopedUpstream(t, { echoScope = false } = {}) {
  const state = { tokens: new Map(), codes: new Map(), tokenBodies: [], callPosts: 0, writes: [], reads: 0, seq: 0, echoScope, refusals: 0 };
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString('utf8');
    const origin = `http://127.0.0.1:${server.address().port}`;
    const json = (status, data, headers = {}) => {
      res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
      res.end(JSON.stringify(data));
    };
    if (req.url === '/.well-known/oauth-protected-resource/mcp' || req.url === '/.well-known/oauth-protected-resource') {
      return json(200, { resource: `${origin}/mcp`, authorization_servers: [origin], scopes_supported: ['notes.read'] });
    }
    if (req.url === '/.well-known/oauth-authorization-server') {
      return json(200, { issuer: origin, authorization_endpoint: `${origin}/authorize`, token_endpoint: `${origin}/token`, registration_endpoint: `${origin}/register` });
    }
    if (req.url === '/register' && req.method === 'POST') return json(201, { client_id: 'cid-scope' });
    if (req.url === '/token' && req.method === 'POST') {
      const params = Object.fromEntries(new URLSearchParams(body));
      state.tokenBodies.push(params);
      state.seq += 1;
      const scopes = params.grant_type === 'refresh_token'
        ? state.tokens.get(`access-${params.refresh_token.replace('refresh-', '')}`) || []
        : state.codes.get(params.code) || [];
      const token = `access-${state.seq}-${'t'.repeat(24)}`;
      state.tokens.set(token, scopes);
      state.tokens.set(`access-${state.seq}`, scopes);
      return json(200, { access_token: token, token_type: 'Bearer', refresh_token: `refresh-${state.seq}`, expires_in: 3600, ...(state.echoScope ? { scope: scopes.join(' ') } : {}) });
    }
    if (req.url === '/mcp' && req.method === 'POST') {
      const bearer = /^Bearer (.+)$/.exec(req.headers.authorization || '')?.[1];
      const scopes = state.tokens.get(bearer);
      if (!scopes) return json(401, { error: 'unauthorized' }, { 'WWW-Authenticate': `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp"` });
      const msg = JSON.parse(body);
      const send = (result) => json(200, { jsonrpc: '2.0', id: msg.id, result });
      if (msg.method === 'initialize') return send({ protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'scoped', version: '1.0.0' } });
      if (msg.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
      if (msg.method === 'tools/list') {
        return send({ tools: [
          { ...tool('read_note', 'Read a note.'), _meta: { requiredScopes: ['notes.read'] } },
          { ...tool('write_note', 'Write a note.'), inputSchema: { type: 'object', properties: { text: { type: 'string' } } }, securitySchemes: [{ type: 'oauth2', scopes: ['notes.read', 'notes.write'] }] },
          tool('ping', 'Answers pong.'),
        ] });
      }
      if (msg.method === 'tools/call') {
        state.callPosts += 1;
        if (msg.params.name === 'write_note') {
          if (!scopes.includes('notes.write')) {
            state.refusals += 1;
            res.writeHead(403, { 'Content-Type': 'application/json', 'WWW-Authenticate': 'Bearer error="insufficient_scope", scope="notes.read notes.write", error_description="The token lacks notes.write"' });
            return res.end('{"error":"insufficient_scope"}');
          }
          state.writes.push(msg.params.arguments);
          return send({ content: [{ type: 'text', text: `wrote note #${state.writes.length}` }] });
        }
        if (msg.params.name === 'read_note') state.reads += 1;
        return send({ content: [{ type: 'text', text: msg.params.name === 'ping' ? 'pong' : 'a note' }] });
      }
      return send({});
    }
    return json(404, {});
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => { server.closeAllConnections?.(); server.close(resolve); }));
  const origin = `http://127.0.0.1:${server.address().port}`;
  // What the user does in the browser: consent to the scopes that the authorize URL asks for.
  const consent = (authorizeUrl) => {
    const url = new URL(authorizeUrl);
    const code = `code-${state.codes.size + 1}`;
    state.codes.set(code, (url.searchParams.get('scope') || '').split(' ').filter(Boolean));
    return { code, state: url.searchParams.get('state'), scope: url.searchParams.get('scope') };
  };
  return { state, origin, url: `${origin}/mcp`, consent };
}

// The sign-in as server.mjs finishSignIn does it: store the grant, drop the old session, sync.
async function signIn({ store, pool, vault, dir }, upstream, connId) {
  const conn = await store.get(connId);
  const started = await startOAuthFlow(conn, 'http://127.0.0.1:8799/oauth/callback', { dataDir: dir, workspace: 'local' });
  const granted = upstream.consent(started.authorizeUrl);
  const finished = await finishOAuthFlow(granted.code, granted.state, vault, { dataDir: dir, workspace: 'local', iss: upstream.origin });
  assert.equal(finished.connId, connId);
  await store.update(connId, { oauth: finished.oauth, authRequired: false, signInRejectedCall: false, signInBroken: null, lastError: null });
  await pool.retire(connId);
  const synced = await pool.sync(connId);
  assert.equal(synced.lastError, null);
  return { asked: granted.scope, conn: synced };
}

test('insufficient_scope: a step-up sign-in, and the SAME operationId runs the write exactly once after consent', async (t) => {
  const upstream = await startScopedUpstream(t);
  const ws = await storeAndPool(t, { vault: true });
  const { store, pool, vault } = ws;
  const added = await store.add({ name: 'Notes', transport: 'http', url: upstream.url });
  const call = async (name, args) => (await handleMcpRequest(store, vault, pool, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }, { approvalQueue: new ApprovalQueue() })).result;
  const writeTool = `${added.id}__write_note`;

  // 1. The first sign-in asks for what discovery names: notes.read. Loop records it on the Connection.
  const first = await signIn(ws, upstream, added.id);
  assert.equal(first.asked, 'notes.read');
  assert.deepEqual(first.conn.oauth.grantedScopes, ['notes.read']);
  assert.equal(first.conn.oauth.scopeSource, 'requested', 'the token answer named no scope');
  assert.deepEqual(first.conn.tools.find((x) => x.name === 'write_note').requiredScopes, ['notes.read', 'notes.write']);
  assert.deepEqual(first.conn.tools.find((x) => x.name === 'read_note').requiredScopes, ['notes.read']);
  assert.equal('requiredScopes' in first.conn.tools.find((x) => x.name === 'ping'), false);

  // 2. Search and inspect mark the tool that needs a scope the sign-in did not grant; the others are plain.
  const found = JSON.parse(textOf(await call('loop__search', { type: 'tools', connection: added.id })));
  const row = (name) => found.tools.find((r) => r.tool === `${added.id}__${name}`);
  assert.deepEqual(row('write_note').missingScopes, ['notes.write']);
  assert.match(row('write_note').scopeNote, /did not grant these permissions/);
  assert.equal('missingScopes' in row('read_note'), false);
  assert.equal('missingScopes' in row('ping'), false);
  const inspected = JSON.parse(textOf(await call('loop__inspect', { type: 'tool', id: writeTool })));
  assert.deepEqual([inspected.requiredScopes, inspected.missingScopes], [['notes.read', 'notes.write'], ['notes.write']]);
  const asMarkdown = textOf(await call('loop__search', { type: 'tools', connection: added.id, format: 'markdown' }));
  assert.match(asMarkdown, new RegExp(`### ${writeTool} \\(needs sign-in again for: notes\\.write\\)`));
  // The operator can hide such tools from search instead.
  process.env.LOOP_HIDE_UNGRANTED_SCOPE_TOOLS = '1';
  t.after(() => { delete process.env.LOOP_HIDE_UNGRANTED_SCOPE_TOOLS; });
  const hidden = JSON.parse(textOf(await call('loop__search', { type: 'tools', connection: added.id })));
  assert.deepEqual(hidden.tools.map((r) => r.tool).sort(), [`${added.id}__ping`, `${added.id}__read_note`]);
  delete process.env.LOOP_HIDE_UNGRANTED_SCOPE_TOOLS;

  // 3. A tool inside the grant runs.
  assert.equal(textOf(await call('loop__run', { tool: `${added.id}__read_note`, arguments: {} })), 'a note');

  // 4. The write is refused upstream. Loop answers with a step-up, sends the call once, and keeps the id.
  const postsBefore = upstream.state.callPosts;
  const refused = await call('loop__run', { tool: writeTool, operationId: 'note-42', arguments: { text: 'hello' } });
  assert.equal(refused.isError, true);
  const stepUp = JSON.parse(textOf(refused));
  assert.equal(stepUp.status, SCOPE_STEP_UP_STATUS);
  assert.equal(stepUp.code, 'insufficient_scope');
  assert.deepEqual(stepUp.requiredScopes, ['notes.read', 'notes.write']);
  assert.deepEqual(stepUp.grantedScopes, ['notes.read']);
  assert.deepEqual(stepUp.missingScopes, ['notes.write']);
  assert.equal(stepUp.operationId, 'note-42');
  assert.match(stepUp.operationNote, /Nothing ran upstream\. This operationId is free again/);
  assert.equal(stepUp.mayHaveWritten, false);
  assert.equal(stepUp.retryable, true);
  assert.equal(stepUp.connectionId, added.id);
  assert.equal(stepUp.tool, writeTool);
  assert.match(stepUp.signInUrl, new RegExp(`\\?signin=${added.id}$`));
  assert.match(stepUp.nextStep, /repeat the same loop__run call with the same operationId \("note-42"\)/);
  assert.match(stepUp.nextStep, /Do not try another tool to get around it/);
  assert.equal(upstream.state.callPosts, postsBefore + 1, 'a refused call is not sent a second time');
  assert.equal(upstream.state.writes.length, 0);
  // No secret in the answer.
  assert.doesNotMatch(JSON.stringify(refused), /access-\d|refresh-\d/);

  // The Connection remembers what to ask for, and still works for what it may do.
  const marked = await store.get(added.id);
  assert.deepEqual(marked.scopeChallenge.scopes, ['notes.read', 'notes.write']);
  assert.equal(marked.scopeChallenge.tool, 'write_note');
  assert.equal(Boolean(marked.authRequired), false, 'this is not a broken sign-in');
  assert.equal(textOf(await call('loop__run', { tool: `${added.id}__ping`, arguments: {} })), 'pong');

  // 5. Before consent the same call gets the same answer: not "uncertain", not "conflict".
  const stillRefused = JSON.parse(textOf(await call('loop__run', { tool: writeTool, operationId: 'note-42', arguments: { text: 'hello' } })));
  assert.equal(stillRefused.status, SCOPE_STEP_UP_STATUS);
  assert.equal(stillRefused.operationId, 'note-42');
  assert.equal(upstream.state.writes.length, 0);

  // 6. The step-up sign-in asks for the granted and the missing scopes. A new grant clears the question.
  const second = await signIn(ws, upstream, added.id);
  assert.equal(second.asked, 'notes.read notes.write');
  assert.deepEqual(second.conn.oauth.grantedScopes, ['notes.read', 'notes.write']);
  assert.notEqual(second.conn.oauth.grantId, first.conn.oauth.grantId);
  assert.equal(second.conn.scopeChallenge, undefined);

  // 7. The same call with the same operationId now runs, once.
  const done = await call('loop__run', { tool: writeTool, operationId: 'note-42', arguments: { text: 'hello' } });
  assert.notEqual(done.isError, true, textOf(done));
  assert.equal(textOf(done), 'wrote note #1');
  assert.deepEqual(upstream.state.writes, [{ text: 'hello' }]);

  // 8. And it is still protected: a repeat does not write again, other arguments are a conflict.
  const repeat = textOf(await call('loop__run', { tool: writeTool, operationId: 'note-42', arguments: { text: 'hello' } }));
  assert.match(repeat, /completed/);
  assert.match(textOf(await call('loop__run', { tool: writeTool, operationId: 'note-42', arguments: { text: 'other' } })), /conflict/);
  assert.equal(upstream.state.writes.length, 1, 'exactly one write for this operationId');

  // 9. Nothing is marked any more.
  const after = JSON.parse(textOf(await call('loop__search', { type: 'tools', connection: added.id })));
  assert.ok(after.tools.every((r) => !('missingScopes' in r)));
});

test('a token answer that names the scopes is the record; a refresh keeps it', async (t) => {
  const upstream = await startScopedUpstream(t, { echoScope: true });
  const ws = await storeAndPool(t, { vault: true });
  const added = await ws.store.add({ name: 'Notes', transport: 'http', url: upstream.url });
  const { conn } = await signIn(ws, upstream, added.id);
  assert.deepEqual([conn.oauth.grantedScopes, conn.oauth.scopeSource], [['notes.read'], 'token']);

  // A refresh that names no scope keeps the scopes of the grant.
  upstream.state.echoScope = false;
  const refreshed = await refreshOAuthToken(conn, ws.vault, {});
  assert.ok(refreshed, 'the refresh worked');
  assert.equal(refreshed.grantId, conn.oauth.grantId);
  assert.deepEqual([refreshed.grantedScopes, refreshed.scopeSource], [['notes.read'], 'token']);
});

test('a call without an operationId gets the step-up too, and a read is not sent twice', async (t) => {
  const upstream = await startScopedUpstream(t);
  const ws = await storeAndPool(t, { vault: true });
  const added = await ws.store.add({ name: 'Notes', transport: 'http', url: upstream.url });
  await signIn(ws, upstream, added.id);
  const res = (await handleMcpRequest(ws.store, ws.vault, ws.pool, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'loop__run', arguments: { tool: `${added.id}__write_note`, arguments: { text: 'x' } } } }, { approvalQueue: new ApprovalQueue() })).result;
  const stepUp = JSON.parse(textOf(res));
  assert.equal(stepUp.status, SCOPE_STEP_UP_STATUS);
  assert.equal('operationId' in stepUp, false);
  assert.match(stepUp.nextStep, /repeat the same loop__run call\./);
  assert.equal(upstream.state.refusals, 1);
});

test('an upstream with a key says insufficient_scope in a JSON-RPC error or an error result: the same answer, with a link to the Connection', async (t) => {
  const upstream = await startSafetyUpstream(t, { tools: [tool('send_message', 'Send a message.'), tool('list_channels', 'List the channels.')] });
  const { store, pool } = await storeAndPool(t);
  const conn = await store.add({ name: 'Chat', transport: 'http', url: upstream.url });
  await pool.sync(conn.id);
  const call = async (args) => (await handleMcpRequest(store, null, pool, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'loop__run', arguments: args } }, { approvalQueue: new ApprovalQueue() })).result;

  // A tool result that reports it.
  upstream.state.onCall = (name) => (name === 'send_message'
    ? { isError: true, content: [{ type: 'text', text: '{"error":"insufficient_scope","required_scopes":["chat:write"]}' }] }
    : { content: [{ type: 'text', text: 'general, random' }] });
  const viaResult = JSON.parse(textOf(await call({ tool: `${conn.id}__send_message`, operationId: 'msg-1', arguments: {} })));
  assert.equal(viaResult.status, SCOPE_STEP_UP_STATUS);
  assert.deepEqual(viaResult.requiredScopes, ['chat:write']);
  assert.equal('grantedScopes' in viaResult, false, 'Loop does not know the scopes of a key');
  assert.equal('signInUrl' in viaResult, false);
  assert.match(viaResult.connectionUrl, new RegExp(`#home\\?app=${conn.id}$`));
  // Heuristic scope text in a tool error result never releases operationId (execution already reached the tool).
  assert.match(viaResult.nextStep, /They fix it at connectionUrl\. Then check upstream first, then repeat the loop__run call with a new operationId\./);
  assert.deepEqual((await store.get(conn.id)).scopeChallenge.scopes, ['chat:write']);

  // An HTTP 403 with the WWW-Authenticate header proves pre-execution refusal and DOES release its operationId.
  upstream.state.onCall = null;
  upstream.state.refuseNext = { status: 403, headers: { 'WWW-Authenticate': 'Bearer error="insufficient_scope", scope="chat:write channels:manage"' }, body: 'forbidden' };
  const postsBefore = upstream.state.callPosts;
  const viaHeader = JSON.parse(textOf(await call({ tool: `${conn.id}__send_message`, operationId: 'msg-2', arguments: {} })));
  assert.equal(viaHeader.status, SCOPE_STEP_UP_STATUS);
  assert.deepEqual(viaHeader.requiredScopes, ['chat:write', 'channels:manage']);
  assert.match(viaHeader.nextStep, /They fix it at connectionUrl\. Then repeat the same loop__run call with the same operationId \("msg-2"\)/);
  assert.equal(upstream.state.callPosts, postsBefore + 1);
  assert.deepEqual((await store.get(conn.id)).scopeChallenge.scopes, ['chat:write', 'channels:manage'], 'the scopes add up');

  // The owner fixed the key: the released operationId ("msg-2") runs once.
  const ran = await call({ tool: `${conn.id}__send_message`, operationId: 'msg-2', arguments: {} });
  assert.notEqual(ran.isError, true, textOf(ran));
  assert.match(textOf(ran), /ran send_message/);
  assert.equal(upstream.state.runs.filter((r) => r.name === 'send_message').length, 2, 'the refused "result" call and this one reached the tool; the 403 did not');

  // A plain 403 without a scope challenge is not a step-up, and an ordinary error text is not one.
  upstream.state.refuseNext = { status: 403, body: 'forbidden' };
  const plain = textOf(await call({ tool: `${conn.id}__list_channels`, arguments: {} }));
  assert.doesNotMatch(plain, new RegExp(SCOPE_STEP_UP_STATUS));
  upstream.state.onCall = () => ({ isError: true, content: [{ type: 'text', text: 'Channel not found' }] });
  assert.doesNotMatch(textOf(await call({ tool: `${conn.id}__list_channels`, arguments: {} })), new RegExp(SCOPE_STEP_UP_STATUS));
});

test('who gets which link in the step-up answer', () => {
  const signed = { id: 'notes', name: 'Notes', transport: 'http', url: 'https://notes.example.test/mcp', oauth: { grantId: 'g', accessTokenVaultKey: 'k', grantedScopes: ['a'] } };
  const challenge = { scopes: ['a', 'b'] };
  const body = (res) => JSON.parse(res.content[0].text);

  const owner = body(scopeStepUpResult(signed, challenge, {}, { operationId: 'op', toolName: 'write' }));
  assert.ok(owner.signInUrl);
  assert.deepEqual(owner.missingScopes, ['b']);
  assert.match(owner.error, /^Notes refused the call: the sign-in lacks the permissions a, b\.$/);

  // A member's agent and a borrowed Connection cannot hand out the owner's sign-in.
  for (const access of [{ memberAgent: true }, { lentTo: 'user_2' }]) {
    const guest = body(scopeStepUpResult(signed, challenge, access, { operationId: 'op' }));
    assert.equal('signInUrl' in guest, false);
    assert.match(guest.nextStep, /^Only the owner of Notes can allow/);
  }
  // A Connection that is off, local, or has a key has no OAuth sign-in to repeat.
  for (const conn of [{ ...signed, enabled: false }, { id: 'local', name: 'Local', transport: 'stdio', command: 'node' }, { id: 'key', name: 'Key', transport: 'http', url: 'https://k.example.test/mcp' }]) {
    const out = body(scopeStepUpResult(conn, { scopes: ['b'] }, {}, {}));
    assert.equal('signInUrl' in out, false, conn.id);
    assert.ok(out.connectionUrl, conn.id);
  }
  // An upstream that names no scope still gets a useful answer.
  const vague = body(scopeStepUpResult(signed, { scopes: [] }, {}, {}));
  assert.deepEqual(vague.requiredScopes, []);
  assert.match(vague.error, /lacks more permissions/);
  assert.equal(scopeStepUpResult(signed, challenge, {}, {}).isError, true);
});
