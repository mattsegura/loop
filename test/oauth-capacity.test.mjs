import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { DeviceAuthServer } from '../lib/device-auth.mjs';
import { McpOAuthServer } from '../lib/mcp-oauth.mjs';

const origin = 'https://loop.example';
const redirectUri = 'http://127.0.0.1:55123/cb';

function makePkce() {
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier, 'ascii').digest('base64url');
  return { verifier, challenge };
}

function tempDir(t) {
  const dir = mkdtempSync(path.join(tmpdir(), 'loop-oauth-capacity-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function register(server, name) {
  return server.registerClient({ client_name: name, redirect_uris: [redirectUri] });
}

function start(server, client, clientIp, pkce, state = 's') {
  return server.startAuthorization(
    new URLSearchParams({
      client_id: client.client_id,
      redirect_uri: redirectUri,
      response_type: 'code',
      code_challenge: pkce.challenge,
      code_challenge_method: 'S256',
      state,
    }),
    origin,
    { clientIp },
  );
}

function cimdResponse(clientId) {
  return {
    ok: true,
    status: 200,
    headers: { get: () => null },
    text: async () => JSON.stringify({
      client_id: clientId,
      client_name: 'Metadata Client',
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: 'none',
    }),
  };
}

test('one address gets 429 after 20 pending authorizations while another address can start', (t) => {
  const server = new McpOAuthServer(tempDir(t));
  const pkce = makePkce();
  const clients = Array.from({ length: 4 }, (_, i) => register(server, `Client ${i}`));

  for (let clientIndex = 0; clientIndex < 2; clientIndex += 1) {
    for (let i = 0; i < 10; i += 1) {
      const started = start(server, clients[clientIndex], '198.51.100.1', pkce, `a${clientIndex}-${i}`);
      assert.ok(started.txId, `pending authorization ${clientIndex * 10 + i + 1} should succeed`);
    }
  }
  assert.equal(server.pending.size, 20);

  const blocked = start(server, clients[2], '198.51.100.1', pkce, 'blocked');
  assert.equal(blocked.status, 429);
  assert.equal(blocked.error, 'temporarily_unavailable');

  const otherAddress = start(server, clients[2], '198.51.100.2', pkce, 'other');
  assert.ok(otherAddress.txId, 'a different address must still be able to start');
});

test('200 pending authorizations from 10 addresses do not block an eleventh address', (t) => {
  const server = new McpOAuthServer(tempDir(t));
  const pkce = makePkce();
  const clients = Array.from({ length: 21 }, (_, i) => register(server, `Client ${i}`));

  for (let address = 0; address < 10; address += 1) {
    for (let i = 0; i < 20; i += 1) {
      const client = clients[address * 2 + Math.floor(i / 10)];
      const started = start(server, client, `198.51.100.${address + 1}`, pkce, `p${address}-${i}`);
      assert.ok(started.txId, `pending authorization ${address * 20 + i + 1} should succeed`);
    }
  }
  assert.equal(server.pending.size, 200);

  const eleventh = start(server, clients[20], '198.51.100.11', pkce, 'eleven');
  assert.ok(eleventh.txId, 'the eleventh address must not be blocked by the other addresses');
});

test('the global pending cap refuses request 2001 from a new address and client', (t) => {
  const server = new McpOAuthServer(tempDir(t));
  const pkce = makePkce();
  const clients = Array.from({ length: 50 }, (_, i) => register(server, `Cap Client ${i}`));
  const addressCount = 100;
  let firstTxId = null;

  // 100 addresses with two clients each: no client or address limit refuses first.
  for (let address = 0; address < addressCount; address += 1) {
    const clientIp = `198.51.100.${address + 1}`;
    for (let i = 0; i < 20; i += 1) {
      const client = clients[i < 10 ? address % clients.length : (address + 1) % clients.length];
      const started = start(server, client, clientIp, pkce, `g${address}-${i}`);
      assert.ok(started.txId, `pending authorization ${address * 20 + i + 1} should succeed`);
      if (!firstTxId) firstTxId = started.txId;
    }
  }
  assert.equal(server.pending.size, 2000);

  const over = start(server, register(server, 'Overflow Client'), '203.0.113.1', pkce, 'over');
  assert.equal(over.status, 429);
  assert.equal(over.error, 'temporarily_unavailable');
  assert.ok(server.pending.has(firstTxId), 'an older pending entry must stay');
});

test('one address cannot block a shared public client id for other addresses', (t) => {
  const server = new McpOAuthServer(tempDir(t));
  const pkce = makePkce();
  const client = register(server, 'Public App');

  for (let i = 0; i < 10; i += 1) {
    const started = start(server, client, '198.51.100.41', pkce, `a${i}`);
    assert.ok(started.txId, `pending authorization ${i + 1} should succeed`);
  }
  const blocked = start(server, client, '198.51.100.41', pkce, 'blocked');
  assert.equal(blocked.status, 429);

  const otherAddress = start(server, client, '198.51.100.42', pkce, 'other');
  assert.ok(otherAddress.txId, 'a second address must still be able to start with the same client');
});

test('one client id has a 500 pending total across all addresses', (t) => {
  const server = new McpOAuthServer(tempDir(t), { maxAuthorizePerClient: 1000 });
  const pkce = makePkce();
  const client = register(server, 'Shared Public App');

  for (let address = 0; address < 50; address += 1) {
    for (let i = 0; i < 10; i += 1) {
      const started = start(server, client, `198.51.100.${address + 1}`, pkce, `t${address}-${i}`);
      assert.ok(started.txId, `pending authorization ${address * 10 + i + 1} should succeed`);
    }
  }
  assert.equal(server.pending.size, 500);

  const blocked = start(server, client, '198.51.100.200', pkce, 'blocked');
  assert.equal(blocked.status, 429);
  assert.equal(blocked.error, 'temporarily_unavailable');
});

test('a definite CIMD metadata failure is not repeated for the same URL within 60 seconds', async (t) => {
  let calls = 0;
  const server = new McpOAuthServer(tempDir(t), {
    cimdFetch: async () => {
      calls += 1;
      return { ok: false, status: 404 };
    },
  });
  const clientId = 'https://metadata.example.com/oauth/client.json';
  const now = Date.now();

  for (let i = 0; i < 5; i += 1) {
    const resolved = await server.resolveClient(clientId, { clientIp: '198.51.100.31', now });
    assert.equal(resolved, null);
  }
  assert.equal(calls, 1, 'the definite failure must be cached for the same URL');
});

test('CIMD metadata fetches are limited to 10 for one address', async (t) => {
  let calls = 0;
  const server = new McpOAuthServer(tempDir(t), {
    cimdFetch: async () => {
      calls += 1;
      throw new Error('metadata unavailable');
    },
  });
  const clientIp = '198.51.100.32';

  for (let i = 0; i < 10; i += 1) {
    const resolved = await server.resolveClient(`https://metadata.example.com/client-${i}.json`, { clientIp });
    assert.equal(resolved, null);
  }
  assert.equal(calls, 10, 'one address must cause at most 10 metadata fetches per window');

  await assert.rejects(
    () => server.resolveClient('https://metadata.example.com/client-10.json', { clientIp }),
    { status: 429, code: 'CIMD_RATE_LIMITED', oauthError: 'temporarily_unavailable' },
  );
  assert.equal(calls, 10, 'the limiter must refuse before the fetch');
});

test('a throttled CIMD metadata fetch gives 429, not invalid_client', async (t) => {
  let calls = 0;
  const server = new McpOAuthServer(tempDir(t), {
    cimdFetch: async () => {
      calls += 1;
      throw new Error('metadata unavailable');
    },
  });
  const clientIp = '198.51.100.51';

  for (let i = 0; i < 10; i += 1) {
    await server.resolveClient(`https://metadata.example.com/warm-${i}.json`, { clientIp });
  }
  assert.equal(calls, 10);

  const pkce = makePkce();
  const result = await server.startAuthorizationWithCimd(
    new URLSearchParams({
      client_id: 'https://metadata.example.com/new-app.json',
      redirect_uri: redirectUri,
      response_type: 'code',
      code_challenge: pkce.challenge,
      code_challenge_method: 'S256',
    }),
    origin,
    { clientIp },
  );
  assert.equal(result.status, 429);
  assert.equal(result.error, 'temporarily_unavailable');
  assert.equal(result.error_description, 'Too many active sign-in requests. Try again shortly.');
});

test('two concurrent metadata fetches for one client id share one fetch', async (t) => {
  let calls = 0;
  const clientId = 'https://metadata.example.com/concurrent.json';
  const server = new McpOAuthServer(tempDir(t), {
    cimdFetch: async (url) => {
      calls += 1;
      await new Promise((resolve) => setTimeout(resolve, 10));
      return cimdResponse(url);
    },
  });

  const [first, second] = await Promise.all([
    server.resolveClient(clientId, { clientIp: '198.51.100.61' }),
    server.resolveClient(clientId, { clientIp: '198.51.100.61' }),
  ]);
  assert.equal(calls, 1, 'both callers must share the fetch in progress');
  assert.equal(first.client_id, clientId);
  assert.equal(second.client_id, clientId);
});

test('a temporary CIMD fetch error is not cached', async (t) => {
  let calls = 0;
  const clientId = 'https://metadata.example.com/flaky.json';
  const server = new McpOAuthServer(tempDir(t), {
    cimdFetch: async (url) => {
      calls += 1;
      if (calls === 1) throw new Error('network down');
      return cimdResponse(url);
    },
  });

  const first = await server.resolveClient(clientId, { clientIp: '198.51.100.71' });
  assert.equal(first, null);
  const second = await server.resolveClient(clientId, { clientIp: '198.51.100.71' });
  assert.equal(second.client_id, clientId);
  assert.equal(calls, 2, 'the next call must try the fetch again');
});

test('the CIMD negative cache holds definite failures only', async (t) => {
  let notFoundCalls = 0;
  let unavailableCalls = 0;
  const server = new McpOAuthServer(tempDir(t), {
    cimdFetch: async (url) => {
      if (url.includes('missing')) {
        notFoundCalls += 1;
        return { ok: false, status: 404 };
      }
      unavailableCalls += 1;
      return { ok: false, status: 503 };
    },
  });
  const missingId = 'https://metadata.example.com/missing.json';
  const busyId = 'https://metadata.example.com/busy.json';
  const now = Date.now();

  assert.equal(await server.resolveClient(missingId, { clientIp: '198.51.100.81', now }), null);
  assert.equal(await server.resolveClient(missingId, { clientIp: '198.51.100.81', now: now + 30_000 }), null);
  assert.equal(notFoundCalls, 1, 'a 404 must be cached for 60 seconds');

  assert.equal(await server.resolveClient(busyId, { clientIp: '198.51.100.81', now }), null);
  assert.equal(await server.resolveClient(busyId, { clientIp: '198.51.100.81', now }), null);
  assert.equal(unavailableCalls, 2, 'a 503 must not be cached');
});

test('DeviceAuthServer accepts 201 pending starts from 11 addresses', () => {
  const server = new DeviceAuthServer({ minPollSpacingMs: 0 });

  for (let i = 0; i < 201; i += 1) {
    const started = server.startDeviceAuth(
      { client_name: `Bulk ${i}` },
      origin,
      { clientIp: `198.51.100.${100 + (i % 11)}` },
    );
    assert.ok(started.device_code, `device start ${i + 1} should succeed`);
  }
  assert.equal(server.byDeviceCode.size, 201);
});
