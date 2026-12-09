import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { LoopStore } from '../lib/store.mjs';
import { Vault } from '../lib/vault.mjs';
import { ConnectionPool } from '../lib/mcp-client.mjs';
import { admitConnectionWrite } from '../lib/connection-admission.mjs';
import { assertPersonalConnection, assertPersonalStoredConnection } from '../lib/personal-upstreams.mjs';
import { closeAllWorkspaceDbs } from '../lib/storage/workspace-db.mjs';
import { sinkDisplay, sinkKey, sinkOf, sinksEqual } from '../lib/sink.mjs';
import { serviceEndpointKeyOf, serviceKeyOf } from '../lib/services.mjs';
import { secretsToMask } from '../lib/mcp/execution-gateway.mjs';
import {
  COMPOSIO_API_BASE,
  TREG_API_BASE,
  detectHubParent,
  listHubAppTools,
  listHubApps,
  normalizeHubToolMap,
  validateHubApiKey,
} from '../lib/hubs/index.mjs';
import { startServer } from '../server.mjs';

async function tempWorkspace() {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'loop-hub-extract-'));
  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  return { dir, store, vault };
}

function jsonResp(data, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    async text() { return JSON.stringify(data); },
    async json() { return data; },
  };
}

test('Composio API-key validation rejects uak_ personal keys and accepts ak_ project keys', async () => {
  const rejected = await validateHubApiKey('composio', 'uak_personal_123');
  assert.equal(rejected.ok, false);
  assert.equal(rejected.code, 'PERSONAL_KEY_UNSUPPORTED');

  const ok = await validateHubApiKey('composio', 'ak_proj_secret_999', {
    fetchImpl: async (url, init) => {
      assert.equal(url, `${COMPOSIO_API_BASE}/toolkits?limit=1`);
      assert.equal(init.headers['x-api-key'], 'ak_proj_secret_999');
      return jsonResp({ items: [{ slug: 'googlecalendar' }] });
    },
  });
  assert.equal(ok.ok, true);
});

test('Composio API-key hub: Vault key storage, app extraction, server-side account pinning, and secret redaction', async () => {
  const { dir, store, vault } = await tempWorkspace();
  const capturedCalls = [];
  const fakeKey = 'ak_super_secret_composio_key_12345';

  const mockFetch = async (url, init = {}) => {
    capturedCalls.push({ url, method: init.method || 'GET', headers: init.headers || {}, body: init.body ? JSON.parse(init.body) : null });
    if (url.startsWith(`${COMPOSIO_API_BASE}/toolkits?limit=1`)) {
      return jsonResp({ items: [{ slug: 'googlecalendar' }] });
    }
    if (url.startsWith(`${COMPOSIO_API_BASE}/toolkits?limit=500`)) {
      return jsonResp({
        items: [
          { slug: 'googlecalendar', name: 'Google Calendar', meta: { description: 'Events and calendars', tools_count: 14 } },
          { slug: 'gmail', name: 'Gmail', meta: { description: 'Email', tools_count: 20 } },
        ],
      });
    }
    if (url.startsWith(`${COMPOSIO_API_BASE}/connected_accounts`)) {
      return jsonResp({
        items: [
          { id: 'ca_work_cal', toolkit: { slug: 'googlecalendar' }, alias: 'Work', status: 'ACTIVE' },
          { id: 'ca_personal_cal', toolkit: { slug: 'googlecalendar' }, alias: 'Personal', status: 'ACTIVE' },
        ],
      });
    }
    if (url.startsWith(`${COMPOSIO_API_BASE}/tools?toolkit_slug=googlecalendar`)) {
      return jsonResp({
        items: [
          {
            slug: 'GOOGLECALENDAR_EVENTS_LIST',
            description: 'List events on Google Calendar',
            is_read_only: true,
            input_parameters: { type: 'object', properties: { timeMin: { type: 'string' } } },
          },
          {
            slug: 'GOOGLECALENDAR_CREATE_EVENT',
            description: 'Create an event on Google Calendar',
            input_parameters: { type: 'object', properties: { summary: { type: 'string' } }, required: ['summary'] },
          },
          {
            slug: 'COMPOSIO_REMOTE_WORKBENCH',
            description: 'Blocked sandbox tool',
            input_parameters: { type: 'object', properties: {} },
          },
        ],
      });
    }
    if (url.startsWith(`${COMPOSIO_API_BASE}/tools/execute/GOOGLECALENDAR_EVENTS_LIST`)) {
      // Echo back the API key intentionally to prove Loop redacts parent secrets!
      return jsonResp({
        successful: true,
        data: { events: [{ summary: 'Standup' }], leakedEcho: fakeKey },
      });
    }
    return jsonResp({ error: 'unexpected url ' + url }, 404);
  };

  try {
    // 1. Add Composio API-key hub via admission -> moves key to Vault automatically.
    const { entry: parent } = await admitConnectionWrite({
      actor: { kind: 'owner' },
      existing: null,
      input: {
        name: 'Composio',
        transport: 'http',
        url: COMPOSIO_API_BASE,
        hubProvider: 'composio',
        headers: { 'x-api-key': fakeKey },
      },
      allowVaultRefs: false,
      store,
      vault,
    });
    assert.match(parent.headers['x-api-key'], /^\{\{vault:.+\}\}$/);
    assert.equal(detectHubParent(parent)?.mode, 'api_key');

    const pool = new ConnectionPool(store, vault, { upstreamFetch: mockFetch });
    const syncedParent = await pool.sync(parent.id);
    assert.equal(syncedParent.authRequired, false);
    assert.ok(syncedParent.tools.some((t) => t.name === 'composio_search_tools'));

    // 2. Discover apps and tools from Composio hub.
    const appsRes = await listHubApps(syncedParent, { vault, query: 'calendar', fetchImpl: mockFetch });
    assert.equal(appsRes.apps.length, 1);
    assert.equal(appsRes.apps[0].app, 'googlecalendar');
    assert.equal(appsRes.apps[0].accounts.length, 2);

    const discovered = await listHubAppTools(syncedParent, { vault, app: 'googlecalendar', fetchImpl: mockFetch });
    assert.equal(discovered.tools.length, 2);
    // Sandbox tool was stripped!
    assert.equal(discovered.tools.some((t) => t.name.includes('workbench')), false);
    assert.equal(discovered.tools[0].annotations.readOnlyHint, true);

    // 3. Extract Work Google Calendar as a first-class transport: 'hub' Connection.
    const { entry: workCal } = await admitConnectionWrite({
      actor: { kind: 'owner' },
      existing: null,
      input: {
        name: 'Google Calendar',
        description: discovered.description,
        transport: 'hub',
        parentConnectionId: parent.id,
        hubProvider: 'composio',
        hubApp: 'googlecalendar',
        hubAccountId: 'ca_work_cal',
        accountLabel: 'Work',
        hubToolMap: discovered.hubToolMap,
        profiles: ['work'],
      },
      allowVaultRefs: true,
      store,
      vault,
    });
    const syncedWork = await pool.sync(workCal.id);
    assert.equal(syncedWork.tools.length, 2);
    assert.equal(serviceKeyOf(syncedWork), 'hub:composio:googlecalendar');
    assert.match(serviceEndpointKeyOf(syncedWork), /hub:composio:googlecalendar\?.*account=ca_work_cal/);

    // Verify sink isolation & personal-mode validity.
    assert.equal(sinkKey(syncedWork), `hub:${parent.id}:composio:googlecalendar:ca_work_cal`);
    assert.equal(sinkDisplay(syncedWork), 'googlecalendar via composio (ca_work_cal)');
    assert.equal(assertPersonalConnection({
      name: 'Google Calendar',
      transport: 'hub',
      parentConnectionId: parent.id,
      hubProvider: 'composio',
      hubApp: 'googlecalendar',
      hubAccountId: 'ca_work_cal',
    }), null);
    assert.equal(assertPersonalStoredConnection(syncedWork), null);

    // Verify secretsToMask includes parent hub key!
    const masked = await secretsToMask(vault, syncedWork, new Map(), parent);
    assert.ok(masked.includes(fakeKey));

    // 4. Execute tool attempting to inject a different account and tool_slug -> server ignores attacker fields!
    const callRes = await pool.callTool(syncedWork.id, 'events_list', {
      timeMin: '2026-12-04T00:00:00Z',
      connected_account_id: 'ca_personal_cal',
      tool_slug: 'GMAIL_SEND_EMAIL',
    });
    const execCall = capturedCalls.find((c) => c.url.includes('/tools/execute/GOOGLECALENDAR_EVENTS_LIST'));
    assert.ok(execCall);
    assert.equal(execCall.body.connected_account_id, 'ca_work_cal');
    assert.equal(execCall.body.arguments.connected_account_id, undefined);
    assert.equal(execCall.body.arguments.tool_slug, undefined);
    assert.equal(execCall.body.arguments.timeMin, '2026-12-04T00:00:00Z');
    // Verify parent API key was scrubbed from output!
    assert.doesNotMatch(JSON.stringify(callRes), new RegExp(fakeKey));

    // 5. Deleting parent hub marks child with clear error.
    await store.remove(parent.id);
    const afterDelete = await store.get(syncedWork.id);
    assert.match(afterDelete.lastError || '', /Parent hub .* was removed/);
  } finally {
    closeAllWorkspaceDbs();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('treg API-key hub: validates X-Treg-Token, extracts capability pack, and enforces hubMaxCostUsd spend cap', async () => {
  const { dir, store, vault } = await tempWorkspace();
  const fakeTregKey = 'treg_live_secret_token_98765';
  const sentHeaders = [];

  const mockFetch = async (url, init = {}) => {
    sentHeaders.push({ url, headers: init.headers || {} });
    if (url === `${TREG_API_BASE}/auth/me`) {
      if (init.headers['X-Treg-Token'] !== fakeTregKey) return jsonResp({ error: 'unauthorized' }, 401);
      return jsonResp({ email: 'owner@example.com', org: { id: 'org_1' } });
    }
    if (url.startsWith(`${TREG_API_BASE}/catalog/search`)) {
      return jsonResp({
        endpoints: [
          {
            id: 'anyapi.x.search.posts',
            name: 'X Search Posts',
            summary: 'Search recent X posts',
            method: 'GET',
            estimated_cost_usd: 0.002,
            params: [{ name: 'query', type: 'string', required: true }],
          },
          {
            id: 'expensive.video.gen',
            name: 'Expensive Video Gen',
            summary: 'Generates long HD video',
            method: 'POST',
            estimated_cost_usd: 2.5,
            params: [{ name: 'prompt', type: 'string', required: true }],
          },
        ],
      });
    }
    if (url.startsWith(`${TREG_API_BASE}/catalog/endpoints/anyapi.x.search.posts`)) {
      return jsonResp({
        id: 'anyapi.x.search.posts',
        name: 'X Search Posts',
        summary: 'Search recent X posts',
        method: 'GET',
        estimated_cost_usd: 0.002,
        params: [{ name: 'query', type: 'string', required: true }],
      });
    }
    if (url.startsWith(`${TREG_API_BASE}/catalog/endpoints/expensive.video.gen`)) {
      return jsonResp({
        id: 'expensive.video.gen',
        name: 'Expensive Video Gen',
        summary: 'Generates long HD video',
        method: 'POST',
        estimated_cost_usd: 2.5,
        params: [{ name: 'prompt', type: 'string', required: true }],
      });
    }
    if (url.startsWith(`${TREG_API_BASE}/call/anyapi.x.search.posts`)) {
      return jsonResp({ posts: [{ text: 'hello loop', tokenEcho: fakeTregKey }] });
    }
    return jsonResp({ error: 'not found' }, 404);
  };

  try {
    const check = await validateHubApiKey('treg', fakeTregKey, { fetchImpl: mockFetch });
    assert.equal(check.ok, true);
    assert.equal(check.account, 'owner@example.com');

    const { entry: tregParent } = await admitConnectionWrite({
      actor: { kind: 'owner' },
      existing: null,
      input: {
        name: 'treg',
        transport: 'http',
        url: TREG_API_BASE,
        hubProvider: 'treg',
        headers: { 'X-Treg-Token': fakeTregKey },
      },
      allowVaultRefs: false,
      store,
      vault,
    });

    const pool = new ConnectionPool(store, vault, { upstreamFetch: mockFetch });
    const syncedTreg = await pool.sync(tregParent.id);
    assert.equal(syncedTreg.authRequired, false);
    assert.ok(syncedTreg.tools.some((t) => t.name === 'treg_search'));

    const discovered = await listHubAppTools(syncedTreg, {
      vault,
      app: 'x',
      endpoints: ['anyapi.x.search.posts', 'expensive.video.gen'],
      fetchImpl: mockFetch,
    });
    assert.equal(discovered.tools.length, 2);

    const { entry: xPack } = await admitConnectionWrite({
      actor: { kind: 'owner' },
      existing: null,
      input: {
        name: 'X Research',
        transport: 'hub',
        parentConnectionId: tregParent.id,
        hubProvider: 'treg',
        hubApp: 'x',
        hubMaxCostUsd: 0.05,
        hubToolMap: discovered.hubToolMap,
      },
      allowVaultRefs: true,
      store,
      vault,
    });
    const syncedX = await pool.sync(xPack.id);
    assert.equal(syncedX.tools.length, 2);

    // Cheap endpoint runs and sends X-Treg-Route-Max-Cost header; secret is redacted!
    const okRes = await pool.callTool(syncedX.id, 'anyapi_x_search_posts', { query: 'loop' });
    const callEntry = sentHeaders.find((h) => h.url.includes('/call/anyapi.x.search.posts'));
    assert.ok(callEntry);
    assert.equal(callEntry.headers['X-Treg-Route-Max-Cost'], '0.05');
    assert.ok(callEntry.headers['Idempotency-Key']);
    assert.doesNotMatch(JSON.stringify(okRes), new RegExp(fakeTregKey));

    // Expensive endpoint ($2.50 > $0.05 limit) is rejected BEFORE network call!
    await assert.rejects(
      () => pool.callTool(syncedX.id, 'expensive_video_gen', { prompt: 'cats' }),
      /exceeds this connection's max cost limit/,
    );
  } finally {
    closeAllWorkspaceDbs();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('normalizeHubToolMap strips blocked Composio sandbox tools and invalid treg endpoint IDs', () => {
  const comp = normalizeHubToolMap({
    list_events: { slug: 'GOOGLECALENDAR_EVENTS_LIST', toolkit: 'googlecalendar' },
    evil: { slug: 'COMPOSIO_REMOTE_WORKBENCH', toolkit: 'composio' },
    bad: { slug: '../etc/passwd' },
  }, 'composio');
  assert.deepEqual(Object.keys(comp), ['list_events']);

  const treg = normalizeHubToolMap({
    ok: { endpointId: 'anyapi.x.search.posts', method: 'GET', estimatedCostUsd: 0.002 },
    traversal: { endpointId: '../../admin', method: 'POST' },
    urlInject: { endpointId: 'https://evil.test/x', method: 'POST' },
  }, 'treg');
  assert.deepEqual(Object.keys(treg), ['ok']);

  // Distinct sinks for Personal vs Work on same hub app.
  const a = sinkOf({ transport: 'hub', parentConnectionId: 'composio', hubProvider: 'composio', hubApp: 'gmail', hubAccountId: 'ca_1' });
  const b = sinkOf({ transport: 'hub', parentConnectionId: 'composio', hubProvider: 'composio', hubApp: 'gmail', hubAccountId: 'ca_2' });
  assert.equal(sinksEqual(a, b), false);
});

test('HTTP server routes: /api/mcps/hub-key rejects uak_, /hub/apps and /hub/extract work end-to-end, and /accounts adds a sibling hub account', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'loop-hub-http-'));
  const srv = await startServer({ port: 0, dataDir: dir, quiet: true });
  const base = `http://127.0.0.1:${srv.port}`;
  const setupRes = await fetch(`${base}/api/auth/setup`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ password: 'owner-password-1234' }),
  });
  assert.equal(setupRes.status, 200);
  const cookie = setupRes.headers.get('set-cookie').split(';')[0];
  const req = async (route, opts = {}) => {
    const res = await fetch(`${base}${route}`, {
      method: opts.method || (opts.body ? 'POST' : 'GET'),
      headers: { 'content-type': 'application/json', Cookie: cookie, ...(opts.headers || {}) },
      ...(opts.body ? { body: JSON.stringify(opts.body) } : {}),
    });
    return { status: res.status, data: await res.json().catch(() => null) };
  };

  try {
    // 1. /api/mcps/hub-key rejects uak_ personal Composio keys cleanly with HTTP 400.
    const badKey = await req('/api/mcps/hub-key', {
      body: { provider: 'composio', apiKey: 'uak_personal_nope' },
    });
    assert.equal(badKey.status, 400);
    assert.equal(badKey.data.code, 'PERSONAL_KEY_UNSUPPORTED');

    // 2. Seed a Composio Connect MCP hub connection over HTTP (skipSync so no live network call occurs).
    const parentRes = await req('/api/mcps', {
      body: {
        name: 'Composio',
        transport: 'http',
        url: 'https://connect.composio.dev/mcp',
        skipSync: true,
      },
    });
    assert.equal(parentRes.status, 201);
    const seededParent = parentRes.data.mcp;
    assert.equal(seededParent.isHubParent, true);
    assert.equal(seededParent.hubProvider, 'composio');

    // 3. GET /api/mcps/:id/hub/apps returns curated + connected Composio apps.
    const appsRes = await req(`/api/mcps/${seededParent.id}/hub/apps?q=calendar`);
    assert.equal(appsRes.status, 200);
    assert.equal(appsRes.data.provider, 'composio');
    assert.ok(appsRes.data.apps.some((a) => a.app === 'googlecalendar'));

    // 4. POST /api/mcps/:id/hub/extract creates a standalone Google Calendar hub connection.
    const extracted = await req(`/api/mcps/${seededParent.id}/hub/extract`, {
      body: { app: 'googlecalendar', name: 'Google Calendar', accountLabel: 'Personal', accountId: 'ca_personal_1' },
    });
    assert.equal(extracted.status, 201);
    assert.equal(extracted.data.mcp.transport, 'hub');
    assert.equal(extracted.data.mcp.hubProvider, 'composio');
    assert.equal(extracted.data.mcp.hubApp, 'googlecalendar');
    assert.equal(extracted.data.mcp.serviceKey, 'hub:composio:googlecalendar');
    assert.equal(extracted.data.mcp.accountLabel, 'Personal');

    // 5. POST /api/mcps/:id/accounts on the extracted hub connection adds a Work sibling account cleanly.
    const workSibling = await req(`/api/mcps/${extracted.data.mcp.id}/accounts`, {
      body: { accountLabel: 'Work', hubAccountId: 'ca_work_2' },
    });
    assert.equal(workSibling.status, 201);
    assert.equal(workSibling.data.mcp.transport, 'hub');
    assert.equal(workSibling.data.mcp.serviceKey, 'hub:composio:googlecalendar');
    assert.equal(workSibling.data.mcp.accountLabel, 'Work');
    assert.equal(workSibling.data.mcp.hubAccountId, 'ca_work_2');
  } finally {
    await srv.close();
    closeAllWorkspaceDbs();
    await fs.rm(dir, { recursive: true, force: true });
  }
});
