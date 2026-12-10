// Privacy, security, batching, and first-party proxy tests for PostHog analytics (docs/observability.md).
// Verifies that local/test installs send zero telemetry, secrets/PII/payloads never leave Loop,
// and /ph/* enforces strict path, method, header, gzip, and self-loop boundaries.
import assert from 'node:assert/strict';
import { HAS_CLOUD_EXTENSION } from '../lib/cloud.mjs';
import { Readable } from 'node:stream';
import { gzipSync } from 'node:zlib';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  POSTHOG_PROPERTIES,
  PosthogClient,
  classifyErrorCode,
  classifyRouteGroup,
  classifySyncError,
  deriveAnalyticsId,
  deriveGroupId,
  loadOrCreateLocalAnalyticsKey,
  posthogConfigFromEnv,
  sanitizeProperties,
  sanitizeToolName,
} from '../lib/posthog.mjs';
import { createPosthogProxyHandler } from '../lib/app/posthog-proxy.mjs';
import { servePublic } from '../lib/app/static-files.mjs';
import { isVaultLocation, sanitizeHash, sanitizePath, sanitizeUrl } from '../public/analytics.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const SECRET_VAULT = 'VAULT-SECRET-8a3f9c';
const SECRET_ARG = 'MCP-ARG-SECRET-11b4e2';
const SECRET_RESULT = 'MCP-RESULT-SECRET-99d0a1';
const SECRET_EMAIL = 'alice.secret@example.test';
const SECRET_QUERY = 'private quarterly salary query';
const SECRET_TOKEN = 'loop_rt_supersecret1234567890';
const CUSTOM_TOOL = 'crm_internal__delete_customer_secret';
const RAW_WORKSPACE_ID = 'a'.repeat(64);

function createSink({ status = 200, fail = false } = {}) {
  const requests = [];
  const fetchImpl = async (url, init) => {
    const raw = typeof init.body === 'string' ? init.body : Buffer.from(init.body || '').toString('utf8');
    requests.push({ url, method: init.method, headers: init.headers, raw, body: JSON.parse(raw) });
    if (fail) throw new Error(`connect ECONNREFUSED ${SECRET_VAULT}`);
    return {
      ok: status >= 200 && status < 300,
      status,
      arrayBuffer: async () => new ArrayBuffer(0),
    };
  };
  const events = () => requests.flatMap((r) => r.body.batch || []);
  return { requests, fetchImpl, events };
}

function clientWith(sink, config = {}, extra = {}) {
  return new PosthogClient(
    {
      enabled: true,
      apiKey: 'phc_test_key_12345',
      host: 'https://posthog.example.test',
      assetsHost: 'https://posthog-assets.example.test',
      idSalt: 'unit-test-salt',
      browserEnabled: true,
      ...config,
    },
    {
      fetchImpl: sink.fetchImpl,
      flushMs: 60_000,
      rollupFlushMs: 60_000,
      version: '1.2.3',
      release: 'v1.2.3',
      serviceRole: 'loop-gateway',
      flyRegion: 'iad',
      ...extra,
    },
  );
}

function makeMockReq({ method = 'GET', headers = {}, body = null } = {}) {
  const chunks = body === null ? [] : [Buffer.isBuffer(body) ? body : Buffer.from(body)];
  const stream = Readable.from(chunks);
  stream.method = method;
  stream.headers = headers;
  return stream;
}

function makeMockRes() {
  const headers = {};
  let status = 200;
  const chunks = [];
  return {
    setHeader(name, value) { headers[String(name).toLowerCase()] = value; },
    getHeader(name) { return headers[String(name).toLowerCase()]; },
    writeHead(code, extra = {}) {
      status = code;
      for (const [k, v] of Object.entries(extra)) headers[String(k).toLowerCase()] = v;
    },
    end(chunk) {
      if (chunk !== undefined && chunk !== '') {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
      }
    },
    get status() { return status; },
    get headers() { return headers; },
    get body() { return Buffer.concat(chunks); },
    get text() { return Buffer.concat(chunks).toString('utf8'); },
  };
}

/* ---------------- configuration & opt-in gating ---------------- */

test('posthog: supports both hosted and local when configured, stays off in tests and on DO_NOT_TRACK', async () => {
  const baseKeys = {
    LOOP_POSTHOG_KEY: 'phc_test_key',
    LOOP_POSTHOG_HOST: 'https://us.i.posthog.com',
  };

  // Off in test runtime unless allowInTests is set.
  assert.equal(
    posthogConfigFromEnv({ ...baseKeys, LOOP_PUBLIC_ORIGIN: 'https://useloop.sh' }, { hosted: true }).enabled,
    false,
  );
  // On for local non-hosted mode when configured (hosted: false).
  const localCfg = posthogConfigFromEnv(baseKeys, { hosted: false, allowInTests: true });
  assert.equal(localCfg.enabled, true);
  assert.equal(localCfg.hosted, false);
  assert.equal(localCfg.host, 'https://us.i.posthog.com');
  assert.equal(localCfg.assetsHost, 'https://us-assets.i.posthog.com');

  // On for hosted deployment (hosted: true).
  const usCloud = posthogConfigFromEnv(
    { ...baseKeys, LOOP_PUBLIC_ORIGIN: 'https://useloop.sh', LOOP_POSTHOG_ID_SALT: 'salt-1' },
    { hosted: true, allowInTests: true },
  );
  assert.equal(usCloud.enabled, true);
  assert.equal(usCloud.hosted, true);
  assert.equal(usCloud.host, 'https://us.i.posthog.com');
  assert.equal(usCloud.assetsHost, 'https://us-assets.i.posthog.com');
  assert.equal(usCloud.browserEnabled, true);
  assert.equal(usCloud.idSalt, 'salt-1');

  // EU cloud derives eu-assets host; self-hosted keeps single host.
  const euCloud = posthogConfigFromEnv(
    { LOOP_POSTHOG_KEY: 'phc_eu', LOOP_POSTHOG_HOST: 'https://eu.i.posthog.com/' },
    { hosted: true, allowInTests: true },
  );
  assert.equal(euCloud.assetsHost, 'https://eu-assets.i.posthog.com');

  const selfHosted = posthogConfigFromEnv(
    { LOOP_POSTHOG_KEY: 'phc_self', LOOP_POSTHOG_HOST: 'https://analytics.mybox.example/' },
    { hosted: false, allowInTests: true },
  );
  assert.equal(selfHosted.host, 'https://analytics.mybox.example');
  assert.equal(selfHosted.assetsHost, 'https://analytics.mybox.example');

  // Browser disable and kill switches (LOOP_POSTHOG_DISABLED, DO_NOT_TRACK).
  const serverOnly = posthogConfigFromEnv(
    { ...baseKeys, LOOP_POSTHOG_BROWSER_DISABLED: 'true' },
    { hosted: false, allowInTests: true },
  );
  assert.equal(serverOnly.enabled, true);
  assert.equal(serverOnly.browserEnabled, false);

  assert.equal(
    posthogConfigFromEnv({ ...baseKeys, LOOP_POSTHOG_DISABLED: 'true' }, { hosted: true, allowInTests: true }).enabled,
    false,
  );
  assert.equal(
    posthogConfigFromEnv({ ...baseKeys, DO_NOT_TRACK: '1' }, { hosted: false, allowInTests: true }).enabled,
    false,
  );

  // Invalid URLs and embedded credentials fail closed without throwing.
  assert.equal(
    posthogConfigFromEnv({ LOOP_POSTHOG_KEY: 'phc_x', LOOP_POSTHOG_HOST: 'file:///etc/passwd' }, { hosted: true, allowInTests: true }).enabled,
    false,
  );
  assert.equal(
    posthogConfigFromEnv({ LOOP_POSTHOG_KEY: 'phc_x', LOOP_POSTHOG_HOST: 'https://user:pass@posthog.example.test' }, { hosted: true, allowInTests: true }).enabled,
    false,
  );

  // Local install key persists across calls inside dataDir.
  const dir = await mkdtemp(path.join(tmpdir(), 'loop-ph-local-'));
  try {
    const k1 = loadOrCreateLocalAnalyticsKey(dir);
    const k2 = loadOrCreateLocalAnalyticsKey(dir);
    assert.match(k1, /^[0-9a-f]{64}$/);
    assert.equal(k1, k2);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

/* ---------------- identity hashing & strict allowlist ---------------- */

test('posthog: deriveAnalyticsId and deriveGroupId are deterministic one-way hashes', () => {
  const idA1 = deriveAnalyticsId(RAW_WORKSPACE_ID, 'salt-a');
  const idA2 = deriveAnalyticsId(RAW_WORKSPACE_ID, 'salt-a');
  const idB = deriveAnalyticsId(RAW_WORKSPACE_ID, 'salt-b');
  assert.equal(idA1, idA2);
  assert.notEqual(idA1, idB);
  assert.match(idA1, /^ws_[0-9a-f]{32}$/);
  assert.ok(!idA1.includes(RAW_WORKSPACE_ID.slice(0, 12)));
  assert.equal(deriveAnalyticsId('local', 'salt-a'), 'ws_local');
  assert.equal(deriveAnalyticsId('', 'salt-a'), 'ws_local');

  const gWs = deriveGroupId('workspace', RAW_WORKSPACE_ID, 'salt-a');
  const gTeam = deriveGroupId('team', 'team_123', 'salt-a');
  assert.match(gWs, /^workspace_[0-9a-f]{32}$/);
  assert.match(gTeam, /^team_[0-9a-f]{32}$/);
  assert.notEqual(gWs.slice(10), idA1.slice(3));
});

test('posthog: strict allowlist keeps sanitized third-party tool names while dropping raw errors and secrets', async () => {
  const sink = createSink();
  const ph = clientWith(sink, { hosted: true });

  ph.capture('mcp_upstream_tool_error', {
    workspaceId: RAW_WORKSPACE_ID,
    teamId: 'team_alpha',
    props: {
      upstream_tool: CUSTOM_TOOL,
      tool_name: 'delete_customer_secret',
      connection_id: 'crm_internal',
      transport: 'http',
      error_code: classifyErrorCode(new Error(`Boom: ${SECRET_VAULT}`)),
      duration_ms: 42.12345,
      ok: 'wrong-type',
      // Disallowed keys carrying secrets and PII:
      vault_value: SECRET_VAULT,
      arguments: SECRET_ARG,
      result: SECRET_RESULT,
      email: SECRET_EMAIL,
      query: SECRET_QUERY,
      token: SECRET_TOKEN,
      message: `Error ${SECRET_VAULT}`,
    },
  });

  ph.capture('mcp_search_executed', {
    workspaceId: RAW_WORKSPACE_ID,
    props: {
      tool_name: 'loop__search',
      query_len_bucket: '16-50',
      result_count: 4,
      zero_results: false,
    },
  });

  ph.capture('distribution_asset_fetched', {
    props: { asset: 'install.sh', ua_family: 'curl' },
  });

  await ph.flush();
  assert.equal(sink.requests.length, 1);
  assert.equal(sink.requests[0].url, 'https://posthog.example.test/batch/');
  assert.equal(sink.requests[0].body.api_key, 'phc_test_key_12345');

  const [ev1, ev2, ev3] = sink.events();
  assert.equal(ev1.distinct_id, deriveAnalyticsId(RAW_WORKSPACE_ID, 'unit-test-salt'));
  assert.equal(ev1.properties.upstream_tool, CUSTOM_TOOL, 'sanitized third-party tool identifier is allowed');
  assert.equal(ev1.properties.tool_name, 'delete_customer_secret');
  assert.equal(ev1.properties.connection_id, 'crm_internal');
  assert.equal(ev1.properties.hosted, true);
  assert.equal(ev1.properties.transport, 'http');
  assert.equal(ev1.properties.error_code, 'UNKNOWN_ERROR', 'raw err.message must never become error_code');
  assert.equal(ev1.properties.duration_ms, 42.123);
  assert.equal(ev1.properties.ok, undefined, 'wrong primitive type must be dropped');
  assert.equal(ev1.properties.$ip, null);
  assert.equal(ev1.properties.loop_version, '1.2.3');
  assert.equal(ev1.properties.loop_release, 'v1.2.3');
  assert.equal(ev1.properties.fly_region, 'iad');
  assert.deepEqual(ev1.properties.$groups, {
    workspace: deriveGroupId('workspace', RAW_WORKSPACE_ID, 'unit-test-salt'),
    team: deriveGroupId('team', 'team_alpha', 'unit-test-salt'),
  });

  assert.equal(ev2.properties.tool_name, 'loop__search', 'built-in Loop tool names are permitted');
  assert.equal(ev3.properties.$process_person_profile, false, 'anonymous events disable person profile creation');

  const rawWire = sink.requests.map((r) => r.raw).join('\n');
  for (const sentinel of [SECRET_VAULT, SECRET_ARG, SECRET_RESULT, SECRET_EMAIL, SECRET_QUERY, SECRET_TOKEN, RAW_WORKSPACE_ID]) {
    assert.ok(!rawWire.includes(sentinel), `wire payload must never contain ${sentinel}`);
  }

  // Unsafe values in tool_name (URLs, emails, bearer/loop tokens, spaces) are rejected.
  assert.equal(sanitizeToolName('composio__GMAIL_SEND_EMAIL'), 'composio__GMAIL_SEND_EMAIL');
  assert.equal(sanitizeToolName('https://secret.example/tool'), '');
  assert.equal(sanitizeToolName(SECRET_EMAIL), '');
  assert.equal(sanitizeToolName(SECRET_TOKEN), '');
  assert.equal(sanitizeToolName('Bearer abc123'), '');

  // The allowlist schema itself must never declare keys for secrets, payloads, emails, or queries.
  const propKeys = Object.keys(POSTHOG_PROPERTIES).join(' ');
  assert.doesNotMatch(propKeys, /\b(?:secret|password|pin|cookie|authorization|email|phone|arguments|result|content|body|query|message|transcript)\b/i);
  assert.deepEqual(sanitizeProperties({ slug: '../bad/slug', tool_name: SECRET_EMAIL }), {});
});

/* ---------------- dedupe, throttle, rollup, groupIdentify, shutdown ---------------- */

test('posthog: captureOncePerDay, captureThrottled, recordRollup, groupIdentify, and failure resilience', async () => {
  let now = Date.UTC(2026, 11, 8, 10, 0, 0);
  const sink = createSink();
  const ph = clientWith(sink, {}, { now: () => now });

  assert.equal(ph.captureOncePerDay('agent:1', 'mcp_agent_active_daily', { workspaceId: RAW_WORKSPACE_ID }), true);
  assert.equal(ph.captureOncePerDay('agent:1', 'mcp_agent_active_daily', { workspaceId: RAW_WORKSPACE_ID }), false);
  now += 24 * 60 * 60 * 1000;
  assert.equal(ph.captureOncePerDay('agent:1', 'mcp_agent_active_daily', { workspaceId: RAW_WORKSPACE_ID }), true);

  assert.equal(ph.captureThrottled('paywall:ws1', 60_000, 'paywall_blocked', { workspaceId: RAW_WORKSPACE_ID }), true);
  assert.equal(ph.captureThrottled('paywall:ws1', 60_000, 'paywall_blocked', { workspaceId: RAW_WORKSPACE_ID }), false);
  now += 61_000;
  assert.equal(ph.captureThrottled('paywall:ws1', 60_000, 'paywall_blocked', { workspaceId: RAW_WORKSPACE_ID }), true);

  ph.recordRollup('mcp:ws1:http', 'mcp_usage_rollup', { workspaceId: RAW_WORKSPACE_ID, props: { transport: 'http' } }, {
    call_count: 1,
    error_count: 0,
    total_latency_ms: 120,
    max_latency_ms: 120,
  });
  ph.recordRollup('mcp:ws1:http', 'mcp_usage_rollup', { workspaceId: RAW_WORKSPACE_ID, props: { transport: 'http' } }, {
    call_count: 2,
    error_count: 1,
    total_latency_ms: 80,
    max_latency_ms: 250,
  });

  assert.equal(ph.groupIdentify('workspace', RAW_WORKSPACE_ID, { plan_id: 'connect', seats: 3, secret: SECRET_VAULT }), true);

  await ph.shutdown();
  assert.equal(ph.capture('after_shutdown', { workspaceId: RAW_WORKSPACE_ID }), false);

  const sent = sink.events();
  const rollup = sent.find((e) => e.event === 'mcp_usage_rollup');
  assert.ok(rollup, 'shutdown must drain pending rollups');
  assert.equal(rollup.properties.call_count, 3);
  assert.equal(rollup.properties.error_count, 1);
  assert.equal(rollup.properties.total_latency_ms, 200);
  assert.equal(rollup.properties.max_latency_ms, 250);

  const grp = sent.find((e) => e.event === '$groupidentify');
  assert.ok(grp);
  assert.equal(grp.properties.$group_type, 'workspace');
  assert.deepEqual(grp.properties.$group_set, { plan_id: 'connect', seats: 3 });

  // Upstream failure drops only the batch and logs no secret text.
  const errors = [];
  const broken = clientWith(createSink({ fail: true }), {}, { onError: (m) => errors.push(m) });
  broken.capture('workspace_created', { workspaceId: RAW_WORKSPACE_ID });
  await broken.flush();
  assert.equal(broken.stats.failedBatches, 1);
  assert.equal(broken.stats.dropped, 1);
  assert.equal(errors.length, 1);
  assert.ok(!errors[0].includes(SECRET_VAULT));
});

/* ---------------- /ph/* first-party proxy boundaries ---------------- */

test('posthog proxy: allowlists capture and static assets, strips auth/cookies, preserves gzip, blocks admin paths and loops', async () => {
  const upstreamCalls = [];
  const gzPayload = gzipSync(Buffer.from(JSON.stringify({ event: '$pageview' })));
  const fetchImpl = async (url, init) => {
    upstreamCalls.push({ url, method: init.method, headers: init.headers, body: init.body, redirect: init.redirect });
    if (url.includes('/static/array.js')) {
      return {
        ok: true,
        status: 200,
        headers: new Headers({
          'content-type': 'application/javascript',
          'content-encoding': 'gzip',
          'set-cookie': 'ph_evil=1; Path=/',
          etag: '"abc123"',
        }),
        arrayBuffer: async () => Buffer.from('console.log("ph");'),
      };
    }
    return {
      ok: true,
      status: 200,
      headers: new Headers({
        'content-type': 'application/json',
        'set-cookie': 'ph_session=evil',
      }),
      arrayBuffer: async () => Buffer.from('{"status":1}'),
    };
  };

  const ph = clientWith(createSink());
  const handler = createPosthogProxyHandler({
    posthog: ph,
    port: 8799,
    fetchImpl,
  });

  // 1. Static JS asset proxies to assetsHost, caches, strips Set-Cookie and content-encoding, drops Cookie/Authorization.
  const res1 = makeMockRes();
  const handled1 = await handler(
    makeMockReq({
      method: 'GET',
      headers: {
        cookie: '__session=clerk_secret',
        authorization: `Bearer ${SECRET_TOKEN}`,
        'x-loop-token': SECRET_TOKEN,
        'if-none-match': '"abc123"',
      },
    }),
    res1,
    { pathname: '/ph/static/array.js', url: new URL('https://useloop.sh/ph/static/array.js'), clientIp: '198.51.100.1' },
  );
  assert.equal(handled1, true);
  assert.equal(res1.status, 200);
  assert.equal(res1.headers['cache-control'], 'public, max-age=86400');
  assert.equal(res1.headers['set-cookie'], undefined);
  assert.equal(res1.headers['content-encoding'], undefined);
  assert.equal(upstreamCalls[0].url, 'https://posthog-assets.example.test/static/array.js');
  assert.equal(upstreamCalls[0].redirect, 'error');
  assert.equal(upstreamCalls[0].headers.cookie, undefined);
  assert.equal(upstreamCalls[0].headers.authorization, undefined);
  assert.equal(upstreamCalls[0].headers['x-loop-token'], undefined);

  // 2. Gzip POST capture preserves exact binary bytes and filters disallowed query params.
  const res2 = makeMockRes();
  await handler(
    makeMockReq({
      method: 'POST',
      headers: {
        'content-type': 'text/plain',
        'content-encoding': 'gzip',
        cookie: '__session=clerk_secret',
      },
      body: gzPayload,
    }),
    res2,
    {
      pathname: '/ph/e/',
      url: new URL('https://useloop.sh/ph/e/?compression=gzip-js&ver=1.200.0&token=LEAK'),
      clientIp: '198.51.100.1',
    },
  );
  assert.equal(res2.status, 200);
  assert.equal(res2.headers['set-cookie'], undefined);
  assert.equal(upstreamCalls[1].url, 'https://posthog.example.test/e/?compression=gzip-js&ver=1.200.0');
  assert.deepEqual(upstreamCalls[1].body, gzPayload);

  // 3. Disallowed paths return 404; wrong methods return 405.
  for (const badPath of ['/ph/api/projects/', '/ph/login', '/ph/../etc/passwd', '/ph/%2e%2e/secret']) {
    const resBad = makeMockRes();
    await handler(
      makeMockReq({ method: 'GET' }),
      resBad,
      { pathname: badPath, url: new URL(`https://useloop.sh${badPath}`), clientIp: '198.51.100.1' },
    );
    assert.equal(resBad.status, 404, `${badPath} must return 404`);
  }
  const resWrongMethod = makeMockRes();
  await handler(
    makeMockReq({ method: 'GET' }),
    resWrongMethod,
    { pathname: '/ph/e/', url: new URL('https://useloop.sh/ph/e/'), clientIp: '198.51.100.1' },
  );
  assert.equal(resWrongMethod.status, 405);

  // 4. Self-proxy loop blocked with 502.
  const selfPh = clientWith(createSink(), { host: 'http://127.0.0.1:8799', assetsHost: 'http://127.0.0.1:8799' });
  const selfHandler = createPosthogProxyHandler({ posthog: selfPh, port: 8799, fetchImpl });
  const resLoop = makeMockRes();
  await selfHandler(
    makeMockReq({ method: 'POST', body: '{}' }),
    resLoop,
    { pathname: '/ph/e/', url: new URL('http://127.0.0.1:8799/ph/e/'), clientIp: '198.51.100.2' },
  );
  assert.equal(resLoop.status, 502);

  // 5. Disabled PostHog returns 404.
  const disabledHandler = createPosthogProxyHandler({ posthog: new PosthogClient({ enabled: false }), fetchImpl });
  const resOff = makeMockRes();
  await disabledHandler(
    makeMockReq({ method: 'GET' }),
    resOff,
    { pathname: '/ph/static/array.js', url: new URL('https://useloop.sh/ph/static/array.js'), clientIp: '198.51.100.3' },
  );
  assert.equal(resOff.status, 404);
});

/* ---------------- HTML injection & browser URL scrubbing ---------------- */

test('posthog html injection and browser URL scrubbing protect secrets and inspector.html', async () => {
  const meta = JSON.stringify({ key: 'phc_test_key', host: '/ph' });

  if (HAS_CLOUD_EXTENSION) {
    const landingOn = makeMockRes();
    await servePublic({ method: 'GET' }, landingOn, '/landing.html', null, { posthogMeta: meta });
    assert.equal(landingOn.status, 200);
    assert.match(landingOn.text, /<meta name="loop-posthog" content="/);
    assert.match(landingOn.text, /<script type="module" src="\/analytics\.js"><\/script>/);

    const landingOff = makeMockRes();
    await servePublic({ method: 'GET' }, landingOff, '/landing.html', null, { posthogMeta: '' });
    assert.doesNotMatch(landingOff.text, /loop-posthog|\/analytics\.js/);
  }

  const inspectorOn = makeMockRes();
  await servePublic({ method: 'GET' }, inspectorOn, '/inspector.html', null, { posthogMeta: meta });
  assert.equal(inspectorOn.status, 200);
  assert.doesNotMatch(inspectorOn.text, /loop-posthog|\/analytics\.js/, 'inspector.html must never load analytics');

  // Browser URL/path/hash scrubbing.
  assert.equal(
    sanitizeUrl(`https://useloop.sh/?loop-oauth=tx_secret_123&token=${SECRET_TOKEN}&utm_source=x&q=${encodeURIComponent(SECRET_QUERY)}`),
    'https://useloop.sh/?utm_source=x',
  );
  assert.equal(sanitizeUrl(`https://useloop.sh/w/${RAW_WORKSPACE_ID}/mcp`), 'https://useloop.sh/w/:id/mcp');
  assert.equal(sanitizePath('/vault/intake/intake-secret-id'), '/vault/intake/:id');
  assert.equal(sanitizeHash('#s1.secret_base64_payload'), '');
  assert.equal(sanitizeHash('#/factor-one'), '');
  assert.equal(sanitizeHash('#settings?tab=billing&session_id=cs_live_secret'), '#settings?tab=billing');

  // Vault route & diagnostic exclusion checks.
  assert.equal(isVaultLocation('https://useloop.sh/#vault'), true);
  assert.equal(isVaultLocation('https://useloop.sh/#settings?tab=vault'), true);
  assert.equal(isVaultLocation('https://useloop.sh/vault/intake/abc'), true);
  assert.equal(isVaultLocation('https://useloop.sh/#home'), false);
  assert.equal(classifyRouteGroup('/api/vault'), '');
  assert.equal(classifyRouteGroup('/api/vault/MY_KEY/reveal'), '');
  assert.equal(classifyRouteGroup('/api/connections/github/sync'), '/api/connections');
  assert.equal(classifySyncError('HTTP 401 Unauthorized'), 'AUTH_REQUIRED');
  assert.equal(classifySyncError('fetch failed ECONNREFUSED'), 'NETWORK_ERROR');
  assert.equal(classifySyncError('Request timed out'), 'TIMEOUT');
});

/* ---------------- docs & env config parity ---------------- */

test('posthog: every LOOP_POSTHOG_* environment variable is documented in observability.md and .env.example', async () => {
  const [src, doc, envExample] = await Promise.all([
    readFile(path.join(ROOT, 'lib', 'posthog.mjs'), 'utf8'),
    readFile(path.join(ROOT, 'docs', 'observability.md'), 'utf8'),
    readFile(path.join(ROOT, '.env.example'), 'utf8'),
  ]);
  const vars = [...new Set(src.match(/\bLOOP_POSTHOG_[A-Z0-9_]+\b/g) || [])].sort();
  assert.ok(vars.length >= 6);
  for (const name of vars) {
    assert.ok(doc.includes(name), `${name} must be documented in docs/observability.md`);
    assert.ok(envExample.includes(name), `${name} must be listed in .env.example`);
  }
});
