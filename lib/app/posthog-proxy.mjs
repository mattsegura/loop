// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// First-party reverse proxy for browser PostHog requests (/ph/*).
// Security boundaries:
// - Mounted behind guardRequest (same-origin browser requests only; blocks cross-site/foreign Origin).
// - Strict allowlist of PostHog public capture and static asset paths (blocks /api/* and admin UI).
// - Strips Cookie, Authorization, X-Loop-Token inbound and Set-Cookie outbound.
// - Reads raw binary bytes with readRawBuffer so gzip-compressed PostHog payloads stay intact.
// - Pins upstream origins strictly from operator config and blocks self-proxy loops via buildSelfIdentity.
// - Never follows redirects, enforces short upstream timeout, and rate-limits by client IP.

import { readRawBuffer, sendJson } from '../http/transport.mjs';
import { buildSelfIdentity } from '../outbound-policy.mjs';
import { registerProcessLocalCache } from '../runtime/cache-registry.mjs';

const STATIC_PATH_RE = /^\/static\/[A-Za-z0-9._/-]{1,200}$/;
const ARRAY_CONFIG_RE = /^\/array\/[A-Za-z0-9_-]{8,128}\/config(?:\.js)?$/;
const INGEST_PATH_RE = /^\/(?:e|i\/v0\/e|batch|capture|s|decide|flags|engage)\/?$/;
const FORBIDDEN_PATH_RE = /(?:^|\/)\.\.(?:\/|$)|\/\/|%2e|%5c|\\|@|[\u0000-\u001f\u007f]/i;

const MAX_POST_BYTES = 512 * 1024;
const MAX_REPLAY_POST_BYTES = 2 * 1024 * 1024;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const UPSTREAM_TIMEOUT_MS = 4_000;
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_REQUESTS = 240;

const ALLOWED_QUERY_KEYS = new Set([
  '_',
  'v',
  'ver',
  'ip',
  'img',
  'compression',
  'beacon',
  'config',
  'retry_count',
  't',
]);

const ALLOWED_INBOUND_HEADERS = new Set([
  'content-type',
  'content-encoding',
  'accept',
  'user-agent',
  'if-none-match',
  'if-modified-since',
]);

// Omit content-encoding because Node fetch automatically decodes compressed bodies.
const ALLOWED_OUTBOUND_HEADERS = new Set([
  'content-type',
  'etag',
  'last-modified',
  'vary',
]);

const localRateBuckets = registerProcessLocalCache('posthogProxy:rateBuckets', new Map());

async function readBoundedResponse(res, maxBytes) {
  const cl = Number(res.headers.get('content-length') || 0);
  if (Number.isFinite(cl) && cl > maxBytes) {
    await res.body?.cancel?.().catch(() => {});
    throw Object.assign(new Error('Upstream response exceeded size cap.'), { code: 'RESPONSE_TOO_LARGE' });
  }
  if (!res.body || typeof res.body.getReader !== 'function') {
    const ab = await res.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      throw Object.assign(new Error('Upstream response exceeded size cap.'), { code: 'RESPONSE_TOO_LARGE' });
    }
    return Buffer.from(ab);
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw Object.assign(new Error('Upstream response exceeded size cap.'), { code: 'RESPONSE_TOO_LARGE' });
      }
      chunks.push(Buffer.from(value));
    }
    return Buffer.concat(chunks, total);
  } catch (err) {
    await reader.cancel().catch(() => {});
    throw err;
  }
}

function filterSearchParams(searchParams) {
  const clean = new URLSearchParams();
  for (const [k, v] of searchParams.entries()) {
    if (!ALLOWED_QUERY_KEYS.has(k)) continue;
    if (v.length > 128) continue;
    clean.append(k, v);
  }
  const qs = clean.toString();
  return qs ? `?${qs}` : '';
}

function consumeLocalRateLimit(ip, nowMs) {
  const key = ip || 'unknown';
  let row = localRateBuckets.get(key);
  if (!row || row.resetAt <= nowMs) {
    if (localRateBuckets.size >= 10_000) {
      for (const [k, v] of localRateBuckets) {
        if (v.resetAt <= nowMs) localRateBuckets.delete(k);
      }
      if (localRateBuckets.size >= 10_000) localRateBuckets.clear();
    }
    row = { count: 0, resetAt: nowMs + RATE_LIMIT_WINDOW_MS };
    localRateBuckets.set(key, row);
  }
  row.count += 1;
  return row.count <= RATE_LIMIT_MAX_REQUESTS;
}

export function createPosthogProxyHandler({
  posthog,
  port = 8799,
  coordinator = null,
  fetchImpl = globalThis.fetch,
  selfIdentity = null,
  timeoutMs = UPSTREAM_TIMEOUT_MS,
} = {}) {
  let cachedIdentity = selfIdentity || (port ? buildSelfIdentity({ port }) : null);
  let cachedPort = port || 0;
  const resolveIdentity = (reqPort) => {
    if (selfIdentity) return selfIdentity;
    const p = reqPort || port || 8799;
    if (!cachedIdentity || cachedPort !== p) {
      cachedIdentity = buildSelfIdentity({ port: p });
      cachedPort = p;
    }
    return cachedIdentity;
  };

  async function allowRequest(clientIp) {
    if (coordinator && typeof coordinator.incrWindow === 'function') {
      try {
        const res = await coordinator.incrWindow(`ph_proxy:${clientIp || 'unknown'}`, RATE_LIMIT_WINDOW_MS);
        if (typeof res?.count === 'number') return res.count <= RATE_LIMIT_MAX_REQUESTS;
      } catch {
        // Fall back to process-local limiter when Redis is unavailable.
      }
    }
    return consumeLocalRateLimit(clientIp, Date.now());
  }

  return async function handlePosthogProxy(req, res, { pathname, url, clientIp, port: reqPort = null }) {
    if (!pathname.startsWith('/ph/')) return false;
    if (!posthog?.enabled || !posthog.browserEnabled) {
      sendJson(res, 404, { error: 'Not found.' });
      return true;
    }

    const subPath = pathname.slice('/ph'.length);
    if (!subPath || FORBIDDEN_PATH_RE.test(subPath) || FORBIDDEN_PATH_RE.test(url.pathname)) {
      sendJson(res, 404, { error: 'Not found.' });
      return true;
    }

    const method = String(req.method || 'GET').toUpperCase();
    const isStaticAsset = STATIC_PATH_RE.test(subPath) || ARRAY_CONFIG_RE.test(subPath);
    const isIngest = INGEST_PATH_RE.test(subPath);

    if (!isStaticAsset && !isIngest) {
      sendJson(res, 404, { error: 'Not found.' });
      return true;
    }

    if (isStaticAsset && method !== 'GET' && method !== 'HEAD') {
      sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET, HEAD' });
      return true;
    }
    if (isIngest && method !== 'POST') {
      sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'POST' });
      return true;
    }

    const allowed = await allowRequest(clientIp);
    if (!allowed) {
      sendJson(res, 429, { error: 'Too many requests.' });
      return true;
    }

    const targetOrigin = isStaticAsset ? posthog.assetsHost : posthog.host;
    let targetUrl;
    try {
      targetUrl = new URL(`${subPath}${isIngest ? filterSearchParams(url.searchParams) : ''}`, targetOrigin);
    } catch {
      sendJson(res, 404, { error: 'Not found.' });
      return true;
    }
    if (targetUrl.origin !== targetOrigin || resolveIdentity(reqPort).isSelfUrl(targetUrl)) {
      sendJson(res, 502, { error: 'Invalid analytics upstream.' });
      return true;
    }

    const headers = {};
    for (const [k, v] of Object.entries(req.headers || {})) {
      const lower = k.toLowerCase();
      if (!ALLOWED_INBOUND_HEADERS.has(lower)) continue;
      if (typeof v === 'string' && v.length <= 512) headers[lower] = v;
    }
    // Never forward Cookie, Authorization, X-Loop-Token, or client IP headers.

    let body = undefined;
    if (method === 'POST') {
      const isReplay = subPath === '/s' || subPath === '/s/';
      try {
        body = await readRawBuffer(req, { maxBytes: isReplay ? MAX_REPLAY_POST_BYTES : MAX_POST_BYTES });
      } catch (err) {
        const status = err?.status || err?.statusCode || 400;
        const extraHeaders = err?.closeConnection ? { Connection: 'close' } : {};
        const errorMessage = status === 413
          ? 'Payload too large.'
          : status === 408
            ? 'Request body timed out.'
            : 'Invalid request body.';
        sendJson(res, status, { error: errorMessage }, extraHeaders);
        return true;
      }
    }

    try {
      const upstream = await fetchImpl(targetUrl.toString(), {
        method,
        headers,
        ...(body !== undefined ? { body } : {}),
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (method === 'HEAD') {
        await upstream.body?.cancel?.().catch(() => {});
      }
      const buf = method === 'HEAD' ? Buffer.alloc(0) : await readBoundedResponse(upstream, MAX_RESPONSE_BYTES);
      const outHeaders = {
        'Cache-Control': isStaticAsset && upstream.ok ? 'public, max-age=86400' : 'no-store',
      };
      for (const [k, v] of upstream.headers.entries()) {
        const lower = k.toLowerCase();
        if (!ALLOWED_OUTBOUND_HEADERS.has(lower)) continue;
        outHeaders[lower] = v;
      }
      if (isStaticAsset && subPath.endsWith('.js') && !outHeaders['content-type']) {
        outHeaders['content-type'] = 'application/javascript; charset=utf-8';
      }
      if (!outHeaders['content-type']) {
        outHeaders['content-type'] = 'application/json; charset=utf-8';
      }
      outHeaders['Content-Length'] = String(buf.byteLength);
      res.writeHead(upstream.status, outHeaders);
      res.end(method === 'HEAD' ? '' : buf);
      return true;
    } catch {
      sendJson(res, 502, { error: 'Analytics upstream unavailable.' });
      return true;
    }
  };
}
