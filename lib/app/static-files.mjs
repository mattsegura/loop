// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Static asset serving, invite HTML personalization, Clerk session cookie detection,
// byte-range media streaming, CLI distribution endpoints, and connect CLI bundle caching.
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { MIME_TYPES, escapeHtml, sendJson } from '../http/transport.mjs';
import { cloud } from '../cloud.mjs';
import {
  buildReleaseManifest,
  resolveTarballDownload,
  sha256Buffer,
} from '../release.mjs';
import { coarseUserAgent } from '../posthog.mjs';
import { registerProcessLocalCache } from '../runtime/cache-registry.mjs';
import { SECURITY_HEADERS } from '../security.mjs';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const DEFAULT_PUBLIC_DIR = path.join(ROOT_DIR, 'public');

// Clerk keeps a first-party "__client_uat" (and instance-scoped "__client_uat_<suffix>") cookie;
// a non-zero value for this Clerk instance means someone is signed in. Scoping by publishableKey
// avoids false positives when another Clerk app shares 127.0.0.1.
export function hasClerkSessionCookie(req, clerkApp = null) {
  const raw = String(req.headers?.cookie || '');
  if (!raw) return false;
  const cookies = new Map();
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    cookies.set(part.slice(0, idx).trim(), part.slice(idx + 1).trim());
  }
  const pk = typeof clerkApp?.publishableKey === 'string' ? clerkApp.publishableKey.trim() : '';
  if (pk && pk.startsWith('pk_')) {
    const suffix = createHash('sha1').update(pk).digest('base64').replace(/\+/g, '-').replace(/\//g, '_').slice(0, 8);
    const scopedKey = `__client_uat_${suffix}`;
    if (cookies.has(scopedKey)) {
      const v = cookies.get(scopedKey);
      return Boolean(v && v !== '0');
    }
    if (cookies.has('__client_uat')) {
      const v = cookies.get('__client_uat');
      return Boolean(v && v !== '0');
    }
    return false;
  }
  for (const [k, v] of cookies) {
    if (/^__client_uat(?:_[A-Za-z0-9_-]+)?$/.test(k) && v && v !== '0') return true;
  }
  return false;
}

export function personalizeInviteHtml(html, inviterName) {
  const safeTitle = `${escapeHtml(inviterName)} invited you to Loop`;
  let out = html.replace(/<title>[\s\S]*?<\/title>/i, () => `<title>${safeTitle}</title>`);
  out = out.replace(
    /<meta\b(?=[^>]*\bproperty=["']og:title["'])[^>]*>/i,
    () => `<meta property="og:title" content="${safeTitle}">`,
  );
  out = out.replace(
    /<meta\b(?=[^>]*\bname=["']twitter:title["'])[^>]*>/i,
    () => `<meta name="twitter:title" content="${safeTitle}">`,
  );
  return out;
}

// Videos need byte ranges: Safari will not play an MP4 that the server sends only as one 200.
export function sendMediaBytes(req, res, content) {
  const size = content.length;
  const headers = { 'Content-Type': MIME_TYPES['.mp4'], 'Accept-Ranges': 'bytes', 'Cache-Control': 'public, max-age=3600' };
  const match = /^bytes=(\d*)-(\d*)$/.exec(String(req.headers?.range || '').trim());
  if (!match || (!match[1] && !match[2])) {
    res.writeHead(200, { ...headers, 'Content-Length': size });
    return res.end(req.method === 'HEAD' ? '' : content);
  }
  let start = match[1] ? Number(match[1]) : Math.max(0, size - Number(match[2]));
  let end = match[1] && match[2] ? Math.min(Number(match[2]), size - 1) : size - 1;
  if (start >= size || start > end) {
    res.writeHead(416, { ...headers, 'Content-Range': `bytes */${size}` });
    return res.end();
  }
  res.writeHead(206, { ...headers, 'Content-Range': `bytes ${start}-${end}/${size}`, 'Content-Length': end - start + 1 });
  return res.end(req.method === 'HEAD' ? '' : content.subarray(start, end + 1));
}

export function blobConnectOriginForEnv(env = process.env) {
  const cfg = cloud?.blob?.loadBlobBackendConfig ? cloud.blob.loadBlobBackendConfig(env) : { kind: 'local' };
  if (cfg.kind !== 's3') return null;
  const raw = cfg.publicEndpoint || cfg.endpoint;
  if (!raw) return null;
  try {
    const u = new URL(raw);
    if (u.protocol === 'https:' || (u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost'))) {
      return u.origin;
    }
  } catch { /* ignore invalid endpoint */ }
  return null;
}

const ANALYTICS_OPT_OUT_HTML = new Set(['inspector.html']);
const HIDDEN_PUBLIC_HTML = new Set([
  'landing.html',
  'invite.html',
  'agent-link.html',
  'people-join.html',
  'inspector.html',
]);

function hasUnsafeRawUrlPrefix(req) {
  const raw = typeof req?.url === 'string' ? req.url : '';
  return /^\/[\/\\]/.test(raw);
}

function isHiddenPublicHtmlPath(pathname) {
  const raw = String(pathname || '');
  const collapsed = raw.replace(/^\/+/, '/');
  const rawRel = collapsed.replace(/^\/+/, '').replace(/\/+$/, '').toLowerCase();
  if (HIDDEN_PUBLIC_HTML.has(rawRel)) return true;
  let decoded = collapsed;
  try {
    decoded = decodeURIComponent(collapsed);
  } catch {
    return true;
  }
  const normalized = path.posix.normalize(decoded.replace(/\\/g, '/').replace(/^\/+/, '/'));
  const rel = normalized.replace(/^\/+/, '').replace(/\/+$/, '').toLowerCase();
  return HIDDEN_PUBLIC_HTML.has(rel);
}

export function injectPosthogMeta(html, posthogMeta, { includeScript = false } = {}) {
  if (!posthogMeta) return html;
  const metaTag = `<meta name="loop-posthog" content="${escapeHtml(posthogMeta)}">`;
  const scriptTag = includeScript ? '\n<script type="module" src="/analytics.js"></script>' : '';
  return html.replace(/<\/head>/i, () => `${metaTag}${scriptTag}\n</head>`);
}

export async function servePublic(req, res, pathname, clerkApp, { transformHtml = null, blobConnectOrigin = null, publicDir = DEFAULT_PUBLIC_DIR, posthogMeta = '' } = {}) {
  if (!['GET', 'HEAD'].includes(req.method)) return sendJson(res, 405, { error: 'Method not allowed.' });
  if (hasUnsafeRawUrlPrefix(req)) return sendJson(res, 400, { error: 'Invalid request path.' });
  const resolvedPublicDir = path.resolve(publicDir);
  const full = path.resolve(resolvedPublicDir, pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, ''));
  if (!full.startsWith(resolvedPublicDir + path.sep)) return sendJson(res, 403, { error: 'Forbidden.' });
  const ext = path.extname(full).toLowerCase();
  const basename = path.basename(full).toLowerCase();
  let content;
  try {
    content = await readFile(full);
  } catch (err) {
    if (err?.code === 'ENOENT' || err?.code === 'EISDIR' || err?.code === 'ENOTDIR') {
      return sendJson(res, 404, { error: 'Not found.' });
    }
    throw err;
  }
  if (ext === '.html') {
    let htmlText = content.toString('utf8');
    if (typeof transformHtml === 'function') htmlText = transformHtml(htmlText);
    if (posthogMeta && !ANALYTICS_OPT_OUT_HTML.has(basename)) {
      const hasAnalyticsScript = /src=["']\.?\/analytics\.js["']/i.test(htmlText);
      htmlText = injectPosthogMeta(htmlText, posthogMeta, { includeScript: !hasAnalyticsScript });
    }
    content = Buffer.from(htmlText, 'utf8');
  }
  if (ext === '.html' && clerkApp?.frontendApi) {
    const api = new URL(clerkApp.frontendApi).origin;
    const extraConnect = blobConnectOrigin ? ` ${blobConnectOrigin}` : '';
    const csp = `default-src 'self'; script-src 'self' ${api} https://challenges.cloudflare.com https://*.protect.clerk.com; style-src 'self' 'unsafe-inline'; connect-src 'self' ${api} https://*.protect.clerk.com:* https://clerk-telemetry.com${extraConnect}; img-src 'self' data: blob: https://img.clerk.com ${api}; frame-src 'self' ${api} https://challenges.cloudflare.com https://*.protect.clerk.com; font-src 'self' data:; worker-src 'self' blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' ${api}`;
    content = Buffer.from(content.toString().replace(/<meta http-equiv="Content-Security-Policy"[^>]*>/i, ''));
    res.setHeader('Content-Security-Policy', csp);
  } else if (ext === '.html' && blobConnectOrigin) {
    content = Buffer.from(
      content.toString('utf8').replace("connect-src 'self'", `connect-src 'self' ${blobConnectOrigin}`),
      'utf8',
    );
  }
  if (ext === '.mp4') return sendMediaBytes(req, res, content);
  res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream', 'Cache-Control': 'no-store' });
  res.end(req.method === 'HEAD' ? '' : content);
}

const connectBundleByRoot = registerProcessLocalCache('staticFiles:connectBundleCache', new Map());

export function createConnectCliBundleBuilder(rootDir = ROOT_DIR) {
  const resolvedRoot = path.resolve(rootDir);
  return async function buildConnectCliBundle(origin) {
    let cached = connectBundleByRoot.get(resolvedRoot);
    if (!cached) {
      const [agentPathsSrc, manifestSrc, yamlLiteSrc, installerSrc, cliSrc] = await Promise.all([
        readFile(path.join(resolvedRoot, 'lib', 'agents', 'agent-paths.json'), 'utf8'),
        readFile(path.join(resolvedRoot, 'lib', 'agents', 'manifest.mjs'), 'utf8'),
        readFile(path.join(resolvedRoot, 'lib', 'agents', 'yaml-lite.mjs'), 'utf8'),
        readFile(path.join(resolvedRoot, 'lib', 'agent-installer.mjs'), 'utf8'),
        readFile(path.join(resolvedRoot, 'scripts', 'connect-agents.mjs'), 'utf8'),
      ]);
      // The table of agent folders (lib/agents/agent-paths.json) goes into the bundle as a value: a script that
      // runs from a pipe has no file next to it.
      const agentPathsJson = JSON.stringify(JSON.parse(agentPathsSrc));
      const inlineDep = (src, exportedNames) => {
        const body = src
          .replace(/^import\s+[^\n]*from\s+['"]node:(?:os|path)['"];\r?\n/gm, '')
          .replace(
            /^import\s+AGENT_PATHS\s+from\s+'\.\/agent-paths\.json'\s+with\s+\{\s*type:\s*'json'\s*\};\r?\n/m,
            () => `const AGENT_PATHS = ${agentPathsJson};\n`,
          )
          .replace(/^export\s+/gm, '');
        return `const { ${exportedNames.join(', ')} } = (() => {\n${body}\nreturn { ${exportedNames.join(', ')} };\n})();\n`;
      };
      const inlinedInstaller = installerSrc
        .replace(/^import\s+os\s+from\s+'node:os';\r?\n/m, '')
        .replace(
          /^import\s+\{\s*resolveAgentConfigDir\s*\}\s+from\s+'\.\/agents\/manifest\.mjs';\r?\n/m,
          () => inlineDep(manifestSrc, ['resolveAgentConfigDir', 'getGlobalSkillDirs']),
        )
        .replace(
          /^import\s+\{\s*([^}]+)\s*\}\s+from\s+'\.\/agents\/yaml-lite\.mjs';\r?\n/m,
          (_, names) => inlineDep(
            yamlLiteSrc,
            names.split(',').map((n) => n.trim()).filter(Boolean),
          ),
        )
        .replace(/^export\s+/gm, '');
      const strippedCli = cliSrc
        .replace(/^#!.*\n/, '')
        .replace(/\/\/ __INLINE_INSTALLER_START__[\s\S]*?\/\/ __INLINE_INSTALLER_END__/, () => inlinedInstaller)
        .replace(/^export\s+/gm, '');
      if (/^\s*import\s+[^'"]*['"]\.\.?\//m.test(strippedCli)) {
        throw new Error('connect.mjs bundle still contains an uninlined relative import.');
      }
      cached = `#!/usr/bin/env node\n${strippedCli}`;
      connectBundleByRoot.set(resolvedRoot, cached);
    }
    return cached.replaceAll('__DEFAULT_LOOP_URL__', String(origin || '').replace(/['"\\]/g, ''));
  };
}

// Handles CLI/release/agent-file download routes (/connect.mjs, /release.json, /install.sh, /agent-files/*, /downloads/*).
export async function handleDistributionRoutes(req, res, {
  pathname,
  origin,
  appRootDir = ROOT_DIR,
  releasesDir,
  buildConnectCliBundle,
  posthog = null,
}) {
  const trackDistribution = (asset, extra = {}) => {
    if (!posthog?.enabled || req.method === 'HEAD') return;
    posthog.capture('distribution_asset_fetched', {
      processPersonProfile: false,
      props: {
        asset,
        ua_family: coarseUserAgent(req.headers?.['user-agent']),
        http_status: 200,
        ...extra,
      },
    });
  };
  if (pathname === '/connect.mjs') {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET, HEAD' });
      return true;
    }
    const script = await buildConnectCliBundle(origin);
    trackDistribution('connect.mjs', { bytes: Buffer.byteLength(script, 'utf8') });
    res.writeHead(200, {
      'Content-Type': 'text/javascript; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Loop-Sha256': sha256Buffer(script),
      ...SECURITY_HEADERS,
    });
    res.end(req.method === 'HEAD' ? '' : script);
    return true;
  }

  if (pathname === '/release.json') {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET, HEAD' });
      return true;
    }
    const connectBundle = await buildConnectCliBundle(origin).catch(() => null);
    const manifest = await buildReleaseManifest({
      root: appRootDir,
      origin,
      releasesDir,
      connectBundle,
    });
    const body = JSON.stringify(manifest, null, 2);
    trackDistribution('release.json', {
      bytes: Buffer.byteLength(body, 'utf8'),
      ...(manifest?.release ? { loop_release: String(manifest.release) } : {}),
    });
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS,
    });
    res.end(req.method === 'HEAD' ? '' : body);
    return true;
  }

  if (pathname === '/install.sh') {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET, HEAD' });
      return true;
    }
    const rawScript = await readFile(path.join(appRootDir, 'scripts', 'install.sh'), 'utf8');
    const script = rawScript.replaceAll('__DEFAULT_LOOP_ORIGIN__', String(origin || '').replace(/['"\\]/g, ''));
    trackDistribution('install.sh', { bytes: Buffer.byteLength(script, 'utf8') });
    res.writeHead(200, {
      'Content-Type': 'text/x-shellscript; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Loop-Sha256': sha256Buffer(script),
      ...SECURITY_HEADERS,
    });
    res.end(req.method === 'HEAD' ? '' : script);
    return true;
  }

  if (
    pathname === '/agent-files/loop-skill.md' ||
    pathname === '/agent-files/session-start.json' ||
    pathname === '/agent-files/loop-hook.mjs'
  ) {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET, HEAD' });
      return true;
    }
    const fileSpec =
      pathname === '/agent-files/loop-skill.md'
        ? { file: path.join(appRootDir, 'skills', 'loop', 'SKILL.md'), contentType: 'text/markdown; charset=utf-8' }
        : pathname === '/agent-files/session-start.json'
          ? { file: path.join(appRootDir, 'hooks', 'session-start.json'), contentType: 'application/json; charset=utf-8' }
          : { file: path.join(appRootDir, 'hooks', 'loop-hook.mjs'), contentType: 'text/javascript; charset=utf-8' };
    const buf = await readFile(fileSpec.file);
    trackDistribution(pathname.slice(1), { bytes: buf.byteLength });
    res.writeHead(200, {
      'Content-Type': fileSpec.contentType,
      'Cache-Control': 'no-store',
      'X-Loop-Sha256': sha256Buffer(buf),
      ...SECURITY_HEADERS,
    });
    res.end(req.method === 'HEAD' ? '' : buf);
    return true;
  }

  const downloadMatch = /^\/downloads\/([^/]+)$/.exec(pathname);
  if (downloadMatch) {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET, HEAD' });
      return true;
    }
    let requestedName;
    try {
      requestedName = decodeURIComponent(downloadMatch[1]);
    } catch {
      sendJson(res, 400, { error: 'Invalid download filename.' });
      return true;
    }
    const dl = await resolveTarballDownload(releasesDir, requestedName);
    if (!dl) {
      sendJson(res, 404, { error: 'Release archive not found.' });
      return true;
    }
    trackDistribution('tarball', {
      bytes: dl.bytes,
      immutable: Boolean(dl.immutable),
      ...(dl.release ? { loop_release: String(dl.release) } : {}),
    });
    res.writeHead(200, {
      'Content-Type': 'application/gzip',
      'Content-Length': String(dl.bytes),
      'Content-Disposition': `attachment; filename="${dl.filename}"`,
      'Cache-Control': dl.immutable ? 'public, max-age=3600' : 'no-store',
      'X-Loop-Sha256': dl.sha256,
      ...(dl.release ? { 'X-Loop-Release': dl.release } : {}),
      ...SECURITY_HEADERS,
    });
    if (req.method === 'HEAD') {
      res.end();
      return true;
    }
    const stream = createReadStream(dl.filePath);
    stream.on('error', () => {
      if (!res.headersSent) res.writeHead(500);
      res.end();
    });
    stream.pipe(res);
    return true;
  }

  return false;
}

// Handles non-API web UI and static file requests (/p/*, /invite/*, /inspector*, /, static assets).
export async function handlePublicWebPages(req, res, {
  pathname,
  url,
  legacy,
  hosted,
  clerkApp,
  people,
  inviteStore,
  blobConnectOrigin = null,
  posthogMeta = '',
}) {
  if (hasUnsafeRawUrlPrefix(req)) {
    return sendJson(res, 400, { error: 'Invalid request path.' });
  }
  if (people && cloud?.people?.peopleInviteIdFromPath?.(pathname) && (req.method === 'GET' || req.method === 'HEAD')) {
    return await servePublic(req, res, '/people-join.html', clerkApp, { posthogMeta });
  }
  if (!people && pathname === '/p/' && (req.method === 'GET' || req.method === 'HEAD')) {
    return await servePublic(req, res, '/people-join.html', clerkApp, { posthogMeta });
  }
  const invitePathMatch = /^\/invite(?:\/([^/]+))?\/?$/.exec(pathname);
  if (invitePathMatch && (req.method === 'GET' || req.method === 'HEAD')) {
    if (!inviteStore) return sendJson(res, 404, { error: 'Not found.' });
    let slugParam = url.searchParams.get('t') || '';
    if (!slugParam && invitePathMatch[1]) {
      try { slugParam = decodeURIComponent(invitePathMatch[1]); } catch { slugParam = ''; }
    }
    const inviteMeta = slugParam ? await inviteStore.lookup(slugParam) : null;
    const transformHtml = inviteMeta?.valid && inviteMeta.inviterName
      ? (html) => personalizeInviteHtml(html, inviteMeta.inviterName)
      : null;
    return await servePublic(req, res, '/invite.html', clerkApp, { transformHtml, posthogMeta });
  }
  if ((pathname === '/inspector' || pathname === '/inspector/') && (req.method === 'GET' || req.method === 'HEAD')) {
    // Never inject PostHog into MCP Inspector (displays raw wire payloads and elicitations).
    return await servePublic(req, res, '/inspector.html', clerkApp);
  }
  if (!legacy && pathname === '/' && !url.search && (req.method === 'GET' || req.method === 'HEAD') && !hasClerkSessionCookie(req, clerkApp)) {
    return await servePublic(req, res, '/landing.html', clerkApp, { posthogMeta });
  }
  if (isHiddenPublicHtmlPath(pathname)) {
    return sendJson(res, 404, { error: 'Not found.' });
  }
  return await servePublic(req, res, pathname, clerkApp, { blobConnectOrigin, posthogMeta });
}
