// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Static asset serving, invite HTML personalization, account session cookie detection,
// byte-range media streaming, CLI distribution endpoints, and connect CLI bundle caching.
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import zlib from 'node:zlib';
import { MIME_TYPES, escapeHtml, sendJson, wantsMarkdown } from '../http/transport.mjs';
import { INSTALLABLE_HARNESSES } from '../agent-installer.mjs';
import { cloud } from '../cloud.mjs';
import {
  buildReleaseManifest,
  resolveTarballDownload,
  sha256Buffer,
} from '../release.mjs';
import { coarseUserAgent } from '../posthog.mjs';
import { registerProcessLocalCache } from '../runtime/cache-registry.mjs';
import { SECURITY_HEADERS } from '../security.mjs';

const brotliCompress = promisify(zlib.brotliCompress);
const gzip = promisify(zlib.gzip);

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const DEFAULT_PUBLIC_DIR = path.join(ROOT_DIR, 'public');

const ACCOUNT_SESSION_COOKIES = ['better-auth.session_token', '__Secure-better-auth.session_token'];

// A cookie that ran out still goes to the landing page, not to the sign-in page: someone who was away a month
// sees what Loop is first. Without a check for that (Loop on a computer), the cookie alone counts.
async function hasLiveAccountSession(req, authApp) {
  if (!hasAccountSessionCookie(req, authApp)) return false;
  if (typeof authApp?.hasLiveSession !== 'function') return true;
  return (await authApp.hasLiveSession(req)) === true;
}

// Is there a sign-in cookie of an account on this request? It only chooses the first page (the landing page
// or the dashboard): it is no proof of a sign-in. The sign-in itself answers when it can (Better Auth,
// cloud/better-auth.mjs); if not, its session cookie counts by name.
// The sign-in that a test gives keeps the old first-party "__client_uat" cookie (and the instance-scoped
// "__client_uat_<suffix>"): a non-zero value means someone is signed in. Scoping by publishableKey avoids
// false positives when another app shares 127.0.0.1.
export function hasAccountSessionCookie(req, authApp = null) {
  if (typeof authApp?.hasSessionCookie === 'function') return authApp.hasSessionCookie(req) === true;
  const raw = String(req.headers?.cookie || '');
  if (!raw) return false;
  const cookies = new Map();
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    cookies.set(part.slice(0, idx).trim(), part.slice(idx + 1).trim());
  }
  if (ACCOUNT_SESSION_COOKIES.some((name) => Boolean(cookies.get(name)))) return true;
  const pk = typeof authApp?.publishableKey === 'string' ? authApp.publishableKey.trim() : '';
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

/** The old name of hasAccountSessionCookie. */
export const hasClerkSessionCookie = hasAccountSessionCookie;

// The WebAuthn script of the browser (passkeys), from the package that Better Auth uses. It is not in
// public/, so a new version of the package is a new file here with no copy step.
const WEBAUTHN_BUNDLE_PATH = '/vendor/simplewebauthn-browser.js';
const WEBAUTHN_BUNDLE_FILES = [
  path.join(ROOT_DIR, 'node_modules', '@simplewebauthn', 'browser', 'dist', 'bundle', 'index.umd.min.js'),
  path.join(ROOT_DIR, 'node_modules', '@better-auth', 'passkey', 'node_modules', '@simplewebauthn', 'browser', 'dist', 'bundle', 'index.umd.min.js'),
];
let webauthnBundle = null; // a promise of the bytes, or of null when the package is not installed

function readWebauthnBundle() {
  webauthnBundle ||= (async () => {
    for (const file of WEBAUTHN_BUNDLE_FILES) {
      try { return await readFile(file); } catch { /* the next place */ }
    }
    return null;
  })();
  return webauthnBundle;
}

async function serveWebauthnBundle(req, res) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET, HEAD' });
  const content = await readWebauthnBundle();
  if (!content) {
    webauthnBundle = null; // look again at the next request: the package can come later
    return sendJson(res, 404, { error: 'Not found.' });
  }
  res.writeHead(200, {
    'Content-Type': 'text/javascript; charset=utf-8',
    'Content-Length': content.length,
    'Cache-Control': 'public, max-age=31536000, immutable',
  });
  return res.end(req.method === 'HEAD' ? '' : content);
}

// What a page may load when an account signs in with Better Auth: only Loop itself. The pictures of Google
// and GitHub accounts come from other hosts.
function accountPageCsp(blobConnectOrigin) {
  return [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data: blob: https:",
    `connect-src 'self'${blobConnectOrigin ? ` ${blobConnectOrigin}` : ''}`,
    "frame-src 'self'",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "form-action 'self'",
  ].join('; ');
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
  'connect-link.html',
  'inspector.html',
  'share.html',
  'profiles.html',
  'catalog.html',
  'not-found.html',
]);

/** A browser that opens an address Loop does not have gets a page; agents and API calls keep the JSON answer. */
const wantsPage = (req, pathname) => /\btext\/html\b/i.test(String(req?.headers?.accept || ''))
  && !/\.(?!html?$)[a-z0-9]+$/i.test(String(pathname || ''));
export async function sendNotFound(req, res, pathname, authApp = null, { publicDir = DEFAULT_PUBLIC_DIR } = {}) {
  if (!wantsPage(req, pathname) || pathname === '/not-found.html' || !['GET', 'HEAD'].includes(req.method)) return sendJson(res, 404, { error: 'Not found.' });
  const retired = /^\/(?:news|templates)(?:\/|$)/i.test(pathname); // Field Notes and Templates left Loop on Dec 8, 2026
  return await servePublic(req, res, '/not-found.html', authApp, {
    publicDir,
    status: 404,
    transformHtml: retired ? (html) => html.replace('<span class="nf-old" hidden>', '<span class="nf-old">') : null,
  });
}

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

const DEFAULT_PUBLIC_ORIGIN = 'https://useloop.sh';
const FRIENDLY_AUTH_REDIRECTS = new Map([
  ['/login', '/?loop-auth=sign-in'],
  ['/sign-in', '/?loop-auth=sign-in'],
  ['/signup', '/?loop-auth=sign-up'],
  ['/sign-up', '/?loop-auth=sign-up'],
]);
const FRIENDLY_APP_REDIRECTS = new Map([
  ['/dashboard', '/#home'],
  ['/app', '/#home'],
  ['/terms', '/terms.html'],
  ['/privacy', '/privacy.html'],
  ['/security', '/security.html'],
  ['/favicon.ico', '/favicon.png'],
]);

export function rewritePublicOriginText(text, origin) {
  const base = String(origin || '').replace(/[\s'"`\\$]/g, '').replace(/\/+$/, '');
  if (!base || base === DEFAULT_PUBLIC_ORIGIN) return text;
  return text
    .replaceAll(`${DEFAULT_PUBLIC_ORIGIN}/mcp`, `${base}/mcp`)
    .replaceAll(`${DEFAULT_PUBLIC_ORIGIN}/connect.mjs`, `${base}/connect.mjs`)
    .replaceAll(`${DEFAULT_PUBLIC_ORIGIN}/install.sh`, `${base}/install.sh`)
    .replaceAll(`${DEFAULT_PUBLIC_ORIGIN}/agent-setup.md`, `${base}/agent-setup.md`)
    .replaceAll(`${DEFAULT_PUBLIC_ORIGIN}/privacy.html`, `${base}/privacy.html`)
    .replaceAll(`${DEFAULT_PUBLIC_ORIGIN}/terms.html`, `${base}/terms.html`)
    .replaceAll(`${DEFAULT_PUBLIC_ORIGIN}/og-preview.png`, `${base}/og-preview.png`);
}

export async function servePublic(req, res, pathname, authApp, { transformHtml = null, transformText = null, blobConnectOrigin = null, publicDir = DEFAULT_PUBLIC_DIR, posthogMeta = '', contentType = '', status = 200 } = {}) {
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
      return await sendNotFound(req, res, pathname, authApp, { publicDir });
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
  } else if (typeof transformText === 'function') {
    content = Buffer.from(transformText(content.toString('utf8')), 'utf8');
  }
  if (ext === '.html' && authApp?.mode === 'better-auth') {
    // The header says what the page may load, so the narrower rule in the page itself goes.
    content = Buffer.from(content.toString('utf8').replace(/<meta http-equiv="Content-Security-Policy"[^>]*>/i, ''), 'utf8');
    res.setHeader('Content-Security-Policy', accountPageCsp(blobConnectOrigin));
  } else if (ext === '.html' && authApp?.frontendApi) {
    // Only the sign-in that a test gives ({ frontendApi, publishableKey }) has this older rule.
    const api = new URL(authApp.frontendApi).origin;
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
  if (contentType || ext === '.html') { // the page, or what an agent gets at the address of a page
    res.writeHead(status, { 'Content-Type': contentType || MIME_TYPES[ext], 'Cache-Control': 'no-store' });
    return res.end(req.method === 'HEAD' ? '' : content);
  }
  return await sendAsset(req, res, ext, content);
}

const PACKED_EXT = new Set(['.js', '.css', '.svg', '.json', '.md', '.txt']);
const PACKED_MAX = 400;
const packedAssets = registerProcessLocalCache('staticFiles:packedAssets', new Map()); // etag + encoding → bytes
const packers = { br: (b) => brotliCompress(b, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 6 } }), gzip: (b) => gzip(b) };

// A script, a style or a picture of the pages. It is the same for everybody, so the browser keeps it and asks each
// time if it is still the same one ("no-cache" with an ETag): a page loads fast, and never with an old file.
async function sendAsset(req, res, ext, content) {
  const etag = `W/"${createHash('sha256').update(content).digest('base64url').slice(0, 24)}"`;
  const headers = { 'Cache-Control': 'no-cache', ETag: etag, Vary: 'Accept-Encoding' };
  const known = String(req.headers?.['if-none-match'] || '').split(',').map((t) => t.trim());
  if (known.includes(etag) || known.includes(etag.slice(2))) {
    res.writeHead(304, headers);
    return res.end();
  }
  headers['Content-Type'] = MIME_TYPES[ext] || 'application/octet-stream';
  let body = content;
  const takes = String(req.headers?.['accept-encoding'] || '');
  const encoding = PACKED_EXT.has(ext) && content.length > 1024 ? ['br', 'gzip'].find((e) => new RegExp(`\\b${e}\\b(?!;\\s*q=0(?:\\.0*)?(?:,|$))`).test(takes)) : '';
  if (encoding) {
    const key = `${encoding} ${etag}`;
    body = packedAssets.get(key) || await packers[encoding](content);
    if (!packedAssets.has(key)) {
      if (packedAssets.size >= PACKED_MAX) packedAssets.clear();
      packedAssets.set(key, body);
    }
    headers['Content-Encoding'] = encoding;
  }
  res.writeHead(200, { ...headers, 'Content-Length': body.length });
  return res.end(req.method === 'HEAD' ? '' : body);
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

// The steps that an agent reads at /agent when its user tells it to add Loop.
function agentSteps(origin) {
  const base = String(origin || '').replace(/[\s'"`\\$]/g, '').replace(/\/+$/, '');
  return `# Add Loop to this agent

Your user asked you to add Loop. Loop gives you the apps, the skills, the notes and the secrets that your user keeps there.

## Steps

1. Find your id in this list: ${INSTALLABLE_HARNESSES.join(', ')}.
2. Run this command with your id in place of AGENT. It prints a link and a code, then it waits up to 10 minutes. Run it in the background, so that you can read the link while it waits.

   \`\`\`bash
   curl -fsSL ${base}/connect.mjs | node - --agents AGENT --no-open
   \`\`\`

3. Show the link to your user at once: "Sign in to Loop here: <the link>". Say the code too, and wait.
4. When the command ends, load the new MCP server \`loop\`: restart, or reload your MCP servers. If your user must do this, say how in one line.
5. Call \`loop__search({ type: "connections" })\` and say in one line what you can use now.

## You have no terminal, or your id is not in the list

Add a Streamable HTTP MCP server with the name \`loop\` and the address ${base}/mcp. It uses OAuth: give the sign-in link to your user. If you cannot add an MCP server, tell your user to open ${base}/#agents/add.

Never ask your user for a password, a key or a token in the chat.
`;
}

// Handles CLI/release/agent-file download routes (/agent, /connect.mjs, /release.json, /install.sh, /agent-files/*, /downloads/*).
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

  // "Read useloop.sh/agent and add Loop": one sentence in the chat of any agent. The agent gets the steps; a
  // person who opens the same address gets the page that adds an agent.
  if (pathname === '/agent') {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET, HEAD' });
      return true;
    }
    if (req.headers['sec-fetch-dest'] === 'document' && req.headers['sec-fetch-user'] === '?1') {
      res.writeHead(302, { Location: '/#agents/add', 'Cache-Control': 'no-store', Vary: 'Sec-Fetch-Dest, Sec-Fetch-User', ...SECURITY_HEADERS });
      res.end();
      return true;
    }
    const text = agentSteps(origin);
    trackDistribution('agent', { bytes: Buffer.byteLength(text, 'utf8') });
    res.writeHead(200, {
      'Content-Type': 'text/markdown; charset=utf-8',
      'Cache-Control': 'no-store',
      Vary: 'Sec-Fetch-Dest, Sec-Fetch-User',
      ...SECURITY_HEADERS,
    });
    res.end(req.method === 'HEAD' ? '' : text);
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

  if (pathname === '/agent-files/loop-skill.md') {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET, HEAD' });
      return true;
    }
    const buf = await readFile(path.join(appRootDir, 'skills', 'loop', 'SKILL.md'));
    trackDistribution(pathname.slice(1), { bytes: buf.byteLength });
    res.writeHead(200, {
      'Content-Type': 'text/markdown; charset=utf-8',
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

// ---------------------------------------------------------------------------------------------------------
// The page of a Loop on this computer that is paired with a Loop: one Loop for each person
// ---------------------------------------------------------------------------------------------------------

/**
 * The address of the Loop that this computer is paired with, as a link can hold it: `https://`, or `http://`
 * on this computer itself. No user name, no password. '' for each other value.
 */
export function safePairedCloudUrl(raw) {
  let parsed;
  try {
    parsed = new URL(String(raw || '').trim());
  } catch {
    return '';
  }
  if (parsed.username || parsed.password) return '';
  const host = parsed.hostname.toLowerCase();
  const loopback = host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && loopback)) return '';
  return parsed.origin;
}

// A link of the local dashboard keeps its place after the "#" (for example "#agents/add"). The browser does
// not send that part, so the page itself sends such a visit on to the local dashboard.
const BRIDGE_SCRIPT = "if(location.hash.length>1)location.replace('/?local=1'+location.hash);";
const BRIDGE_CSP = `default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-${createHash('sha256').update(BRIDGE_SCRIPT).digest('base64')}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;

/** The page that a paired Loop on this computer shows at "/" in place of a second dashboard. */
export function pairedBridgeHtml({ cloudUrl, deviceName = '' } = {}) {
  const origin = safePairedCloudUrl(cloudUrl);
  if (!origin) return '';
  const host = escapeHtml(new URL(origin).host);
  const name = String(deviceName || '').replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, 80);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Loop</title>
<script>${BRIDGE_SCRIPT}</script>
<style>
  :root { color-scheme: light dark; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; font: 16px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f6f6f4; color: #1a1a1a; }
  main { max-width: 26rem; margin: 2rem; padding: 2rem; border-radius: 16px; background: #fff; box-shadow: 0 1px 3px rgba(0, 0, 0, .08); text-align: center; }
  h1 { margin: 0 0 .5rem; font-size: 1.35rem; font-weight: 650; }
  p { margin: 0 0 1.5rem; color: #5c5c5c; }
  .open { display: inline-block; padding: .7rem 1.6rem; border-radius: 999px; background: #1a1a1a; color: #fff; font-weight: 600; text-decoration: none; }
  .open:hover, .open:focus-visible { background: #000; }
  .local { display: block; margin-top: 1.25rem; font-size: .85rem; color: #8a8a8a; }
  @media (prefers-color-scheme: dark) {
    body { background: #111; color: #f2f2f2; }
    main { background: #1b1b1b; box-shadow: none; }
    p { color: #a8a8a8; }
    .open { background: #f2f2f2; color: #111; }
    .open:hover, .open:focus-visible { background: #fff; }
  }
</style>
</head>
<body>
<main>
  <h1>This computer is paired with your Loop</h1>
  <p>${name ? `${escapeHtml(name)} is in your Loop at ${host}.` : `Your Loop is at ${host}.`} Your apps, agents, skills and secrets are there.</p>
  <a class="open" id="open-loop" href="${escapeHtml(`${origin}/`)}">Open Loop</a>
  <a class="local" id="open-local" href="/?local=1">Open standalone local dashboard</a>
</main>
</body>
</html>
`;
}

// Sends that page. False when the address of the paired Loop is not safe to show: the caller then sends the
// local dashboard as before.
function sendPairedBridgePage(req, res, { cloudUrl, deviceName = '' } = {}) {
  const html = pairedBridgeHtml({ cloudUrl, deviceName });
  if (!html) return false;
  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': BRIDGE_CSP,
    ...SECURITY_HEADERS,
  });
  res.end(req.method === 'HEAD' ? '' : html);
  return true;
}

// Handles non-API web UI and static file requests (/p/*, /s/*, /profiles, /invite/*, /inspector*, /, static assets).
export async function handlePublicWebPages(req, res, {
  pathname,
  url,
  publicOrigin = '',
  legacy,
  hosted,
  authApp: givenAuthApp = null,
  clerkApp = null, // the old name of authApp
  people,
  inviteStore,
  shareLinks = null,
  blobConnectOrigin = null,
  posthogMeta = '',
  pairedCloud = null,
}) {
  if (hasUnsafeRawUrlPrefix(req)) {
    return sendJson(res, 400, { error: 'Invalid request path.' });
  }
  // A Loop on this computer that is paired with a Loop: a plain visit of "/" gets the way to that Loop, not a
  // second dashboard. Only the page itself: an address with a query ("/?local=1", "/?loop-device=<code>")
  // and each other path are served as before.
  if (!hosted && pairedCloud?.cloudUrl && pathname === '/' && !url.search && (req.method === 'GET' || req.method === 'HEAD')) {
    if (sendPairedBridgePage(req, res, pairedCloud)) return undefined;
  }
  const trimmedPath = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
  if (req.method === 'GET' || req.method === 'HEAD') {
    const redirectTo = FRIENDLY_APP_REDIRECTS.get(trimmedPath)
      || (FRIENDLY_AUTH_REDIRECTS.has(trimmedPath) ? (legacy ? '/' : FRIENDLY_AUTH_REDIRECTS.get(trimmedPath)) : null);
    if (redirectTo) {
      res.writeHead(302, { Location: redirectTo, 'Cache-Control': 'no-store', ...SECURITY_HEADERS });
      return res.end();
    }
  }
  const originRewrite = publicOrigin ? (text) => rewritePublicOriginText(text, publicOrigin) : null;
  const authApp = givenAuthApp || clerkApp;
  if (pathname === WEBAUTHN_BUNDLE_PATH) return await serveWebauthnBundle(req, res);
  if (people && cloud?.people?.peopleInviteIdFromPath?.(pathname) && (req.method === 'GET' || req.method === 'HEAD')) {
    return await servePublic(req, res, '/people-join.html', authApp, { posthogMeta });
  }
  if (!people && pathname === '/p/' && (req.method === 'GET' || req.method === 'HEAD')) {
    return await servePublic(req, res, '/people-join.html', authApp, { posthogMeta });
  }
  const sharePathMatch = /^\/s\/([^/]+)\/?$/.exec(pathname);
  if (sharePathMatch && (req.method === 'GET' || req.method === 'HEAD')) {
    // Only a link that its owner shows to everybody may be in a search engine.
    const link = shareLinks?.links.get(sharePathMatch[1]);
    if (!link?.on || !link.listed) res.setHeader('X-Robots-Tag', 'noindex');
    return await servePublic(req, res, '/share.html', authApp, { posthogMeta });
  }
  // The public catalog (lib/public-catalog.mjs): /catalog, /catalog/apps/<id>, /catalog/skills/<owner>/<name>, …
  if (/^\/catalog(?:\/[a-z0-9-]+){0,3}\/?$/.test(pathname) && (req.method === 'GET' || req.method === 'HEAD')) {
    return await servePublic(req, res, '/catalog.html', authApp, { posthogMeta });
  }
  if (/^\/profiles\/?$/.test(pathname) && shareLinks?.page) {
    return await servePublic(req, res, '/profiles.html', authApp, { posthogMeta });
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
    return await servePublic(req, res, '/invite.html', authApp, { transformHtml, posthogMeta });
  }
  if ((pathname === '/inspector' || pathname === '/inspector/') && (req.method === 'GET' || req.method === 'HEAD')) {
    // Never inject PostHog into MCP Inspector (displays raw wire payloads and elicitations).
    return await servePublic(req, res, '/inspector.html', authApp);
  }
  if (!legacy && pathname === '/' && !url.search && (req.method === 'GET' || req.method === 'HEAD') && !(await hasLiveAccountSession(req, authApp))) {
    // The page for people says nothing about how to connect, so an agent gets the page for agents.
    if (wantsMarkdown(req)) return await servePublic(req, res, '/llms.txt', authApp, { contentType: MIME_TYPES['.md'], transformText: originRewrite });
    return await servePublic(req, res, '/landing.html', authApp, { transformHtml: originRewrite, posthogMeta });
  }
  if ((pathname === '/llms.txt' || pathname === '/agent-setup.md') && (req.method === 'GET' || req.method === 'HEAD')) {
    return await servePublic(req, res, pathname, authApp, { transformText: originRewrite });
  }
  if (isHiddenPublicHtmlPath(pathname)) {
    return await sendNotFound(req, res, pathname, authApp);
  }
  return await servePublic(req, res, pathname, authApp, { blobConnectOrigin, posthogMeta });
}
