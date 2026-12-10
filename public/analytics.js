// First-party PostHog browser bootstrap for hosted Loop Cloud and Local Loop.
// Inactive unless the server injected <meta name="loop-posthog" content='{"key":"...","host":"/ph"}'>.
// Enables full product and diagnostic capture (Session Replay, Autocapture, Dead/Rage Clicks,
// Core Web Vitals, and scrubbed Error Tracking) while strictly excluding Vault pages, Vault PINs,
// payment cards, passwords, and credential inputs via ph-no-record / ph-no-capture / maskAllInputs.

const STRIP_QUERY_KEYS = new Set([
  'loop-oauth',
  'loop-device',
  't',
  'token',
  'session_id',
  'code',
  'state',
  'iss',
  'url',
  'title',
  'text',
  'csp',
  'oauth_code',
  'oauth_state',
  'oauth_iss',
  'capture',
  'key',
  'secret',
  'q',
  'focus',
  'id',
  'conn',
  'signin',
  'forAgent',
  'agent',
  'record',
  'change',
]);

const DYNAMIC_PATH_RULES = [
  [/^\/j\/[^/]+(\/.*)?$/i, '/j/:code$1'],
  [/^\/t\/[^/]+(\/.*)?$/i, '/t/:code$1'],
  [/^\/p\/[^/]+(\/.*)?$/i, '/p/:id$1'],
  [/^\/a\/[^/]+(\/.*)?$/i, '/a/:id$1'],
  [/^\/s\/[^/]+(\/.*)?$/i, '/s/:id$1'],
  [/^\/invite\/[^/]+(\/.*)?$/i, '/invite/:slug$1'],
  [/^\/vault\/intake\/[^/]+(\/.*)?$/i, '/vault/intake/:id$1'],
  [/^\/w\/[0-9a-f]{64}(\/.*)?$/i, '/w/:id$1'],
];

// The addresses of the dashboard: #section/word. Only these words stay. Anything else after the first slash is an id
// or a name (#vault/<secret>, #memory/<note>, #settings/people/<email>), and after "=" is a whole file (#install=…).
const HASH_WORDS = new Set([
  'add', 'found', 'own', 'text', 'computers', 'add-computer', 'computer', 'place', 'new', 'edit',
  'you', 'look', 'people', 'pin', 'rules', 'places', 'stop', 'plan', 'invite', 'enterprise', 'data', 'developers', 'help',
  'tools', 'memory', 'agent', 'trial', 'ready',
]);
function plainHash(base) {
  const [first, ...rest] = base.replace(/^#\/?/, '').split('=')[0].split('/');
  if (!/^[a-z][a-z0-9_-]{0,31}$/i.test(first)) return '';
  return `#${[first, ...rest.filter(Boolean).map((word) => (HASH_WORDS.has(word.toLowerCase()) ? word.toLowerCase() : ':id'))].join('/')}`;
}

const SENSITIVE_PROP_RE = /token|secret|password|pin|cookie|auth|email|phone|key|value|query|body|content|args|result|snippet/i;
const VAULT_PATH_RE = /^\/vault(?:\/|$)/i;
const VAULT_HASH_RE = /^#\/?vault(?:[/?]|$)|^#\/?settings(?:\/pin(?:[/?]|$)|\?[^#]*\btab=vault\b)/i;
const SECRET_HASH_PATH_RE = /^\/(?:a|p|s|invite|agent-link|people-join)(?:\/|\.html|$)/i;
const SECRET_PAGE_PATH_RE = /^\/(?:a|p|s|invite|agent-link|people-join|vault)(?:\/|\.html|$)/i;

export function isSecretBearingPath(pathname) {
  return SECRET_PAGE_PATH_RE.test(String(pathname || ''));
}

export function isVaultLocation(rawUrl) {
  try {
    const baseOrigin = typeof location !== 'undefined' ? location.origin : 'https://useloop.sh';
    const u = new URL(String(rawUrl || ''), baseOrigin);
    if (VAULT_PATH_RE.test(u.pathname)) return true;
    if (VAULT_HASH_RE.test(u.hash)) return true;
    return false;
  } catch {
    return false;
  }
}

function scrubExceptionList(list) {
  if (!Array.isArray(list)) return;
  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    if (typeof item.value === 'string') item.value = scrubMessage(item.value);
    const frames = item.stacktrace?.frames;
    if (Array.isArray(frames)) {
      for (const frame of frames) {
        if (!frame || typeof frame !== 'object') continue;
        if (typeof frame.filename === 'string') frame.filename = sanitizeUrl(frame.filename);
        if (typeof frame.abs_path === 'string') frame.abs_path = sanitizeUrl(frame.abs_path);
      }
    }
  }
}

function touchesVaultElement(elements) {
  if (!Array.isArray(elements)) return false;
  for (const el of elements) {
    if (!el || typeof el !== 'object') continue;
    const cls = String(el.attr__class || el.classes?.join?.(' ') || '').toLowerCase();
    const id = String(el.attr__id || '').toLowerCase();
    const name = String(el.attr__name || '').toLowerCase();
    if (
      cls.includes('ph-no-capture') ||
      cls.includes('ph-no-record') ||
      cls.includes('vault') ||
      cls.includes('reveal-box') ||
      cls.includes('payment') ||
      id.includes('vault') ||
      id.includes('password-form') ||
      id.includes('payment-form') ||
      name === 'password' ||
      name === 'cvv' ||
      name === 'pin'
    ) {
      return true;
    }
  }
  return false;
}

function scrubMessage(raw) {
  return String(raw || '')
    .replace(/\bBearer\s+\S+/gi, 'Bearer [redacted]')
    .replace(/\bloop_(?:rt_|rc_|enr_)?[A-Za-z0-9_-]{8,}\b/g, '[redacted]')
    .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, '[redacted]')
    .replace(/https?:\/\/[^\s"'<>]+/gi, (m) => {
      try {
        const u = new URL(m);
        return `${u.origin}${sanitizePath(u.pathname)}`;
      } catch {
        return '[url]';
      }
    })
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .trim()
    .slice(0, 160);
}

export function sanitizePath(pathname) {
  let out = String(pathname || '/');
  for (const [re, rep] of DYNAMIC_PATH_RULES) {
    if (re.test(out)) {
      out = out.replace(re, rep);
      break;
    }
  }
  return out;
}

export function sanitizeHash(rawHash, pathname = typeof location !== 'undefined' ? location.pathname : '') {
  const hash = String(rawHash || '');
  if (!hash || hash === '#') return '';
  // Drop raw hash capability codes on /a/:id#<code>, /p/:id#<code>, /j/:code#..., /p/#s1.<payload>,
  // loop_* tokens, and Clerk #/... fragments.
  if (
    /^#s1\./i.test(hash) ||
    /^#\/(?:factor|verify|sso-callback)/i.test(hash) ||
    /^#loop_(?:rt_|rc_|enr_)?[A-Za-z0-9_-]{8,}/i.test(hash)
  ) {
    return '';
  }
  if (SECRET_HASH_PATH_RE.test(String(pathname || ''))) return '';
  const qIdx = hash.indexOf('?');
  const base = plainHash(qIdx === -1 ? hash : hash.slice(0, qIdx));
  if (qIdx === -1 || !base) return base;
  const kept = new URLSearchParams();
  const params = new URLSearchParams(hash.slice(qIdx + 1));
  for (const [k, v] of params.entries()) {
    if (STRIP_QUERY_KEYS.has(k)) continue;
    if (k === 'tab' || k === 'panel' || k === 'add' || k === 'checkout' || k === 'upgrade') {
      kept.set(k, v.slice(0, 40));
    }
  }
  const qs = kept.toString();
  return qs ? `${base}?${qs}` : base;
}

export function sanitizeUrl(rawUrl) {
  try {
    const baseOrigin = typeof location !== 'undefined' ? location.origin : 'https://useloop.sh';
    const u = new URL(String(rawUrl || ''), baseOrigin);
    const cleanPath = sanitizePath(u.pathname);
    const cleanParams = new URLSearchParams();
    for (const [k, v] of u.searchParams.entries()) {
      if (STRIP_QUERY_KEYS.has(k)) continue;
      if (k === 'loop-auth' || k === 'interest' || k === 'format' || k === 'kind' || k === 'utm_source' || k === 'utm_medium' || k === 'utm_campaign') {
        cleanParams.set(k, v.slice(0, 64));
      }
    }
    const qs = cleanParams.toString();
    const cleanHash = sanitizeHash(u.hash, u.pathname);
    return `${u.origin}${cleanPath}${qs ? `?${qs}` : ''}${cleanHash}`;
  } catch {
    return '';
  }
}

function sanitizeEventProps(props) {
  const out = {};
  if (!props || typeof props !== 'object' || Array.isArray(props)) return out;
  for (const [k, v] of Object.entries(props)) {
    if (!k || k.length > 64 || SENSITIVE_PROP_RE.test(k)) continue;
    if (typeof v === 'boolean') out[k] = v;
    else if (typeof v === 'number' && Number.isFinite(v)) out[k] = Math.round(v * 1000) / 1000;
    else if (typeof v === 'string') out[k] = scrubMessage(v).slice(0, 120);
  }
  return out;
}

function readBootstrapConfig() {
  if (typeof document === 'undefined') return null;
  const meta = document.querySelector('meta[name="loop-posthog"]');
  if (!meta) return null;
  try {
    const parsed = JSON.parse(meta.getAttribute('content') || '');
    if (
      parsed &&
      typeof parsed.key === 'string' &&
      parsed.key.trim() &&
      typeof parsed.host === 'string' &&
      parsed.host.startsWith('/')
    ) {
      return { key: parsed.key.trim(), host: parsed.host.replace(/\/+$/, '') };
    }
  } catch {
    return null;
  }
  return null;
}

const config = readBootstrapConfig();
const isDashboard = typeof document !== 'undefined' && (
  Boolean(document.getElementById('main') && document.querySelector('nav.ld-d')) ||
  location.pathname === '/save'
);

let client = null;
let ready = false;
let lastPageKey = '';
let lastErrorAt = 0;
let pausedForVault = false;
const pendingOps = [];
const MAX_PENDING_OPS = 40;

function syncSessionRecordingForRoute() {
  if (!client || typeof location === 'undefined') return;
  const secretPage = isSecretBearingPath(location.pathname);
  const onVault = isVaultLocation(location.href);
  if (secretPage || onVault) {
    if (typeof client.sessionRecordingStarted === 'function' ? client.sessionRecordingStarted() : !secretPage) {
      pausedForVault = !secretPage;
      try { client.stopSessionRecording?.(); } catch { /* ignore */ }
    }
    return;
  }
  if (pausedForVault) {
    pausedForVault = false;
    try { client.startSessionRecording?.(); } catch { /* ignore */ }
  }
}

function enqueueOrRun(fn) {
  if (!config) return;
  if (ready && client) {
    try { fn(client); } catch { /* ignore */ }
    return;
  }
  if (pendingOps.length < MAX_PENDING_OPS) pendingOps.push(fn);
}

export function track(event, props = {}) {
  if (!config || typeof event !== 'string' || !event) return;
  const clean = sanitizeEventProps(props);
  enqueueOrRun((ph) => ph.capture(event, clean));
}

export function identify(analyticsId, props = {}) {
  if (!config || typeof analyticsId !== 'string' || !analyticsId.trim()) return;
  const id = analyticsId.trim().slice(0, 96);
  const clean = sanitizeEventProps(props);
  enqueueOrRun((ph) => {
    if (typeof ph.get_distinct_id === 'function' && ph.get_distinct_id() === id) return;
    ph.identify(id, clean);
  });
}

export function reset() {
  if (!config) return;
  enqueueOrRun((ph) => ph.reset());
}

export function pageview(virtualKey = '', extraProps = {}) {
  if (!config) return;
  syncSessionRecordingForRoute();
  const rawHref = typeof location !== 'undefined' ? location.href : '';
  if (isVaultLocation(rawHref) || /^#?vault(?:[/?]|$)|^#?settings(?:\/pin|\?tab=vault)$/i.test(String(virtualKey || ''))) {
    return;
  }
  const cleanUrl = sanitizeUrl(rawHref);
  const key = virtualKey || cleanUrl;
  if (!key || key === lastPageKey) return;
  lastPageKey = key;
  const cleanProps = {
    ...sanitizeEventProps(extraProps),
    $current_url: cleanUrl,
    $pathname: sanitizePath(typeof location !== 'undefined' ? location.pathname : '/'),
    ...(virtualKey ? { route_key: String(virtualKey).slice(0, 80) } : {}),
  };
  enqueueOrRun((ph) => ph.capture('$pageview', cleanProps));
}

export function trackError(kind, details = {}) {
  if (!config) return;
  if (typeof location !== 'undefined' && isVaultLocation(location.href)) return;
  const now = Date.now();
  if (now - lastErrorAt < 5_000) return;
  lastErrorAt = now;
  track('browser_error', {
    error_kind: String(kind || 'runtime_error').slice(0, 64),
    pathname: sanitizePath(typeof location !== 'undefined' ? location.pathname : '/'),
    ...details,
  });
}

function loadPosthogBundle(cfg) {
  if (typeof document === 'undefined' || typeof window === 'undefined') return;
  const pathOnLoad = typeof location !== 'undefined' ? location.pathname : '';
  const disableRecording = isSecretBearingPath(pathOnLoad) || (typeof location !== 'undefined' && isVaultLocation(location.href));
  const script = document.createElement('script');
  script.src = `${cfg.host}/static/array.js`;
  script.async = true;
  script.onload = () => {
    const ph = window.posthog;
    if (!ph || typeof ph.init !== 'function') return;
    ph.init(cfg.key, {
      api_host: cfg.host,
      // localStorage (no cookies): one anonymous ID per browser, so each new tab does not make a new person
      // that identify() then merges (PostHog caps merged IDs per person and drops events past the cap).
      persistence: 'localStorage',
      person_profiles: 'identified_only',
      autocapture: true,
      rageclick: true,
      capture_dead_clicks: true,
      capture_performance: true,
      capture_exceptions: true,
      capture_pageview: false,
      capture_pageleave: true,
      disable_session_recording: disableRecording,
      session_recording: {
        maskAllInputs: true,
        blockClass: 'ph-no-record',
        ignoreClass: 'ph-no-capture',
        maskTextClass: 'ph-mask',
        recordCrossOriginIframes: false,
        recordCanvas: false,
        recordHeaders: false,
        recordBody: false,
      },
      disable_surveys: true,
      enable_heatmaps: true,
      disable_external_dependency_loading: false,
      respect_dnt: true,
      before_send: (event) => {
        if (!event || !event.properties) return event;
        const p = event.properties;
        const rawUrl = typeof p.$current_url === 'string' ? p.$current_url : (typeof location !== 'undefined' ? location.href : '');
        const isVault = isVaultLocation(rawUrl);
        let eventPath = typeof location !== 'undefined' ? location.pathname : '';
        try {
          eventPath = new URL(String(rawUrl || ''), typeof location !== 'undefined' ? location.origin : 'https://useloop.sh').pathname;
        } catch { /* keep eventPath */ }
        const isSecretPath = isSecretBearingPath(eventPath);
        // Never send session replay snapshots on secret-bearing pages or Vault routes,
        // nor automatic/non-essential $ events on Vault routes or Vault/secret elements.
        if (
          (isSecretPath && event.event === '$snapshot') ||
          (isVault && typeof event.event === 'string' && event.event.startsWith('$')) ||
          touchesVaultElement(event.$elements || p.$elements)
        ) {
          return null;
        }
        if (typeof p.$current_url === 'string') p.$current_url = sanitizeUrl(p.$current_url);
        if (typeof p.$referrer === 'string' && p.$referrer) p.$referrer = sanitizeUrl(p.$referrer);
        if (typeof p.$initial_referrer === 'string' && p.$initial_referrer) p.$initial_referrer = sanitizeUrl(p.$initial_referrer);
        if (typeof p.$initial_current_url === 'string') p.$initial_current_url = sanitizeUrl(p.$initial_current_url);
        if (typeof p.$pathname === 'string') p.$pathname = sanitizePath(p.$pathname);
        if (Array.isArray(p.$exception_list)) scrubExceptionList(p.$exception_list);
        return event;
      },
    });
    client = ph;
    ready = true;
    syncSessionRecordingForRoute();
    while (pendingOps.length > 0) {
      const fn = pendingOps.shift();
      try { fn(ph); } catch { /* ignore */ }
    }
  };
  script.onerror = () => {
    pendingOps.length = 0;
  };
  document.head.appendChild(script);
}

const api = Object.freeze({
  enabled: Boolean(config),
  track,
  identify,
  reset,
  pageview,
  trackError,
  sanitizeUrl,
  sanitizeHash,
});

if (typeof window !== 'undefined') {
  window.__loopAnalytics = api;
}

if (config && typeof window !== 'undefined') {
  window.addEventListener('hashchange', syncSessionRecordingForRoute);
  window.addEventListener('error', (ev) => {
    let source = 'unknown';
    if (ev?.filename) {
      try { source = sanitizePath(new URL(ev.filename, location.origin).pathname); } catch { source = 'unknown'; }
    }
    trackError('uncaught_error', {
      source,
      line: Number(ev?.lineno) || 0,
    });
  });
  window.addEventListener('unhandledrejection', (ev) => {
    const status = Number(ev?.reason?.status) || 0;
    trackError('unhandled_rejection', {
      ...(status ? { http_status: status } : {}),
      error_code: typeof ev?.reason?.code === 'string' ? ev.reason.code.slice(0, 48) : 'UNHANDLED',
    });
  });
  loadPosthogBundle(config);
  if (!isDashboard) {
    pageview();
  }
}

export default api;
