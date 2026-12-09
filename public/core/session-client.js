// Unified auth-aware HTTP transport, prefetch cache, and session reset registry.

export const DEFAULT_PREFETCH_MS = 10000;

export const DEFAULT_PAGE_DATA = Object.freeze({
  home: ['/api/overview'],
  agents: ['/api/agents', '/api/activity?limit=50'],
  vault: ['/api/vault', '/api/policies'],
  connections: ['/api/mcps'],
  skills: ['/api/skills'],
  settings: ['/api/settings'],
});

export function createSessionClient({
  getAuth,
  getActiveClerkSession = () => null,
  getClerk = () => null,
  getClerkSessionToken = async () => '',
  getShownSection = () => '',
  getOrigin = () => (typeof location !== 'undefined' ? location.origin : 'http://127.0.0.1'),
  fetchImpl = (...args) => fetch(...args),
  onLockDashboard = () => {},
  onSessionExpired = () => {},
  onOAuthStart = () => {},
  prefetchMap = DEFAULT_PAGE_DATA,
  prefetchTtlMs = DEFAULT_PREFETCH_MS,
} = {}) {
  const prefetched = new Map(); // url -> { at, promise }
  const resetHooks = new Set();

  function clearPrefetch() {
    prefetched.clear();
  }

  function registerResetHook(fn) {
    if (typeof fn !== 'function') return () => {};
    resetHooks.add(fn);
    return () => resetHooks.delete(fn);
  }

  function runResetHooks(reason = 'reset') {
    prefetched.clear();
    for (const fn of resetHooks) {
      try {
        fn(reason);
      } catch {
        // One failing module reset must never block other modules from clearing state.
      }
    }
  }

  function assertSafeClerkApiUrl(url) {
    const origin = getOrigin();
    const target = new URL(url, origin);
    if (target.origin !== origin || !target.pathname.startsWith('/api/')) {
      throw new Error('Invalid Loop API URL');
    }
  }

  function apiRouteGroup(rawUrl) {
    try {
      const p = String(rawUrl || '').split('?')[0];
      if (!p.startsWith('/api/')) return '';
      if (p === '/api/vault' || p.startsWith('/api/vault/')) return '';
      const seg = p.slice('/api/'.length).split('/')[0] || '';
      return /^[a-z0-9_-]{1,32}$/i.test(seg) ? `/api/${seg.toLowerCase()}` : '/api/other';
    } catch {
      return '';
    }
  }

  let lastSlowApiAt = 0;

  async function requestJson(url, opts = {}) {
    const { _authRetried = false, ...fetchOpts } = opts;
    const reqStart = typeof performance !== 'undefined' && typeof performance.now === 'function' ? performance.now() : Date.now();
    const headers = { ...(fetchOpts.headers || {}) };
    if (fetchOpts.body !== undefined && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const auth = getAuth();
    const appMode = auth?.mode === 'clerk';
    const sessionId = getActiveClerkSession();
    const clerk = getClerk();
    if (appMode) {
      assertSafeClerkApiUrl(url);
      if (!auth.signedIn || !sessionId || clerk?.session?.id !== sessionId) {
        throw new Error('Sign-in required');
      }
      try {
        headers.Authorization = `Bearer ${await getClerkSessionToken(sessionId, _authRetried ? { skipCache: true } : undefined)}`;
      } catch {
        if (auth.signedIn && sessionId === getActiveClerkSession()) {
          runResetHooks('auth_failed');
          onLockDashboard();
        }
        throw new Error('Could not verify sign-in');
      }
    }
    const res = await fetchImpl(url, {
      ...fetchOpts,
      ...(appMode ? { credentials: 'same-origin', cache: 'no-store', redirect: 'error' } : {}),
      headers,
    });
    const data = await res.json().catch(() => ({}));
    if (appMode && (!getAuth()?.signedIn || sessionId !== getActiveClerkSession() || sessionId !== getClerk()?.session?.id)) {
      throw new Error('The active session has changed');
    }
    if (res.status === 401 && data.auth === 'required') {
      if (appMode && !_authRetried && sessionId && sessionId === getActiveClerkSession() && sessionId === getClerk()?.session?.id) {
        return requestJson(url, { ...fetchOpts, _authRetried: true });
      }
      runResetHooks('unauthorized');
      globalThis.window?.__loopAnalytics?.trackError('api_session_expired', { http_status: 401 });
      if (appMode) onLockDashboard();
      else onSessionExpired();
    }
    const durationMs = Math.round(
      (typeof performance !== 'undefined' && typeof performance.now === 'function' ? performance.now() : Date.now()) - reqStart,
    );
    const routeGroup = apiRouteGroup(url);
    if (!res.ok) {
      if (routeGroup) {
        if (res.status >= 500) {
          globalThis.window?.__loopAnalytics?.trackError('api_http_5xx', {
            http_status: res.status,
            pathname_group: routeGroup,
            duration_ms: durationMs,
          });
        } else if (res.status >= 400 && res.status !== 401) {
          globalThis.window?.__loopAnalytics?.track('browser_api_error', {
            http_status: res.status,
            pathname_group: routeGroup,
            method: String(fetchOpts.method || 'GET').toUpperCase(),
            duration_ms: durationMs,
          });
        }
      }
      const err = new Error(data.error || `Request failed (HTTP ${res.status})`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    if (routeGroup && durationMs >= 2000) {
      const now = Date.now();
      if (now - lastSlowApiAt >= 15_000) {
        lastSlowApiAt = now;
        globalThis.window?.__loopAnalytics?.track('browser_api_slow', {
          pathname_group: routeGroup,
          method: String(fetchOpts.method || 'GET').toUpperCase(),
          duration_ms: durationMs,
        });
      }
    }
    return data;
  }

  async function streamFetch(url, opts = {}) {
    const { _authRetried = false, ...fetchOpts } = opts;
    const headers = { ...(fetchOpts.headers || {}) };
    if (fetchOpts.body !== undefined && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const auth = getAuth();
    const appMode = auth?.mode === 'clerk';
    const sessionId = getActiveClerkSession();
    const clerk = getClerk();
    if (appMode) {
      assertSafeClerkApiUrl(url);
      if (!auth.signedIn || !sessionId || clerk?.session?.id !== sessionId) {
        throw new Error('Sign-in required');
      }
      try {
        headers.Authorization = `Bearer ${await getClerkSessionToken(sessionId, _authRetried ? { skipCache: true } : undefined)}`;
      } catch {
        if (getAuth()?.signedIn && sessionId === getActiveClerkSession()) {
          runResetHooks('auth_failed');
          onLockDashboard();
        }
        throw new Error('Could not verify sign-in');
      }
    }
    const res = await fetchImpl(url, {
      ...fetchOpts,
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      headers,
    });
    if (appMode && (!getAuth()?.signedIn || sessionId !== getActiveClerkSession() || sessionId !== getClerk()?.session?.id)) {
      res.body?.cancel?.().catch?.(() => {});
      throw new Error('The active session has changed');
    }
    if (res.status === 401) {
      if (appMode && !_authRetried && sessionId && sessionId === getActiveClerkSession() && sessionId === getClerk()?.session?.id) {
        res.body?.cancel?.().catch?.(() => {});
        return streamFetch(url, { ...fetchOpts, _authRetried: true });
      }
      if (!appMode || (getAuth()?.signedIn && sessionId === getActiveClerkSession())) {
        runResetHooks('unauthorized');
        globalThis.window?.__loopAnalytics?.trackError('api_session_expired', { http_status: 401 });
        if (appMode) onLockDashboard();
        else onSessionExpired();
      }
    } else if (res.status >= 500) {
      globalThis.window?.__loopAnalytics?.trackError('api_http_5xx', { http_status: res.status });
    }
    return res;
  }

  async function api(url, opts = {}) {
    if ((opts.method || 'GET').toUpperCase() !== 'GET') {
      prefetched.clear();
      if (url.endsWith('/oauth/start')) onOAuthStart();
    } else {
      const early = prefetched.get(url);
      prefetched.delete(url);
      if (early && Date.now() - early.at < prefetchTtlMs) return early.promise;
    }
    return requestJson(url, opts);
  }

  function prefetchPage(link) {
    const auth = getAuth();
    if (!auth?.signedIn || auth.mode === 'clerk') return;
    const page = (link?.getAttribute?.('href') || '').replace(/^#\/?/, '').split(/[/?]/)[0].toLowerCase();
    if (!Object.hasOwn(prefetchMap, page) || page === getShownSection()) return;
    for (const url of prefetchMap[page]) {
      const early = prefetched.get(url);
      if (early && Date.now() - early.at < prefetchTtlMs) continue;
      const promise = requestJson(url);
      promise.catch(() => {}); // an unused early request that fails is not an error
      prefetched.set(url, { at: Date.now(), promise });
    }
  }

  return {
    api,
    requestJson,
    streamFetch,
    prefetchPage,
    clearPrefetch,
    registerResetHook,
    runResetHooks,
  };
}
