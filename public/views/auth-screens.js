// Authentication screens, OAuth callback error formatting, instant upstream sign-in,
// sign-out workflow, and #connections OAuth return route handling.

import { esc } from '../core/utils.js';
import { SIGN_IN_PATH, mountClerkAuth, signUpPage, withAuthTimeout } from '../clerk-app.js';
import { openAddConnectionPopup, openConnectionOnHome, openConnectionPopup, postSignInSummary } from '../connection-popup.js';

// Explicit allowlist for OAuth callback errors (G7-11). Never echo attacker-controlled URL text.
export const OAUTH_ERROR_DEFAULT = 'Sign-in could not be completed. Try again.';
export const OAUTH_ERROR_MESSAGES = Object.freeze({
  expired: 'This sign-in session expired. Start sign-in again.',
  denied: 'Sign-in was canceled or denied by the provider.',
  access_denied: 'Sign-in was canceled or denied by the provider.',
  invalid_request: 'The sign-in request was invalid. Try again.',
  issuer_mismatch: 'The provider identity did not match. Sign-in was blocked for your safety.',
  state_mismatch: 'The sign-in state did not match or expired. Start sign-in again.',
  invalid_state: 'The sign-in state did not match or expired. Start sign-in again.',
  token_exchange_failed: 'Could not complete token exchange with the provider. Try again.',
  callback_failed: 'The sign-in callback could not be verified. Try again.',
  not_found: 'The connection for this sign-in could not be found.',
  unauthorized: 'You are not authorized to complete this sign-in.',
  unauthorized_client: 'This client is not authorized by the provider.',
  server_error: 'The sign-in provider reported an error. Try again later.',
  temporarily_unavailable: 'The sign-in provider is temporarily unavailable. Try again later.',
  invalid_scope: 'The requested permissions were rejected by the provider.',
  invalid_client: 'Provider client registration was rejected. Try signing in again.',
  invalid_grant: 'The sign-in code was rejected or already used. Start sign-in again.',
  unsupported_response_type: 'The sign-in provider does not support this sign-in method.',
  discovery_failed: 'Sign-in finished, but tool discovery failed. Retry discovery in Loop.',
  oauth_failed: 'Sign-in could not be completed. Try again.',
});

export function formatOAuthError(rawCode) {
  if (typeof rawCode !== 'string') return OAUTH_ERROR_DEFAULT;
  const code = rawCode.trim().toLowerCase();
  if (!code || !/^[a-z0-9_-]{1,64}$/.test(code)) return OAUTH_ERROR_DEFAULT;
  return Object.hasOwn(OAUTH_ERROR_MESSAGES, code) ? OAUTH_ERROR_MESSAGES[code] : OAUTH_ERROR_DEFAULT;
}

export function classifyOAuthFinishError(err) {
  const msg = String(err?.message || '').toLowerCase();
  if (!msg) return 'oauth_failed';
  if (msg.includes('issuer')) return 'issuer_mismatch';
  if (msg.includes('expired')) return 'expired';
  if (msg.includes('state')) return 'state_mismatch';
  if (msg.includes('not found')) return 'not_found';
  if (msg.includes('unauthorized') || msg.includes('forbidden')) return 'unauthorized';
  if (msg.includes('token')) return 'token_exchange_failed';
  if (msg.includes('denied') || msg.includes('cancel')) return 'access_denied';
  if (msg.includes('callback')) return 'callback_failed';
  return 'oauth_failed';
}

// Upstream sign-in pages may only be opened over https, or over http on this computer.
export function safeSignInAuthorizeUrl(raw) {
  let target;
  try {
    target = new URL(String(raw || ''));
  } catch {
    throw new Error('Invalid sign-in address.');
  }
  const host = target.hostname.toLowerCase();
  const loopback = host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
  if (target.protocol === 'https:' || (target.protocol === 'http:' && loopback)) return target;
  throw new Error('The sign-in page is not a secure (https) address.');
}

export async function startInstantSignIn(connId, { triggerBtn = null, onFallback = null } = {}, { api, toast }) {
  const prevText = triggerBtn ? triggerBtn.textContent : '';
  if (triggerBtn) {
    triggerBtn.disabled = true;
    triggerBtn.textContent = 'Signing in…';
  }
  try {
    const res = await api(`/api/mcps/${encodeURIComponent(connId)}/oauth/start`, { method: 'POST' });
    const target = safeSignInAuthorizeUrl(res?.authorizeUrl);
    location.href = target.href;
    return true;
  } catch (err) {
    if (triggerBtn) {
      triggerBtn.disabled = false;
      triggerBtn.textContent = prevText || 'Sign in';
    }
    if (err?.status === 503) {
      toast(err.message || 'Could not reach server to start sign-in.', 'err');
      return false;
    }
    if (typeof onFallback === 'function') {
      onFallback(err);
      return false;
    }
    toast(err.message || 'Could not start sign-in.', 'err');
    return false;
  }
}

// The parts of a #connections?conn=<id> link that only change what the popup shows first:
// repair=1 opens the repair view, forAgent=<agentId> shows the "Turn on and allow <agent>" bar.
// Neither changes anything until the owner clicks.
export function connectionDeepLinkOptions(params) {
  const get = (name) => (params && typeof params.get === 'function' ? params.get(name) : null);
  const out = {};
  if (get('repair') === '1') out.repair = true;
  const forAgent = String(get('forAgent') || '').trim();
  if (forAgent && forAgent.length <= 120 && /^[A-Za-z0-9_.:-]+$/.test(forAgent)) out.forAgent = forAgent;
  return out;
}

export function renderAuthScreen(root, { auth, api, toast, render }) {
  const isSetup = !auth.setUp;
  root.innerHTML = `
    <section class="hero">
      <h1>${isSetup ? 'Create your Loop password' : 'Sign in'}</h1>
      <p class="intro">${isSetup
        ? 'This password protects your Loop dashboard sign-in, your saved secrets and your Guard approvals. Your agents never get it. Loop cannot recover this password, so keep it somewhere safe.'
        : 'Enter your Loop password to sign in to your dashboard.'}</p>
    </section>
    <section class="card ph-no-record ph-no-capture">
      <form id="auth-form" class="form-grid" method="post">
        <label class="field">
          <span class="lbl">Password</span>
          <input name="password" type="password" required ${isSetup ? 'minlength="8" autocomplete="new-password"' : 'autocomplete="current-password"'} autofocus>
        </label>
        ${isSetup ? `
          <label class="field">
            <span class="lbl">Type it again</span>
            <input name="confirm" type="password" required minlength="8" autocomplete="new-password">
          </label>
        ` : ''}
        <div class="acts">
          <button type="submit" class="btn fill">${isSetup ? 'Create password' : 'Sign in'}</button>
        </div>
      </form>
    </section>
  `;
  root.querySelector('#auth-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.currentTarget);
    const password = String(fd.get('password') || '');
    if (isSetup && password !== String(fd.get('confirm') || '')) {
      toast('The two passwords do not match.', 'err');
      return;
    }
    const btn = e.currentTarget.querySelector('button[type="submit"]');
    btn.disabled = true;
    try {
      const result = await api(isSetup ? '/api/auth/setup' : '/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ password }),
      });
      if (result?.ok === false) throw new Error('Authentication failed');
      auth.setUp = true;
      auth.signedIn = true;
      render();
    } catch {
      toast(isSetup ? 'Could not create your Loop password. Try again.' : 'Could not sign in. Check your Loop password and try again.', 'err');
      btn.disabled = false;
    }
  });
}

function setAuthLogoHref(href, label = 'Loop home') {
  const logoLink = document.getElementById('top-logo-link');
  if (!logoLink) return;
  logoLink.setAttribute('href', href);
  logoLink.setAttribute('aria-label', label);
}

export function renderAuthUnavailable(
  message = 'Loop could not verify your sign-in. Check your connection and try again.',
  { resetView, onSignInAgain = null } = {},
) {
  const main = document.getElementById('main');
  if (!main) return;
  setAuthLogoHref('/');
  document.title = 'Sign in · Loop';
  const view = resetView(main);
  view.innerHTML = `
    <section id="loop-auth-screen" class="hero">
      <h1>Sign in to Loop</h1>
      <p class="intro" role="alert">${esc(message)}</p>
      <div class="acts center">
        <button type="button" class="btn fill" id="auth-retry">Retry</button>
        ${typeof onSignInAgain === 'function' ? '<button type="button" class="btn" id="auth-sign-in-again">Sign in again</button>' : ''}
      </div>
    </section>
  `;
  view.querySelector('#auth-retry')?.addEventListener('click', () => location.reload());
  view.querySelector('#auth-sign-in-again')?.addEventListener('click', (e) => {
    e.currentTarget.disabled = true;
    onSignInAgain();
  });
}

export function renderClerkScreen(canContinue, subtitle = '', { clerk, resetView } = {}) {
  const main = document.getElementById('main');
  if (!main) return;
  setAuthLogoHref(canContinue ? '#home' : '/', canContinue ? 'Loop' : 'Loop home');
  const title = signUpPage && !canContinue ? 'Create your Loop account' : 'Sign in to Loop';
  document.title = `${title} · Loop`;
  const view = resetView(main);
  view.innerHTML = `
    <section class="hero" id="loop-auth-screen">
      ${canContinue ? `
        <h1>${title}</h1>
        <p class="intro">Manage your agents, connections, and Vault in one workspace.</p>
        <div class="acts center"><a class="btn fill" href="/">Continue to Loop</a></div>
      ` : `${subtitle ? `<p class="intro">${esc(subtitle)}</p>` : ''}<div id="loop-clerk-mount"></div>`}
    </section>
  `;
  if (!canContinue) mountClerkAuth(clerk, view.querySelector('#loop-clerk-mount'));
}

// Sign out: from Settings, or from the ⋯ menu at the top right.
export async function signOutOfLoop(button, deps) {
  const {
    auth,
    api,
    toast,
    render,
    getClerk,
    setLeavingDashboard,
    setAuthCheck,
    clearPendingAuthStorage,
    notifyOtherTabsSignOut,
    lockDashboard,
    closeSettings,
    runResetHooks,
    clearApprovalBanner,
    resetView,
  } = deps;
  if (button) button.disabled = true;
  try {
    if (auth.mode === 'clerk') {
      window.__loopAnalytics?.track('user_signed_out', { auth_mode: auth.mode });
      window.__loopAnalytics?.reset();
      clearPendingAuthStorage();
      notifyOtherTabsSignOut();
      setLeavingDashboard(true);
      lockDashboard(false);
      await withAuthTimeout(getClerk().signOut({ redirectUrl: SIGN_IN_PATH }));
      location.replace(SIGN_IN_PATH);
      return;
    }
    window.__loopAnalytics?.track('user_signed_out', { auth_mode: auth.mode || 'local' });
    window.__loopAnalytics?.reset();
    clearPendingAuthStorage();
    const result = await api('/api/auth/logout', { method: 'POST' });
    if (result?.ok === false) throw new Error('Sign-out failed');
    notifyOtherTabsSignOut();
    closeSettings({ immediate: true });
    runResetHooks('sign_out');
    auth.signedIn = false;
    setAuthCheck(null);
    clearApprovalBanner();
    render();
  } catch {
    if (auth.mode === 'clerk') {
      closeSettings({ immediate: true });
      renderAuthUnavailable('Could not sign out. Retry to check your session.', { resetView });
    } else toast('Could not sign out. Refresh the page and try again.', 'err');
  } finally {
    if (button) button.disabled = false;
  }
}

export async function handleConnectionOAuthRoute(params, seq, deps) {
  const {
    api,
    auth,
    toast,
    render,
    uiState,
    getRenderSeq,
    getShownSection,
    setOAuthFinishing,
    setConnectionsRefreshWaiting,
    captureOAuthFromHash,
    takePendingOAuth,
    returnToInvite,
    onHomeShown,
    connectionPopupCtx,
  } = deps;

  // Connections open as centered popups over Home; never stay on #connections.
  captureOAuthFromHash();
  const pendingOAuth = takePendingOAuth();
  const oauthCode = pendingOAuth?.code || params.get('oauth_code');
  const oauthState = pendingOAuth?.state || params.get('oauth_state');
  const oauthIss = pendingOAuth?.iss || params.get('oauth_iss') || params.get('iss') || '';
  let oauthError = pendingOAuth?.error || params.get('oauth_error') || '';
  let connectedId = params.get('oauth_connected') || params.get('connected') || '';
  const oauthStateResult = params.get('oauth_state_result') || '';
  let oauthResult = null;
  const connId = params.get('conn') || '';
  const signInId = params.get('signin') || '';
  const panel = params.get('panel') || '';
  const deepLink = connectionDeepLinkOptions(params);

  history.replaceState(null, '', `${location.pathname || '/'}#home`);

  if (oauthCode && oauthState) {
    setOAuthFinishing(true);
    try {
      const res = await api('/api/mcps/oauth/finish', {
        method: 'POST',
        body: JSON.stringify({
          code: oauthCode,
          state: oauthState,
          ...(oauthIss ? { iss: oauthIss } : {}),
        }),
      });
      oauthResult = res && typeof res === 'object' ? res : null;
      if (returnToInvite(res?.connected, oauthResult?.ready === false ? 'discovery_failed' : '')) return;
      if (seq !== getRenderSeq()) return;
      if (res?.connected) connectedId = res.connected;
    } catch (err) {
      if (returnToInvite('', classifyOAuthFinishError(err))) return;
      if (seq !== getRenderSeq()) return;
      oauthError = classifyOAuthFinishError(err);
    } finally {
      setOAuthFinishing(false);
    }
    setConnectionsRefreshWaiting(false);
  } else if (connectedId && !oauthError && auth.signedIn) {
    try {
      const statusRes = await api(`/api/mcps/${encodeURIComponent(connectedId)}/read-status`);
      if (seq !== getRenderSeq()) return;
      if (statusRes && typeof statusRes === 'object') {
        oauthResult = {
          connected: connectedId,
          ready: Boolean(statusRes.readiness?.ready),
          readiness: statusRes.readiness || null,
          readEvidence: statusRes.readEvidence || null,
          discoveryError: statusRes.readiness?.ready ? null : (statusRes.lastError || statusRes.readiness?.nextStep || null),
          name: statusRes.name || '',
        };
      }
    } catch {
      if (oauthStateResult) {
        oauthResult = {
          connected: connectedId,
          ready: oauthStateResult === 'ready',
          readiness: { state: oauthStateResult, ready: oauthStateResult === 'ready' },
        };
      }
    }
  }

  if (returnToInvite(connectedId, oauthError || (oauthResult?.ready === false ? 'discovery_failed' : ''))) return;
  if (oauthError) {
    toast(formatOAuthError(oauthError), 'err');
  } else if (connectedId) {
    const signInNotice = postSignInSummary(oauthResult || {
      ready: oauthStateResult === 'ready',
      readiness: { state: oauthStateResult || 'not_synced', ready: oauthStateResult === 'ready' },
    });
    toast(signInNotice.toast, signInNotice.tone);
  }

  const targetConnId = signInId || connId || connectedId;
  const openTarget = () => {
    if (!auth.signedIn) return;
    if (signInId) {
      toast('Opening sign-in…');
      startInstantSignIn(signInId, {
        onFallback: (err) => onHomeShown(() => {
          openConnectionPopup(connectionPopupCtx(), signInId, {
            focusCredentials: true,
            authModeHint: err?.data?.authModeHint || null,
          });
        }),
      }, { api, toast });
    } else if (targetConnId) {
      // A link opens the connection's own page. The return of a sign-in stays on Home, under the row.
      const fromLink = Boolean(connId && targetConnId === connId);
      const open = fromLink ? openConnectionPopup : openConnectionOnHome;
      onHomeShown(() => open(connectionPopupCtx(), targetConnId, {
        ...(oauthError ? { oauthError } : {}),
        ...(oauthResult ? { oauthResult } : {}),
        // Only for a link that opens this connection, not for the return of a sign-in.
        ...(fromLink ? { fromLink: true, ...deepLink } : {}),
      }));
    } else if (panel === 'add' || panel === 'import') {
      onHomeShown(() => openAddConnectionPopup(connectionPopupCtx(), {
        tab: panel === 'import' ? 'import' : 'add',
        profile: uiState.activeProfile,
      }));
    }
  };

  if (getShownSection() === 'home' && !connectedId) {
    openTarget();
    return;
  }
  const homeRender = render();
  openTarget();
  return homeRender;
}
