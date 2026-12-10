// The sign-in of a Loop with accounts: the calls to Loop's own sign-in (/api/ba, Better Auth) and the form, in the
// look of Loop (ui/getin.css). The session is a cookie that only Loop's server reads; no script of another site loads.
import { PRIVATE, acts, btn, busy, field, h, logo, paint, tile } from './ui/kit.js';

const rawOAuthTx = new URLSearchParams(location.search).get('loop-oauth') || '';
export const oauthTxId = /^[A-Za-z0-9_-]{16,128}$/.test(rawOAuthTx) ? rawOAuthTx : '';
const rawDeviceParam = (new URLSearchParams(location.search).get('loop-device') || '').trim();
export const deviceCodeParam = /^(?:1|[A-Za-z0-9-]{4,16})$/.test(rawDeviceParam) ? rawDeviceParam : '';
// An old "use this template" link (`?loop-note=`, `?loop-template=`) opens the dashboard: the pages that those
// links went to after sign-in (/notes/<slug>, /templates/<slug>) are gone.
export const POST_AUTH_URL = oauthTxId
  ? `/?loop-oauth=${encodeURIComponent(oauthTxId)}`
  : deviceCodeParam
    ? `/?loop-device=${encodeURIComponent(deviceCodeParam)}`
    : '/';
// An agent's sign-in request (loop-oauth) or a device code must survive a switch between the
// sign-in and sign-up forms. Without it, a new user who came from their agent lands on Home and
// the agent never finishes connecting.
const carry = oauthTxId
  ? `&loop-oauth=${encodeURIComponent(oauthTxId)}`
  : deviceCodeParam
    ? `&loop-device=${encodeURIComponent(deviceCodeParam)}`
    : '';
export const SIGN_IN_PATH = `/?loop-auth=sign-in${carry}`;
export const SIGN_UP_PATH = `/?loop-auth=sign-up${carry}`;
// The waitlist (LOOP_WAITLIST_MODE on the server): people ask for a place here when Loop takes no new sign-ups.
export const WAITLIST_PATH = `/?loop-auth=waitlist${carry}`;
const asked = new URLSearchParams(location.search).get('loop-auth');
export const signUpPage = asked === 'sign-up';
export const waitlistPage = asked === 'waitlist';
export const twoFactorPage = asked === 'two-factor';
export const authPage = signUpPage || waitlistPage || twoFactorPage || asked === 'sign-in';

const TIMEOUT_MS = 20000;
const WEBAUTHN_SRC = '/vendor/simplewebauthn-browser.js';

export function withAuthTimeout(promise) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('Sign-in timed out')), TIMEOUT_MS); }),
  ]).finally(() => clearTimeout(timer));
}

/** What Loop says about this browser: { mode, signedIn, … }. The cookie of the session goes with the call by itself. */
export async function getAuthStatus() {
  const response = await fetch('/api/auth/status', {
    cache: 'no-store', credentials: 'same-origin', redirect: 'error',
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!response.ok) {
    window.__loopAnalytics?.trackError('auth_status_error', { http_status: response.status });
    throw new Error('Could not check sign-in status');
  }
  const status = await response.json();
  if (typeof status?.signedIn !== 'boolean') throw new Error('Invalid sign-in status');
  return status;
}

/* ---------- the words of a problem ---------- */

const NO_ANSWER = 'Loop does not answer. Look at your connection, and try again.';
const OLD_CODE = 'This code is too old. Ask for a new one.';
const MANY_TRIES = 'Too many wrong tries. Ask for a new code.';
const AGAIN = 'Sign in again, then do this one more time.';
const SAID = {
  NETWORK: NO_ANSWER,
  TIMEOUT: NO_ANSWER,
  INVALID_OTP: 'This code is wrong. Look at the last email from Loop.',
  OTP_EXPIRED: OLD_CODE,
  OTP_HAS_EXPIRED: OLD_CODE,
  TOO_MANY_ATTEMPTS: MANY_TRIES,
  TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE: MANY_TRIES,
  INVALID_CODE: 'This code is wrong. Look at your authenticator app again.',
  INVALID_BACKUP_CODE: 'This backup code is wrong, or you used it before.',
  INVALID_TWO_FACTOR_COOKIE: 'That took too long. Start again.',
  INVALID_EMAIL: 'This is not an email address.',
  WAITLIST_REQUIRED: 'Loop lets new people in a few at a time.',
  USER_ALREADY_EXISTS: 'Another Loop has this email.',
  USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL: 'Another Loop has this email.',
  SESSION_NOT_FRESH: AGAIN,
  SESSION_IS_NOT_FRESH: AGAIN,
  SESSION_EXPIRED: AGAIN,
  NO_SESSION: 'Your browser did not keep the sign-in. Allow cookies for Loop, and try again.',
  AUTHENTICATION_FAILED: 'Loop does not know this passkey.',
  PASSKEY_NOT_FOUND: 'Loop does not know this passkey.',
  CHALLENGE_NOT_FOUND: 'That took too long. Try again.',
  FAILED_TO_VERIFY_REGISTRATION: 'Loop could not add this passkey. Try again.',
  YOU_ARE_NOT_ALLOWED_TO_REGISTER_THIS_PASSKEY: 'Loop could not add this passkey. Try again.',
  NO_WEBAUTHN: 'Loop could not load passkeys. Load the page again.',
  PROVIDER_NOT_FOUND: 'You cannot sign in this way here.',
  ACCOUNT_NOT_LINKED: 'This email already has a Loop. Sign in with your email code instead.',
  EMAIL_NOT_VERIFIED: 'Verify your email address before creating a Loop account.',
  EMAIL_BLOCKED: 'This email cannot be used with Loop.',
  DISPOSABLE_EMAIL: 'Disposable email addresses are not supported.',
  EMAIL_SUBADDRESS: 'Email aliases with +, =, or # are not supported.',
  INVALID_OTP_TYPE: 'That code type is not supported.',
};

/** The words for the person. '' = they stopped it themselves (they closed the passkey window): say nothing. */
export function formatAuthError(err) {
  if (err?.name === 'NotAllowedError' || err?.name === 'AbortError') return '';
  const code = String(err?.code || '').toUpperCase();
  if (Object.hasOwn(SAID, code)) return SAID[code];
  if (err?.status === 429) return 'Too many tries. Wait for one minute.';
  if (err?.name === 'InvalidStateError') return 'This passkey is in your Loop already.';
  if (err?.name === 'NotSupportedError' || err?.name === 'SecurityError') return 'This browser cannot use a passkey here.';
  // The server of Loop wrote these for a person (a blocked email, for example).
  const own = typeof err?.data?.error === 'string' ? err.data.error.trim() : '';
  if (own && own.length <= 200 && err.status >= 400 && err.status < 500) return own;
  if (!err?.status) return err?.message === 'Sign-in timed out' ? NO_ANSWER : 'That did not work. Try again.';
  return err.status >= 500 ? 'The problem is in Loop. Try again in a minute.' : 'That did not work. Try again.';
}

const problem = (code, status = 0, message = code) => Object.assign(new Error(message), { code, status });

/* ---------- the calls ---------- */

function readConfig(raw) {
  const path = typeof raw?.basePath === 'string' ? raw.basePath.replace(/\/+$/, '') : '';
  return Object.freeze({
    basePath: /^\/api\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/.test(path) && path.length <= 64 ? path : '/api/ba',
    providers: Object.freeze((Array.isArray(raw?.providers) ? raw.providers : []).filter((p) => typeof p === 'string' && /^[a-z0-9_-]{1,32}$/.test(p))),
    passkeys: raw?.passkeys === true,
    twoFactor: raw?.twoFactor === true,
    waitlistMode: raw?.waitlistMode === true,
  });
}

async function call(base, path, { method = 'GET', body, query } = {}) {
  const search = query ? `?${new URLSearchParams(query)}` : '';
  const send = method === 'GET' ? undefined : JSON.stringify(body ?? {});
  let res;
  try {
    res = await fetch(`${base}${path}${search}`, {
      method, cache: 'no-store', credentials: 'same-origin', redirect: 'error',
      headers: send === undefined ? {} : { 'Content-Type': 'application/json' },
      ...(send === undefined ? {} : { body: send }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (err) {
    throw problem(err?.name === 'TimeoutError' ? 'TIMEOUT' : 'NETWORK');
  }
  const text = await res.text().catch(() => '');
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { /* not JSON: an answer with no body, or a proxy */ }
  if (!res.ok) {
    throw Object.assign(new Error(String(data?.error || data?.message || `Request failed (HTTP ${res.status})`)), {
      status: res.status,
      code: String(data?.code || ''),
      data: data && typeof data === 'object' ? data : {},
    });
  }
  return data;
}

// The passkey code of Loop itself: it loads on the first click on a passkey button, not with the page.
let webAuthnLoad = null;
function webAuthn() {
  if (window.SimpleWebAuthnBrowser) return Promise.resolve(window.SimpleWebAuthnBrowser);
  webAuthnLoad ||= new Promise((resolve, reject) => {
    const script = document.createElement('script');
    const end = (ok) => {
      clearTimeout(timer);
      if (ok && window.SimpleWebAuthnBrowser) { resolve(window.SimpleWebAuthnBrowser); return; }
      script.remove();
      webAuthnLoad = null;
      window.__loopAnalytics?.trackError('auth_webauthn_script_error');
      reject(problem('NO_WEBAUTHN'));
    };
    const timer = setTimeout(() => end(false), TIMEOUT_MS);
    script.src = WEBAUTHN_SRC;
    script.async = true;
    script.onload = () => end(true);
    script.onerror = () => end(false);
    document.head.appendChild(script);
  });
  return webAuthnLoad;
}

/** An address of Loop itself as a path (Better Auth takes each path), or the address as it is. */
function ownPath(address) {
  try {
    const url = new URL(address, location.href);
    return url.origin === location.origin ? `${url.pathname}${url.search}` : url.href;
  } catch { return '/'; }
}

/** Goes to an address, and loads the page also when only the part after # is different. */
function goTo(address) {
  const url = new URL(address || '/', location.href);
  if (url.origin !== location.origin) { location.replace('/'); return; }
  if (url.hash && url.href.split('#')[0] === location.href.split('#')[0]) {
    history.replaceState(null, '', url.href);
    location.reload();
  } else location.replace(url.href);
}

const text = (value) => (typeof value === 'string' ? value : '');
const rows = (value) => (Array.isArray(value) ? value.filter((one) => one && typeof one === 'object') : []);

/**
 * The sign-in of this browser. `status` is the answer of getAuthStatus() (its `auth` part has the settings).
 * Gives { loaded, config, session, user, … }: the settings pages and the sign-in form use the same one.
 */
export async function loadAuthClient(status) {
  const config = readConfig(status?.auth && typeof status.auth === 'object'
    ? status.auth
    : await call('/api/ba', '/config').catch(() => null));
  const base = config.basePath;
  const get = (path, query) => call(base, path, { query });
  const post = (path, body) => call(base, path, { method: 'POST', body });
  const listeners = new Set();

  const client = {
    loaded: false,
    config,
    session: null, // { id, createdAt, expiresAt }
    user: null,

    /** fn({ session, user }) runs when another person, or nobody, is signed in. Gives the function that ends it. */
    addListener(fn) {
      if (typeof fn !== 'function') return () => {};
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    /** Reads the session again. Gives { session, user }. */
    reload: () => refresh(),

    sendEmailOtp: (email) => post('/email-otp/send-verification-otp', { email: String(email || '').trim(), type: 'sign-in' }),
    signInEmailOtp: async (email, otp) => entered(await post('/sign-in/email-otp', { email: String(email || '').trim(), otp: String(otp || '').trim() })),
    async signInPasskey() {
      const lib = await webAuthn();
      const optionsJSON = await get('/passkey/generate-authenticate-options');
      const response = await lib.startAuthentication({ optionsJSON });
      return entered(await post('/passkey/verify-authentication', { response }));
    },
    /** Goes to Google or GitHub, and from there to callbackURL. It ends only when that does not work. */
    async signInSocial(provider, callbackURL, { errorCallbackURL } = {}) {
      const got = await post('/sign-in/social', {
        provider,
        callbackURL: ownPath(callbackURL || POST_AUTH_URL),
        errorCallbackURL: ownPath(errorCallbackURL || location.href),
      });
      if (!/^https?:\/\//i.test(text(got?.url))) throw problem('PROVIDER_NOT_FOUND');
      location.assign(got.url);
      await new Promise((resolve) => { setTimeout(resolve, 15000); }); // the page leaves now
      return got;
    },
    /** The second step of a sign-in. method: 'totp' (the app) or 'backup'. */
    async verifyTwoFactor(code, method = 'totp', { trustDevice = false } = {}) {
      const path = method === 'backup' ? '/two-factor/verify-backup-code' : '/two-factor/verify-totp';
      return entered(await post(path, { code: String(code || '').trim(), ...(trustDevice ? { trustDevice: true } : {}) }));
    },
    joinWaitlist: (email) => post('/waitlist', { email: String(email || '').trim() }),
    async signOut({ redirectUrl } = {}) {
      await post('/sign-out', {});
      put(null);
      if (redirectUrl) goTo(redirectUrl);
    },
  };

  /** The person, with what they can do to their own account. It is one object for as long as they are signed in. */
  function makeUser() {
    const user = {
      id: '', email: '', emailVerified: false, name: '', image: '', twoFactorEnabled: false,
      passkeys: [],
      accounts: [],
      async reload() {
        await refresh();
        if (client.user) await Promise.allSettled([client.user.loadPasskeys(), client.user.loadAccounts()]);
        return client.user;
      },
      async loadPasskeys() { user.passkeys = rows(await get('/passkey/list-user-passkeys')); return user.passkeys; },
      async loadAccounts() { user.accounts = rows(await get('/list-accounts')); return user.accounts; },
      async update({ name, image } = {}) {
        await post('/update-user', { ...(name === undefined ? {} : { name }), ...(image === undefined ? {} : { image }) });
        return user.reload();
      },
      requestEmailChange: (newEmail) => post('/email-otp/request-email-change', { newEmail: String(newEmail || '').trim() }),
      async confirmEmailChange(newEmail, otp) {
        await post('/email-otp/change-email', { newEmail: String(newEmail || '').trim(), otp: String(otp || '').trim() });
        return user.reload();
      },
      async createPasskey({ name } = {}) {
        const label = String(name || '').trim();
        const lib = await webAuthn();
        const opts = await get('/passkey/generate-register-options', label ? { name: label } : undefined);
        const response = await lib.startRegistration({ optionsJSON: opts });
        const made = await post('/passkey/verify-registration', { response, ...(label ? { name: label } : {}) });
        await user.loadPasskeys();
        return made;
      },
      async updatePasskey(id, name) {
        await post('/passkey/update-passkey', { id, name: String(name || '').trim() });
        return user.loadPasskeys();
      },
      async deletePasskey(id) {
        await post('/passkey/delete-passkey', { id });
        return user.loadPasskeys();
      },
      async getSessions() {
        return rows(await get('/list-sessions')).map((s) => ({
          id: s.id, token: s.token, createdAt: s.createdAt, updatedAt: s.updatedAt, expiresAt: s.expiresAt, userAgent: s.userAgent || '', ipAddress: s.ipAddress || '',
          revoke: async () => { await post('/revoke-session', { token: s.token }); },
        }));
      },
      revokeOtherSessions: async () => { await post('/revoke-other-sessions', {}); },
      async enableTwoFactor({ method = 'totp' } = {}) {
        const got = await post('/two-factor/enable', { method });
        return { totpURI: text(got?.totpURI), backupCodes: Array.isArray(got?.backupCodes) ? got.backupCodes : [] };
      },
      async verifyTotp(code) {
        await post('/two-factor/verify-totp', { code: String(code || '').trim() });
        return user.reload();
      },
      async disableTwoFactor() {
        await post('/two-factor/disable', {});
        return user.reload();
      },
      async generateBackupCodes() {
        const got = await post('/two-factor/generate-backup-codes', {});
        return { backupCodes: Array.isArray(got?.backupCodes) ? got.backupCodes : [] };
      },
    };
    return user;
  }

  /** Puts what Loop said about the session into the client. Tells the listeners when the person is another one. */
  function put(got) {
    const was = `${client.session?.id || ''} ${client.user?.id || ''}`;
    const s = got?.session;
    const u = got?.user;
    if (s?.id && u?.id) {
      client.session = { id: String(s.id), createdAt: s.createdAt ?? null, expiresAt: s.expiresAt ?? null };
      const user = client.user?.id === String(u.id) ? client.user : makeUser();
      Object.assign(user, {
        id: String(u.id), email: text(u.email), emailVerified: u.emailVerified === true,
        name: text(u.name), image: text(u.image), twoFactorEnabled: u.twoFactorEnabled === true,
      });
      client.user = user;
    } else {
      client.session = null;
      client.user = null;
    }
    if (was === `${client.session?.id || ''} ${client.user?.id || ''}`) return;
    for (const fn of [...listeners]) { try { fn({ session: client.session, user: client.user }); } catch { /* the others too */ } }
  }
  async function refresh() {
    put(await get('/get-session'));
    return { session: client.session, user: client.user };
  }
  /** After a step of a sign-in: one more step (two-factor), or the person is in. */
  async function entered(got) {
    if (got?.twoFactorRedirect) return { twoFactorRedirect: true, twoFactorMethods: Array.isArray(got.twoFactorMethods) ? got.twoFactorMethods : [] };
    await refresh();
    if (!client.session) throw problem('NO_SESSION'); // the browser took no cookie
    return { session: client.session, user: client.user };
  }

  if (status?.signedIn === true && status.sessionId && status.userId) {
    // Loop said who this is already: the page does not wait for a second call. The rest of the session comes after it.
    put({
      session: { id: status.sessionId, createdAt: status.sessionCreatedAt ?? null, expiresAt: null },
      user: { id: status.userId, email: status.email, emailVerified: status.emailVerified !== false, name: status.name, image: status.image, twoFactorEnabled: status.twoFactorEnabled },
    });
    refresh().catch(() => {});
  } else await refresh();
  client.loaded = true;
  return client;
}

/* ---------- the form ---------- */

const FROM = oauthTxId ? 'Sign in to connect your agent.' : deviceCodeParam ? 'Sign in to connect your computer.' : 'One home for every AI agent.';
const SOCIAL = { google: 'Google', github: 'GitHub' };
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const SENT_MS = 30000;
const PATHS = { 'sign-in': SIGN_IN_PATH, 'sign-up': SIGN_UP_PATH, waitlist: WAITLIST_PATH };
const TITLES = { 'sign-in': 'Sign in', 'sign-up': 'Create your Loop', waitlist: 'Join the waitlist' };

/** A sign-in with Google or GitHub that did not work comes back with ?error=…. Read once; it goes out of the address. */
function takeAddressError() {
  const url = new URL(location.href);
  const code = url.searchParams.get('error');
  if (!code) return '';
  url.searchParams.delete('error');
  url.searchParams.delete('error_description');
  history.replaceState(history.state, '', `${url.pathname}${url.search}${url.hash}`);
  return code;
}

/**
 * The sign-in form of Loop in `node`: sign in, a new Loop, the waitlist, the code from the email, the second step.
 * mode: 'sign-in', 'sign-up' or 'waitlist' (with none: what the address says). subtitle: the line under the title.
 * After the sign-in: onSignedIn(authClient), or with none the page goes to redirectUrl (or into Loop).
 * Gives the function that takes the form away.
 */
export function mountAuthForm(authClient, node, { mode, redirectUrl, subtitle, onSignedIn } = {}) {
  const config = authClient?.config || readConfig(null);
  const social = config.providers.filter((p) => Object.hasOwn(SOCIAL, p));
  const canPasskey = config.passkeys && typeof window.PublicKeyCredential !== 'undefined';
  const addressError = takeAddressError();
  const normalizedAddressError = addressError.toUpperCase();
  const s = {
    mode: Object.hasOwn(PATHS, mode) ? mode : waitlistPage ? 'waitlist' : signUpPage ? 'sign-up' : 'sign-in',
    step: !mode && twoFactorPage && !addressError ? 'second' : 'start', // start, code (the email code), second (two-factor), listed (on the waitlist)
    email: '',
    problem: addressError ? formatAuthError({ code: addressError }) : '',
    offer: false, // the problem is that Loop takes no new people: the waitlist is one click away
    method: 'totp', // of the second step: totp, backup
    methods: [],
    sentAt: 0,
  };
  const waitlist = () => s.mode === 'waitlist' || (config.waitlistMode && s.mode === 'sign-up');
  s.offer = normalizedAddressError === 'WAITLIST_REQUIRED' && !waitlist();
  const hasWay = (way) => !s.methods.length || s.methods.includes(way);

  node.classList.add('gi-auth', ...PRIVATE.split(' '));
  if (!node.closest('.sh')) { node.classList.add('sh'); node.dataset.size = 'card'; }

  /* ----- the parts ----- */
  const to = (label, go, cls = '') => h`<a class="lk ${cls}" href="${PATHS[go]}" data-act="mode" data-to="${go}">${label}</a>`;
  const says = () => h`<p class="er" role="alert">${s.problem}${s.offer ? h` ${to('Join the waitlist', 'waitlist')}` : ''}</p>`;
  const emailField = () => field({ name: 'email', type: 'email', value: s.email, placeholder: 'Your email', auto: 'email', mode: 'email', required: true });
  const codeField = (label) => h`<div class="FD gi-auth-code"><label><span class="IN"><input type="text" name="code" inputmode="numeric" pattern="[0-9]*" maxlength="6" autocomplete="one-time-code" placeholder="000000" aria-label="${label}" autocapitalize="off" autocorrect="off" spellcheck="false" required data-digits></span></label></div>`;
  const again = (label) => (Date.now() - s.sentAt < SENT_MS
    ? h`<button type="button" class="lk m" disabled>Sent. Look at your email.</button>`
    : h`<button type="button" class="lk m" data-act="resend">${label}</button>`);
  const card = (main, foot = '') => h`<div class="P"><div class="gi-auth-m">${main}</div>${foot ? h`<div class="PF">${foot}</div>` : ''}</div>`;
  const page = (title, sub, body) => h`<h1 class="sh-h" tabindex="-1">${title}</h1><p class="sh-s">${sub}</p><div class="sh-b">${body}<p class="Q c gi-auth-l"><a class="lk m" href="/terms.html" target="_blank" rel="noopener">Terms</a><a class="lk m" href="/privacy.html" target="_blank" rel="noopener">Privacy</a></p></div>`;

  /* ----- the steps ----- */
  const start = () => page('Welcome to Loop', subtitle || FROM, card(
    h`${social.map((p) => h`<button type="button" class="B lg fw" data-act="social" data-provider="${p}">${logo({ name: SOCIAL[p], logo: `/catalog-logos/${p}.svg` }, 'ti')}Continue with ${SOCIAL[p]}</button>`)}
      ${social.length ? h`<div class="gi-auth-or" role="separator"><span>or</span></div>` : ''}
      <form data-form="email" novalidate>${emailField()}${btn('Continue', { type: 'submit', kind: social.length ? 'o' : '', size: 'lg fw' })}</form>
      ${canPasskey ? btn('Sign in with a passkey', { act: 'passkey', kind: 'o', size: 'lg fw', icon: 'key' }) : ''}
      ${says()}`,
    s.mode === 'sign-up' ? h`<span>Do you have a Loop?</span>${to('Sign in', 'sign-in')}`
      : h`<span>New to Loop?</span>${config.waitlistMode ? to('Join the waitlist', 'waitlist') : to('Make your Loop', 'sign-up')}`,
  ));

  const join = () => page('Join the waitlist', 'We are letting people in a few at a time.', card(
    h`<form data-form="waitlist" novalidate>${emailField()}${btn('Join waitlist', { type: 'submit', size: 'lg fw' })}</form>${says()}`,
    h`<span>Already have access?</span>${to('Sign in', 'sign-in')}`,
  ));

  const listed = () => page('You are on the list', 'We will email you as soon as your spot is ready.', card(
    h`<div class="gi-x" role="status">${tile('check', 'hg kb')}<b>${s.email}</b><p>Loop writes to this address.</p></div>`,
    h`<span>Already have access?</span>${to('Sign in', 'sign-in')}`,
  ));

  const code = () => page('Type the code', h`Loop sent a 6-digit code to <b>${s.email}</b>.`, card(
    h`<form data-form="code" novalidate>${codeField('The 6-digit code from your email')}${btn('Continue', { type: 'submit', size: 'lg fw' })}</form>
      ${says()}
      <p class="gi-auth-alt">${again('Send it again')}<button type="button" class="lk m" data-act="restart">Use another email</button></p>`,
  ));

  const second = () => page('One more step', s.method === 'backup' ? 'Type one of your backup codes.' : 'Type the 6-digit code from your authenticator app.', card(
    h`<form data-form="second" novalidate>${s.method === 'backup'
      ? field({ name: 'code', placeholder: 'A backup code', mono: true, required: true })
      : codeField('The 6-digit code from your authenticator app')}${btn('Continue', { type: 'submit', size: 'lg fw' })}</form>
      ${says()}
      <p class="gi-auth-alt">${s.method !== 'totp' && hasWay('totp') ? h`<button type="button" class="lk m" data-act="method" data-value="totp">Use the authenticator app</button>` : ''}
        ${s.method !== 'backup' ? h`<button type="button" class="lk m" data-act="method" data-value="backup">Use a backup code</button>` : ''}
        <button type="button" class="lk m" data-act="restart">Start again</button></p>`,
  ));

  const view = () => (s.step === 'code' ? code() : s.step === 'second' ? second() : s.step === 'listed' ? listed() : waitlist() ? join() : start());
  let shown = '';
  let sentTimer = 0;
  /** Draws the form. Another step starts from nothing, so no field keeps what the one before it had. */
  function draw({ focus = true } = {}) {
    const now = `${s.step} ${s.step === 'start' ? (waitlist() ? 'waitlist' : s.mode) : s.method}`;
    const fresh = now !== shown;
    if (fresh) node.replaceChildren();
    shown = now;
    paint(node, view());
    if (fresh && focus) (node.querySelector('input') || node.querySelector('.sh-h'))?.focus({ preventScroll: true });
  }
  function go(step) {
    s.step = step;
    s.problem = '';
    s.offer = false;
    draw();
  }
  /** Says what did not work. Nothing, when the person stopped it themselves. */
  function fail(err) {
    const words = formatAuthError(err);
    if (!words) return;
    s.problem = words;
    s.offer = String(err?.code || '').toUpperCase() === 'WAITLIST_REQUIRED' && !waitlist();
    draw();
  }
  function sent() {
    s.sentAt = Date.now();
    clearTimeout(sentTimer);
    sentTimer = setTimeout(() => { if (node.isConnected && s.step === 'code') draw(); }, SENT_MS + 50);
  }

  /* ----- what happens ----- */
  async function finish() {
    if (typeof onSignedIn === 'function') { await onSignedIn(authClient); return; }
    goTo(redirectUrl || POST_AUTH_URL);
    await new Promise(() => {}); // the page loads again now
  }
  /** After a sign-in step: the second step, or the person is in. */
  async function next(got) {
    if (!got?.twoFactorRedirect) { await finish(); return; }
    s.methods = got.twoFactorMethods.filter((way) => way === 'totp');
    s.method = 'totp';
    go('second');
  }
  const typed = (form) => {
    const input = form.querySelector('input');
    return { input, value: input.value.trim() };
  };
  const wrong = (err, input) => {
    fail(err);
    const now = node.querySelector(`input[name="${input.name}"]`); // the form can be drawn again
    if (now?.name === 'code') now.value = '';
    now?.focus({ preventScroll: true });
  };
  const forms = {
    async email(form) {
      const { input, value } = typed(form);
      if (!EMAIL.test(value)) { s.problem = 'Type your email address.'; s.offer = false; draw(); input.focus(); return; }
      s.email = value;
      try { await authClient.sendEmailOtp(value); sent(); go('code'); } catch (err) { wrong(err, input); }
    },
    async waitlist(form) {
      const { input, value } = typed(form);
      if (!EMAIL.test(value)) { s.problem = 'Type your email address.'; draw(); input.focus(); return; }
      s.email = value;
      try { await authClient.joinWaitlist(value); go('listed'); } catch (err) { wrong(err, input); }
    },
    async code(form) {
      const { input, value } = typed(form);
      if (!/^\d{6}$/.test(value)) { input.focus(); return; }
      try { await next(await authClient.signInEmailOtp(s.email, value)); } catch (err) { wrong(err, input); }
    },
    async second(form) {
      const { input, value } = typed(form);
      if (s.method === 'backup' ? !value : !/^\d{6}$/.test(value)) { input.focus(); return; }
      try { await next(await authClient.verifyTwoFactor(value, s.method)); } catch (err) { wrong(err, input); }
    },
  };
  const onSubmit = (e) => {
    const form = e.target instanceof Element ? e.target.closest('form[data-form]') : null;
    if (!form || !node.contains(form)) return;
    e.preventDefault();
    const send = forms[form.dataset.form];
    if (send) busy(form.querySelector('[type=submit]'), () => send(form));
  };
  // A code field takes digits only, and goes on by itself with the sixth one.
  const onInput = (e) => {
    const input = e.target;
    if (!(input instanceof HTMLInputElement) || !input.hasAttribute('data-digits')) return;
    const digits = input.value.replace(/\D/g, '').slice(0, 6);
    if (digits !== input.value) input.value = digits;
    if (digits.length === 6) input.form?.requestSubmit?.();
  };
  node.addEventListener('submit', onSubmit);
  node.addEventListener('input', onInput);

  const offActs = acts(node, {
    social: (hit) => busy(hit, async () => {
      try { await authClient.signInSocial(hit.dataset.provider, redirectUrl || POST_AUTH_URL); } catch (err) { fail(err); }
    }),
    passkey: (hit) => busy(hit, async () => {
      try { await next(await authClient.signInPasskey()); } catch (err) { fail(err); }
    }),
    resend: (hit) => busy(hit, async () => {
      try {
        await authClient.sendEmailOtp(s.email);
        s.problem = '';
        sent();
        draw();
      } catch (err) { fail(err); }
    }),
    method: (hit) => busy(hit, async () => {
      const way = hit.dataset.value;
      if (way !== 'totp' && way !== 'backup') return;
      s.method = way;
      go('second');
    }),
    restart: () => go('start'),
    mode(hit) {
      const want = hit.dataset.to;
      if (!Object.hasOwn(PATHS, want)) return;
      s.mode = want;
      if (authPage && location.pathname === '/') { // the address and the title say what the form shows
        history.replaceState(history.state, '', `${PATHS[want]}${location.hash}`);
        document.title = `${TITLES[want]} · Loop`;
      }
      go('start');
    },
  });

  draw({ focus: window.matchMedia?.('(pointer: fine)').matches === true });
  return () => {
    clearTimeout(sentTimer);
    offActs();
    node.removeEventListener('submit', onSubmit);
    node.removeEventListener('input', onInput);
    node.replaceChildren();
  };
}
