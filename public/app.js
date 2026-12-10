// Loop: the app. Sign-in, the addresses of the pages, the page on screen and the live updates.
// Each page is a module in ui/ that loads when it is opened. ui/kit.js has the markup that all pages share,
// ui/shell.js the frame around them (the top, the menu, the messages).

import { SIGN_IN_PATH, authPage, deviceCodeParam, getAuthStatus, loadAuthClient, oauthTxId, signUpPage, waitlistPage } from './auth-app.js';
import { createSessionClient } from './core/session-client.js';
import { createData } from './ui/data.js';
import { btn, empty, h, placeOpen, sheet, skeleton, tile } from './ui/kit.js';
import * as shell from './ui/shell.js';
import { PROBLEMS, problemCode, problemText, safeSignInUrl, signIn, signInCameFrom, someoneWaits, tellWaiting } from './ui/signin.js';
import { startStatus } from './ui/status.js';

const { toast, copy } = shell;

/* ===========================
   THE PAGES
   =========================== */
// nav: the place in the menu that is lit. back: the link at the top left. A page can change it with ui.back().
// call: the function of the module (its default export when there is none).
const HOME = { label: 'Home', href: '#home' };
const AGENTS = { label: 'Agents', href: '#agents' };
const PAGES = {
  home: { title: 'Home', nav: 'home', load: () => import('./ui/home.js') },
  activity: { title: 'Activity', nav: 'home', back: HOME, load: () => import('./ui/home.js'), call: 'activity' },
  approvals: { title: 'An agent asks', nav: 'home', back: HOME, load: () => import('./ui/asks.js') },
  add: { title: 'Add', nav: 'add', load: () => import('./ui/add.js') },
  apps: { title: 'All apps', nav: 'add', back: HOME, load: () => import('./ui/apps.js') },
  agents: { title: 'Agents', nav: 'agents', load: () => import('./ui/agents.js') },
  memory: { title: 'Notes', nav: 'memory', load: () => import('./ui/memory.js') },
  profiles: { title: 'Profile', nav: 'agents', back: AGENTS, load: () => import('./ui/profiles.js') },
  install: { title: 'Add a profile', nav: 'add', back: AGENTS, load: () => import('./ui/profiles.js'), call: 'install' },
  skills: { title: 'Skills', nav: 'skills', load: () => import('./ui/skills.js') },
  vault: { title: 'Vault', nav: 'vault', load: () => import('./ui/vault.js') },
  settings: { title: 'Settings', nav: 'settings', load: () => import('./ui/settings.js') },
  welcome: { title: 'Welcome', bare: true, load: () => import('./ui/getin.js'), call: 'welcome' },
};

// Addresses of earlier versions of Loop, and the page that has that thing now.
const MOVED = {
  library: 'agents', knowledge: 'agents', brain: 'agents', agentmap: 'agents', projects: 'agents', departments: 'agents', fleets: 'agents', computers: 'agents',
  catalog: 'apps', save: 'add', saved: 'home', files: 'home', tasks: 'home', schedules: 'home', work: 'home', setup: 'home', service: 'home',
  chat: 'home', team: 'home', news: 'home', templates: 'home', categories: 'home', history: 'activity', dream: 'memory', memories: 'memory', people: 'settings/people',
};

const safeDecode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };

/** The address, read: { section, sub, path, params, hash }. section 'notfound' = no page has this address. */
function readRoute(hash = location.hash) {
  const text = String(hash || '').replace(/^#\/?/, '');
  const q = text.indexOf('?');
  const path = (q >= 0 ? text.slice(0, q) : text).split('/');
  const params = new URLSearchParams(q >= 0 ? text.slice(q + 1) : '');
  const link = /^install=(v1\.[A-Za-z0-9_-]+)$/.exec(path[0]); // a shared profile: the case of its letters counts
  const first = link ? 'install' : path[0].toLowerCase();
  const rest = path.slice(1).map(safeDecode).filter(Boolean);
  const section = !first || first === 'main' || first === 'loop' ? 'home'
    : first === 'connections' || Object.hasOwn(PAGES, first) || Object.hasOwn(MOVED, first) ? first : 'notfound';
  return { section, sub: rest[0] || '', path: rest, params, hash: `#${text}`, link: link ? link[1] : '' };
}

// Names that a section of Settings had before, and the row that has it now.
const SETTING = { billing: 'plan', team: 'people', security: 'pin', approvals: 'rules', theme: 'look', themes: 'look', general: '', account: '' };
function movedSetting(sub, part, params) {
  const tab = (params.get('tab') || '').toLowerCase();
  const name = sub || tab;
  const keep = (...names) => {
    const kept = new URLSearchParams(names.flatMap((n) => (params.get(n) ? [[n, params.get(n)]] : [])));
    return kept.size ? `?${kept}` : '';
  };
  if (params.get('add') === 'computer' || (sub === 'computers' && part === 'add')) return `#agents/add-computer${keep('resume_install')}`;
  if (sub === 'computers' && part) return `#agents/computer/${encodeURIComponent(part)}`;
  if (sub === 'agents' && part) return `#agents/${encodeURIComponent(part)}`;
  if (name === 'computers') return '#agents/computers';
  if (name === 'agents' || name === 'map') return '#agents';
  if (name === 'activity') return `#activity${keep('agent', 'outcome', 'connection', 'device', 'q')}`;
  if (name === 'vault') return '#vault';
  if (name === 'routing' || name === 'defaults') return '#profiles/all';
  if (sub !== 'plan' && (params.get('upgrade') === '1' || params.get('checkout') || params.get('resume_install'))) return `#settings/plan${keep('checkout', 'session_id', 'resume_install')}`;
  if (sub ? Object.hasOwn(SETTING, sub) : tab) return `#settings/${Object.hasOwn(SETTING, name) ? SETTING[name] : name}`.replace(/\/$/, '');
  return '';
}

/** The new address of an old one, or ''. */
function movedTo(route) {
  const { section, sub, params } = route;
  if (section === 'library' || section === 'knowledge') {
    if (sub === 'skills') return `#skills${params.get('q') ? `?q=${encodeURIComponent(params.get('q'))}` : ''}`;
    if (['memories', 'memory', 'notes'].includes(sub)) return '#memory';
    if (sub === 'profile' && route.path[1]) return `#profiles/${encodeURIComponent(route.path[1])}`;
    if (params.get('focus')) return `#memory?focus=${encodeURIComponent(params.get('focus'))}`;
  }
  if (section === 'computers') {
    if (sub === 'add') return '#agents/add-computer';
    if (sub) return `#agents/computer/${encodeURIComponent(sub)}`;
    return '#agents';
  }
  if (Object.hasOwn(MOVED, section)) return `#${MOVED[section]}`;
  if (section === 'agents' && params.get('agent') && params.get('secret')) return `#vault?${new URLSearchParams({ key: params.get('secret'), agent: params.get('agent') })}`;
  if (section === 'agents' && params.get('agent')) return `#agents/${encodeURIComponent(params.get('agent'))}${params.get('tab') === 'access' ? '/more' : ''}`;
  if (section === 'profiles' && !sub) return '#agents';
  if (section === 'home' && params.get('add')) return `#agents/add/${encodeURIComponent(params.get('add'))}`;
  if (section === 'settings') return movedSetting(sub, route.path[1] || '', params);
  return '';
}

/* ===========================
   WHO IS SIGNED IN
   =========================== */
const auth = { mode: null, setUp: true, signedIn: false, name: '', email: '', vaultPinSet: false, vaultPinDigits: 4, vaultPinOff: false };
let authClient = null; // the sign-in of a Loop with accounts (auth-app.js); a local Loop has none
let activeSession = null; // the session of the account that this page belongs to
const inAccount = () => auth.mode === 'better-auth';
let checking = null;
let blocked = false; // the sign-in could not be checked: the screen says so
let leaving = false;

const PENDING_OAUTH_KEY = 'loop_pending_oauth';
const POST_LOGIN_HASH_KEY = 'loop_post_login_hash';
const PENDING_OAUTH_TTL_MS = 15 * 60 * 1000;
let pendingOAuthMemory = null;

function readSessionJson(key) {
  try {
    const raw = sessionStorage.getItem(key);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}
function writeSessionValue(key, value) {
  try {
    if (value === null) sessionStorage.removeItem(key);
    else sessionStorage.setItem(key, typeof value === 'string' ? value : JSON.stringify(value));
  } catch { /* no session storage here */ }
}

// The sign-in of an app comes back with a one-time code in the address. It goes out of the address at once (before
// the sign-in to Loop starts), so it stays in no history, and lives through a sign-in to Loop.
function captureOAuthFromHash() {
  const rawHash = location.hash.replace(/^#\/?/, '');
  const q = rawHash.indexOf('?');
  if (q < 0 || rawHash.slice(0, q).split('/')[0].toLowerCase() !== 'connections') return;
  const params = new URLSearchParams(rawHash.slice(q + 1));
  const code = params.get('oauth_code');
  const state = params.get('oauth_state');
  const iss = params.get('oauth_iss') ?? params.get('iss');
  const error = params.get('oauth_error');
  const conn = params.get('conn') || ''; // the app that it was for
  if (code && state) pendingOAuthMemory = { code, state, ...(iss ? { iss } : {}), ...(conn ? { conn } : {}), at: Date.now() };
  else if (error) {
    const key = String(error).trim().toLowerCase();
    pendingOAuthMemory = { error: Object.hasOwn(PROBLEMS, key) ? key : 'oauth_failed', ...(conn ? { conn } : {}), at: Date.now() };
  } else return;
  writeSessionValue(PENDING_OAUTH_KEY, pendingOAuthMemory);
  history.replaceState(null, '', '#connections');
}
function takePendingOAuth() {
  const candidate = readSessionJson(PENDING_OAUTH_KEY) || pendingOAuthMemory;
  writeSessionValue(PENDING_OAUTH_KEY, null);
  pendingOAuthMemory = null;
  if (!candidate || typeof candidate !== 'object') return null;
  if (!Number.isFinite(candidate.at) || Date.now() - candidate.at > PENDING_OAUTH_TTL_MS) return null;
  return candidate;
}

// The page of an invite (people-join.js) keeps its address here while the person signs in, to an app or to
// Loop. Only that page can be the target.
const INVITE_RETURN_KEY = 'loop_invite_return';
function takeInviteReturn(why) {
  const back = readSessionJson(INVITE_RETURN_KEY);
  if (!back || back.why !== why) return null;
  writeSessionValue(INVITE_RETURN_KEY, null);
  const recent = Number.isFinite(back.at) && Date.now() - back.at <= PENDING_OAUTH_TTL_MS;
  const safe = typeof back.to === 'string' && /^\/p\/(?:[a-z0-9]{14}|#s1\.[A-Za-z0-9_-]{1,6000})$/.test(back.to);
  return recent && safe ? back : null;
}
function returnToInvite(connectedId, error) {
  const back = error || connectedId ? takeInviteReturn('signin') : null;
  if (!back || (!error && back.connId !== connectedId)) return false;
  if (error) writeSessionValue('loop_invite_error', problemText(error));
  location.replace(back.to);
  return true;
}

// The page that the person wanted, kept while they sign in to Loop.
function isSafeHash(hash) {
  if (typeof hash !== 'string' || !hash.startsWith('#')) return false;
  const { section } = readRoute(hash);
  return section !== 'notfound' && hash.length <= (section === 'install' ? 28 * 1024 : 2048);
}
function savePostLoginHash() {
  if (isSafeHash(location.hash)) writeSessionValue(POST_LOGIN_HASH_KEY, location.hash);
}
function restorePostLoginHash() {
  let saved = null;
  try {
    saved = sessionStorage.getItem(POST_LOGIN_HASH_KEY);
    sessionStorage.removeItem(POST_LOGIN_HASH_KEY);
  } catch { /* none */ }
  if (!location.hash && isSafeHash(saved)) history.replaceState(null, '', saved);
}
function clearPendingAuthStorage() {
  pendingOAuthMemory = null;
  writeSessionValue(PENDING_OAUTH_KEY, null);
  writeSessionValue(POST_LOGIN_HASH_KEY, null);
  try {
    for (const k of Object.keys(sessionStorage)) if (k.startsWith('loop.join.')) sessionStorage.removeItem(k);
  } catch { /* none */ }
}

// A sign-out in one tab signs the other tabs out too.
const SIGN_OUT_KEY = 'loop.auth.signout';
function tellOtherTabs() {
  try { localStorage.setItem(SIGN_OUT_KEY, String(Date.now())); } catch { /* none */ }
}
window.addEventListener('storage', (e) => {
  if (e.key !== SIGN_OUT_KEY || !e.newValue || !auth.signedIn) return;
  clearPendingAuthStorage();
  window.__loopAnalytics?.reset();
  if (inAccount()) {
    leaving = true;
    lock(false);
    location.replace(SIGN_IN_PATH);
    return;
  }
  signedOut();
});

// The cookie of the session goes with each call by itself: no call needs a token.
const { api, requestJson, streamFetch, registerResetHook, runResetHooks } = createSessionClient({
  getAuth: () => auth,
  getActiveSession: () => activeSession,
  onLockDashboard: () => lock(),
  onSessionExpired: () => signedOut(),
  onOAuthStart: () => writeSessionValue(INVITE_RETURN_KEY, null),
});

/** What is on screen goes away: nothing of the account stays in the page. why: what the screen says then. */
function lock(say = true) {
  auth.signedIn = false;
  blocked = say;
  activeSession = null;
  leavePage();
  runResetHooks('lock');
  syncEvents();
  shell.hideToast();
  shell.frame({ bare: true });
  if (say) showSignInProblem();
  else $('main').replaceChildren();
}
/** The sign-in of a local Loop is over. */
function signedOut() {
  auth.signedIn = false;
  checking = null;
  leavePage();
  runResetHooks('sign_out');
  setTimeout(render, 0);
}

async function signInScreen(name, ...args) {
  const mod = await import('./ui/getin.js');
  const view = document.createElement('div');
  view.className = 'view';
  shell.frame({ bare: true });
  $('top-logo-link').href = '/';
  $('main').replaceChildren(view);
  return mod[name](view, { api, toast, copy, auth, authClient, signUpPage, waitlistPage, SIGN_IN_PATH, signOut, render, frame: shell.frame }, ...args);
}
function showSignInProblem(message) {
  document.title = 'Sign in · Loop';
  const show = () => signInScreen('signInProblem', {
    message,
    again: inAccount() ? async () => {
      clearPendingAuthStorage();
      try { if (authClient?.session) await authClient.signOut(); } catch { /* go to the sign-in all the same */ }
      location.replace(SIGN_IN_PATH);
    } : null,
  }).catch(() => location.reload());
  // Loop asks first if the session is at its end: then the screen says "Sign in again".
  if (inAccount() && authClient && !message) authClient.reload().catch(() => {}).then(show);
  else show();
}

/** This person deleted their Loop, and Loop still has it. */
function deletedScreen({ until }) {
  document.title = 'Loop';
  return signInScreen('deletedLoop', {
    until,
    bringBack: async () => {
      const res = await fetch('/api/auth/bring-back', { method: 'POST', credentials: 'same-origin', cache: 'no-store' });
      if (!res.ok) throw new Error('Loop could not bring it back. Try again.');
      location.replace('/');
      await new Promise(() => {}); // the page loads again now
    },
  });
}

async function signOut(button) {
  if (button) button.disabled = true;
  window.__loopAnalytics?.track('user_signed_out', { auth_mode: auth.mode || 'local' });
  window.__loopAnalytics?.reset();
  clearPendingAuthStorage();
  try {
    if (inAccount()) {
      tellOtherTabs();
      leaving = true;
      lock(false);
      await authClient.signOut();
      location.replace(SIGN_IN_PATH);
      return;
    }
    const result = await api('/api/auth/logout', { method: 'POST' });
    if (result?.ok === false) throw new Error('no');
    tellOtherTabs();
    signedOut();
  } catch {
    if (inAccount()) showSignInProblem('Loop could not sign you out.');
    else toast('Loop could not sign you out. Load the page again.', { kind: 'err' });
  } finally {
    if (button) button.disabled = false;
  }
}

function readStatus(status) {
  auth.vaultPinSet = status.vaultPinSet === true;
  auth.vaultPinDigits = Number(status.vaultPinDigits) || 4;
  auth.vaultPinOff = status.vaultPinOff === true;
  auth.workspace = status.workspace;
  auth.analyticsId = status.analyticsId || '';
  auth.canImportLocal = status.canImportLocal === true;
  auth.localPrograms = status.localPrograms === true;
  auth.localAvailable = status.localAvailable === true;
}

async function checkAuth() {
  try {
    const status = await getAuthStatus();
    auth.mode = status.mode || 'local';
    if (!inAccount()) {
      if (typeof status.setUp !== 'boolean') throw new Error('Invalid sign-in status');
      readStatus(status);
      Object.assign(auth, { setUp: status.setUp, signedIn: status.signedIn, name: String(status.name || '').trim() });
      if (status.deleted) { await deletedScreen(status.deleted); return; }
      if (!auth.signedIn) {
        document.title = 'Sign in · Loop';
        window.__loopAnalytics?.pageview('auth-local', { section: 'auth' });
        await signInScreen('localSignIn', { isNew: !auth.setUp });
        return;
      }
      if (auth.analyticsId) window.__loopAnalytics?.identify(auth.analyticsId, { auth_mode: auth.mode });
      await start();
      return;
    }

    // The same answer says who is signed in: the cookie of the session went with the call.
    authClient = await loadAuthClient(status);
    const session = authClient.session?.id || '';
    if (!session) {
      if (oauthTxId || deviceCodeParam || authPage) {
        const flow = oauthTxId ? 'agent' : deviceCodeParam ? 'computer' : '';
        document.title = `${waitlistPage ? 'Join the waitlist' : signUpPage ? 'Create your Loop' : 'Sign in'} · Loop`;
        window.__loopAnalytics?.pageview(waitlistPage ? 'auth-waitlist' : signUpPage ? 'auth-sign-up' : 'auth-sign-in', { section: 'auth', ...(flow ? { flow: oauthTxId ? 'oauth' : 'device' } : {}) });
        await signInScreen('accountSignIn', { flow, signedIn: false });
      } else {
        savePostLoginHash();
        location.replace(SIGN_IN_PATH);
      }
      return;
    }

    if (status.deleted) { await deletedScreen(status.deleted); return; }
    if (!status.signedIn || (status.sessionId && status.sessionId !== session) ||
        (status.userId && status.userId !== authClient.user?.id)) throw new Error('Could not verify session');
    if (authPage && !oauthTxId && !deviceCodeParam) {
      // The person has a session already. Loop does not go on by itself, so the two pages cannot call each other for ever.
      await signInScreen('accountSignIn', { flow: '', signedIn: true });
      authClient.addListener(({ session: now }) => { if (now?.id !== session) location.reload(); });
      return;
    }

    activeSession = session;
    readStatus(status);
    auth.name = String(status.name || authClient.user?.name || '').trim();
    auth.email = String(status.email || authClient.user?.email || '').trim();
    auth.signedIn = true;
    if (auth.analyticsId) window.__loopAnalytics?.identify(auth.analyticsId, { auth_mode: auth.mode });
    authClient.addListener(({ session: now }) => {
      if (leaving || !auth.signedIn || now?.id === activeSession) return;
      window.__loopAnalytics?.reset(); // another account: a new document has nothing of this one
      leaving = true;
      lock(false);
      location.reload();
    });
    restorePostLoginHash();
    await start();
  } catch (err) {
    console.warn('[Loop auth]', err?.message || err);
    window.__loopAnalytics?.trackError('auth_check_failed');
    lock();
  }
}

/** Signed in: the question of an agent or a computer that wants to connect comes first, then the pages. */
async function start() {
  if (oauthTxId) {
    document.title = 'Connect an agent · Loop';
    window.__loopAnalytics?.pageview('oauth-consent', { section: 'oauth_consent' });
    await signInScreen('connectAgent', oauthTxId);
  } else if (deviceCodeParam) {
    document.title = 'Connect a computer · Loop';
    window.__loopAnalytics?.pageview('device-approval', { section: 'device_approval' });
    await signInScreen('connectComputer', deviceCodeParam);
  } else await render();
}

// The set up of the account, read once. A new Loop that opens with no address goes to #welcome; an address wins.
// The Look of the account is put on here, so a second device has the Look of the first one.
let onboarding = null;
async function checkOnboarding() {
  onboarding = {};
  try { onboarding = await api('/api/onboarding'); } catch { return; }
  const saved = onboarding?.onboarding || {};
  const theme = window.loopTheme?.get?.();
  const autoNight = typeof saved.autoNight === 'boolean' ? saved.autoNight : theme?.autoNight;
  if (saved.look && theme && (theme.look !== saved.look || theme.autoNight !== autoNight)) window.loopTheme.set(saved.look, { autoNight });
  if (onboarding?.needsOnboarding && /^#?\/?(?:home)?\/?$/i.test(location.hash)) history.replaceState(null, '', '#welcome');
}

/* ===========================
   THE PAGE ON SCREEN
   =========================== */
const $ = (id) => document.getElementById(id);
// The overview without the input schemas of all tools: they make it ten times as big, and no list shows them.
const data = createData((url) => requestJson(url === '/api/overview' ? '/api/overview?schemas=0' : url));
registerResetHook(() => data.clear());

let seq = 0;
let current = null; // { seq, route, page (what the page gave back), ui }
let lastPlace = '#home'; // the page before one that adds something: the X goes there
let viaLink = false; // a click on a link made this move, so the new page starts at its top
const scrolls = new Map(); // address → where the person was on that page
if ('scrollRestoration' in history) history.scrollRestoration = 'manual';

const SLOW_MS = 400; // a page that takes longer shows its grey bars
const calm = window.matchMedia?.('(prefers-reduced-motion: reduce)');

/** What a page gets: page(root, ui, route). */
function makeUi(mine) {
  const offs = new Set();
  const isCurrent = () => mine === seq;
  const ui = {
    api: (url, opts = {}) => {
      if ((opts.method || 'GET').toUpperCase() === 'GET') return api(url, opts);
      data.changed();
      return api(url, opts).catch((err) => {
        // A Loop on a computer that shows the account of a hosted one: most things change there only.
        if (err?.data?.code === 'USE_CLOUD_WORKSPACE') shell.lookOnly(() => location.assign(safeSignInUrl(err.data.cloudUrl)));
        throw err;
      }).finally(() => data.changed());
    },
    /** send('POST', '/api/x', { body }) → the answer. */
    send: (method, url, body) => ui.api(url, { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }),
    streamFetch,
    /** fn(answer) runs at once with the last answer that Loop has, and again when a newer one is different. */
    load: async (url, fn = () => {}) => {
      const kept = data.peek(url);
      if (kept === undefined) {
        const value = await data.fresh(url);
        if (isCurrent()) fn(value);
        return value;
      }
      fn(kept);
      data.fresh(url).then((value) => { if (isCurrent() && value !== kept) fn(value); }, () => {});
      return kept;
    },
    /** The answer from the server now. */
    fresh: (url) => data.fresh(url),
    peek: data.peek,
    auth,
    toast,
    copy,
    isCurrent,
    go,
    redraw: () => { if (isCurrent()) render(); },
    /** The link at the top left: ui.back('Skills', '#skills'); ui.back(null) for none. */
    back: (label, href) => { ui.backLink = label ? { label, href } : null; if (current?.ui === ui) shell.setBack(ui.backLink); },
    title: (text) => { ui.titleText = text; if (current?.ui === ui) document.title = `${text} · Loop`; },
    /** fn(kinds) runs on a live change (kinds: a Set of 'agents', 'apps', 'approvals', 'skills', 'memory', 'vault', 'policies', 'people', 'activity'). Ends with the page. */
    onLive: (fn) => { live.add(fn); const off = () => live.delete(fn); offs.add(off); return off; },
    /** Runs when the page leaves. */
    onLeave: (fn) => { offs.add(fn); return () => offs.delete(fn); },
    end: () => { for (const off of offs) { try { off(); } catch { /* the others too */ } } offs.clear(); },
    signIn: (opts) => signIn(ui, opts),
    /** What the sign-in that came back in this same tab gave: { id, ok, code, problem, ready, next } or null. Read once. */
    lastSignIn: () => { const got = lastSignIn; lastSignIn = null; return got; },
    signOut,
    vaultOpen: shell.setVaultOpen,
    onboarding: () => onboarding,
    lastPlace: () => lastPlace,
    getAuthClient: () => authClient,
    inAccount: () => auth.mode === 'better-auth',
    // Loop can see the programs of this Mac: a local Loop, or the owner of this computer.
    onThisMac: () => auth.mode !== 'better-auth' || (auth.workspace === 'local' && auth.canImportLocal === true) || auth.localPrograms === true,
    backLink: undefined,
    titleText: '',
  };
  return ui;
}

/** Goes to an address of Loop: go('#agents'). The same address draws the page again. */
function go(hash) {
  viaLink = true;
  if (hash === location.hash) render();
  else location.hash = hash;
}

function leavePage() {
  if (current) {
    const { page, ui } = current;
    current = null;
    try { page?.destroy?.(); } catch (err) { console.warn('[Loop] page', err); }
    ui.end();
  }
  seq += 1;
}

async function render() {
  if (!auth.signedIn) {
    shell.frame({ bare: true });
    syncEvents();
    if (!blocked && !checking) checking = checkAuth();
    return;
  }
  if (oauthTxId || deviceCodeParam) return;
  const inviteBack = takeInviteReturn('login');
  if (inviteBack) { location.replace(inviteBack.to); return; }
  if (!onboarding) await checkOnboarding();
  if (!auth.signedIn) return;
  syncEvents();

  const route = readRoute();
  if (route.section === 'connections') {
    if (route.sub) { history.replaceState(null, '', `#home?app=${encodeURIComponent(route.sub)}`); await render(); } else await connectionsReturn(route.params);
    return;
  }
  const moved = movedTo(route);
  if (moved) {
    history.replaceState(null, '', moved);
    await render();
    return;
  }

  const was = current;
  const sameAddress = was?.route.hash === route.hash;
  // A move inside one page (#agents to #agents/<id>): the page can open the new part in place.
  if (was && !sameAddress && was.route.section === route.section && was.page?.route) {
    try {
      if (was.page.route(route)) {
        was.route = route;
        if (PAGES[route.section]?.nav !== 'add') lastPlace = route.hash;
        shell.setBack(was.ui.backLink === undefined ? PAGES[route.section]?.back || null : was.ui.backLink);
        viaLink = false;
        return;
      }
    } catch (err) { console.warn('[Loop] page', err); }
  }

  const mine = ++seq;
  const def = PAGES[route.section] || { title: 'Not here', nav: '', load: null };
  const ui = makeUi(mine);
  const main = $('main');
  const view = document.createElement('div');
  view.className = 'view';
  view.hidden = true;
  main.append(view);
  route.isCurrent = ui.isCurrent;
  const restore = !viaLink && !sameAddress ? scrolls.get(route.hash) || 0 : sameAddress ? null : 0;
  viaLink = false;
  if (was && !sameAddress) scrolls.set(was.route.hash, window.scrollY);

  let shown = null; // a promise: the page is on screen
  const show = () => { shown ||= turnPage(); return shown; };
  const turnPage = async () => {
    if (mine !== seq) { view.remove(); ui.end(); return; }
    const swap = () => {
      if (mine !== seq) { view.remove(); ui.end(); return; }
      if (was) {
        try { was.page?.destroy?.(); } catch (err) { console.warn('[Loop] page', err); }
        was.ui.end();
      }
      for (const el of [...main.children]) if (el !== view) el.remove();
      view.hidden = false;
      current = { seq: mine, route, page: null, ui };
      if (def.nav !== 'add') lastPlace = route.hash;
      shell.frame({ bare: def.bare === true, nav: def.nav, back: ui.backLink === undefined ? def.back || null : ui.backLink, close: lastPlace });
      document.title = `${ui.titleText || def.title} · Loop`;
      if (restore !== null) window.scrollTo(0, restore);
      if (!sameAddress) shell.pageTurned();
      status?.place(route.section);
    };
    const turn = was && !sameAddress && typeof document.startViewTransition === 'function' && !document.hidden && !calm?.matches;
    if (!turn) { swap(); return; }
    const t = document.startViewTransition(swap);
    t.ready.catch(() => {});
    t.finished.catch(() => {});
    await t.updateCallbackDone.catch(() => {});
  };

  const loading = () => { if (mine === seq && !view.childElementCount) view.innerHTML = String(skeleton(route.section === 'home' ? { field: 'Add an app, or find anything' } : {})); };
  const slow = setTimeout(() => { loading(); show(); }, was ? SLOW_MS : 60);
  let page = null;
  try {
    if (!def.load) notHere(view);
    else {
      const mod = await def.load();
      if (mine !== seq) { view.remove(); ui.end(); clearTimeout(slow); return; }
      if (view.firstElementChild?.getAttribute('aria-busy')) view.replaceChildren();
      const drawn = (def.call ? mod[def.call] : mod.default)(view, ui, route);
      if (shown) loading(); // the page is on screen, and has nothing to draw yet
      page = await drawn;
    }
  } catch (err) {
    if (mine === seq) { console.warn('[Loop] page', err); problem(view, err); }
  }
  clearTimeout(slow);
  await show();
  if (mine !== seq || current?.seq !== mine) return;
  current.page = page || null;
  placeOpen(view); // a panel that the page opened while it was not on screen yet
  // Where the keyboard goes on: the field that the page wants (data-focus), else its title, for a screen reader.
  if (!view.contains(document.activeElement)) (view.querySelector('[data-focus]') || (!sameAddress && was ? view.querySelector('.sh-h, [aria-level="1"]') : null))?.focus({ preventScroll: true });
  try { page?.shown?.(); } catch (err) { console.warn('[Loop] page', err); }
  warmPages();
  const stats = window.__loopAnalytics;
  if (stats && route.section !== 'vault') stats.pageview(stats.sanitizeHash(route.hash) || `#${route.section}`, { section: route.section });
}

// The code of the menu's pages comes when the browser has nothing to do: a click in the menu then shows the page at once.
let warm = false;
function warmPages() {
  if (warm) return;
  warm = true;
  const idle = window.requestIdleCallback || ((fn) => setTimeout(fn, 1000));
  const names = ['home', 'agents', 'skills', 'vault', 'add'];
  const next = () => {
    const name = names.shift();
    if (name) PAGES[name].load().catch(() => {}).finally(() => idle(next));
  };
  idle(next);
}

/** A page that says one thing, and what to do now. */
const says = (lead, title, text, action) => String(sheet({ size: 'card', title: '', body: h`<div class="H">${lead}<b>${title}</b><p>${text}</p><span class="BS">${action}</span></div>` }));
const HELP = 'https://github.com/mattsegura/loop#readme';

function notHere(view) {
  view.innerHTML = says(tile('search', 'hg'), 'This page is not here', 'The link is old, or it has a mistake in it.', btn('Go to Home', { href: '#home' }));
}
function problem(view, err) {
  if (err?.status === 404) { notHere(view); return; }
  const off = navigator.onLine === false;
  const many = err?.status === 429;
  view.innerHTML = off ? says(tile('nowifi', 'hg wb'), 'You are offline', 'Loop tries again by itself.', btn('Try now', { act: 'again' }))
    : err?.status === 403 ? says(tile('lock', 'hg'), 'You cannot open this', 'It belongs to another person.', btn('Go to Home', { href: '#home' }))
      : many ? says(tile('clock', 'hg'), 'Too many tries', 'Wait for one minute.', btn('Try again', { act: 'again', disabled: true }))
        : says(tile('alert', 'hg nb'), 'Loop does not answer', 'The problem is in Loop. You did nothing wrong.', h`${btn('Try again', { act: 'again' })}${btn('Get help', { kind: 'g', href: HELP })}`);
  const again = view.querySelector('[data-act=again]');
  again?.addEventListener('click', () => render(), { once: true });
  if (many) setTimeout(() => { again.disabled = false; }, 60000);
  if (off) window.addEventListener('online', () => render(), { once: true });
}

/* ===========================
   THE RETURN OF A SIGN-IN, AND LINKS TO AN APP
   =========================== */
// #connections?oauth_code=…&oauth_state=…, ?oauth_error=…, ?connected=<id>, ?conn=<id>, ?signin=<id>, ?panel=add
let lastSignIn = null; // what the last sign-in in this tab gave: { id, ok, code, ready, next }
async function connectionsReturn(params) {
  captureOAuthFromHash();
  const pending = takePendingOAuth();
  const code = pending?.code || params.get('oauth_code');
  const state = pending?.state || params.get('oauth_state');
  const iss = pending?.iss || params.get('oauth_iss') || params.get('iss') || '';
  let error = pending?.error || params.get('oauth_error') || '';
  let connected = params.get('oauth_connected') || params.get('connected') || '';
  let conn = pending?.conn || params.get('conn') || '';
  const startId = params.get('signin') || '';
  history.replaceState(null, '', `${location.pathname || '/'}#home`);

  const isReturn = Boolean((code && state) || error || connected);
  // This can be the small window of a sign-in: then another window of Loop waits for the answer.
  let small = isReturn && await someoneWaits(connected || conn);
  let ready = true;
  let next = '';
  if (code && state && !error) {
    try {
      const res = await api('/api/mcps/oauth/finish', { method: 'POST', body: JSON.stringify({ code, state, ...(iss ? { iss } : {}) }) });
      connected = res?.connected || connected;
      ready = res?.ready !== false;
      next = ready ? '' : String(res?.discoveryError || res?.readiness?.nextStep || '');
    } catch (err) {
      error = problemCode(err);
      // Loop knows now which app it was for: only the window that waits for that app gets the answer.
      const failed = err?.data?.connId;
      if (!conn && typeof failed === 'string' && failed) {
        conn = failed;
        small = small && await someoneWaits(conn);
      }
    }
  }
  if (small) {
    tellWaiting({ ok: !error, id: connected || conn, code: error, ready, next });
    shell.frame({ bare: true });
    $('main').innerHTML = `<div class="view">${sheet({ size: 'card', title: '', body: empty({ icon: 'check', title: 'You can close this window', text: 'Loop goes on in the other one.', action: btn('Open Loop', { kind: 'o', href: '#home' }) }) })}</div>`;
    setTimeout(() => window.close(), 150);
    return;
  }
  if (returnToInvite(connected, error || (ready ? '' : 'discovery_failed'))) return;

  const from = signInCameFrom();
  if (error || connected) {
    const id = connected || conn || from?.id || '';
    lastSignIn = { id, ok: !error, code: error, problem: error ? problemText(error) : '', ready, next };
    if (!id) {
      toast(problemText(error), { kind: 'err' });
      go('#home');
    } else if (from && /^#?\/?(?:welcome|home|$)/.test(from.hash)) go(from.hash || '#home');
    else go(`#add/${encodeURIComponent(id)}`);
    return;
  }
  if (startId) { go(`#add/${encodeURIComponent(startId)}?signin=1`); return; }
  if (conn) {
    const more = new URLSearchParams();
    if (params.get('repair') === '1') more.set('repair', '1');
    const agent = String(params.get('forAgent') || '').trim();
    if (/^[A-Za-z0-9_.:-]{1,120}$/.test(agent)) more.set('forAgent', agent);
    go(`#home?app=${encodeURIComponent(conn)}${more.size ? `&${more}` : ''}`);
    return;
  }
  const panel = params.get('panel');
  if (panel === 'add') { go('#add'); return; }
  if (panel === 'import') { go('#add/found'); return; }
  await render();
}

/* ===========================
   LIVE: what changes in Loop shows at once
   =========================== */
const live = new Set(); // functions of the page on screen
const KIND_OF = { connections: 'apps', mcps: 'apps', agents: 'agents', skills: 'skills', policies: 'policies', profiles: 'profiles', memory: 'memory', vault: 'vault', people: 'people', activity: 'activity', approvals: 'approvals', settings: 'settings' };
let changed = new Set();
let changeTimer = null;
let events = null;
let eventsTimer = null;
let eventsTries = 0;
let bootId = null;
const RETRY_MS = [2000, 5000, 15000];

function happened(kind) {
  changed.add(kind);
  data.changed();
  clearTimeout(changeTimer);
  changeTimer = setTimeout(flush, kind === 'approvals' ? 30 : 250);
}
function flush() {
  if (!auth.signedIn) return;
  const kinds = changed;
  changed = new Set();
  status?.refresh(kinds);
  for (const fn of [...live]) { try { fn(kinds); } catch (err) { console.warn('[Loop] live', err); } }
  try {
    const p = current?.page?.refresh?.(kinds);
    p?.catch?.(() => {});
  } catch (err) { console.warn('[Loop] live', err); }
}

function syncEvents() {
  if (!auth.signedIn) {
    events?.close();
    events = null;
    clearTimeout(eventsTimer);
    eventsTimer = null;
    eventsTries = 0;
    changed.clear();
    return;
  }
  if (events || eventsTimer || typeof EventSource === 'undefined') return;
  const es = new EventSource('/events');
  events = es;
  const on = (name, fn) => es.addEventListener(name, (e) => { if (auth.signedIn && events === es) fn(e); });
  on('hello', (e) => {
    eventsTries = 0;
    shell.offline(false);
    const isNew = bootId && e.data && e.data !== bootId;
    bootId = e.data;
    if (isNew) { // Loop has a new version, or it started again
      if (isBusy()) shell.loopIsNew(() => location.reload());
      else location.reload();
      return;
    }
    happened('approvals');
  });
  on('reload', (e) => {
    if (typeof e.data === 'string' && e.data.trim().startsWith('{')) happened('all');
    else if (!isBusy()) location.reload(); // a file of Loop changed (only while Loop is made)
  });
  for (const name of Object.keys(KIND_OF)) on(name, () => happened(KIND_OF[name]));
  on('added', (e) => {
    try {
      const added = JSON.parse(e.data);
      if (added?.name) toast(`${added.agent} added ${added.name}`);
    } catch { /* no name */ }
    happened('apps');
  });
  es.onerror = () => {
    if (!auth.signedIn || events !== es) return;
    // The browser connects again by itself, but not after an answer that is no stream (Loop starts again, or the
    // session ended). The cookie of the session goes with each connection: there is no token to make new.
    const dead = es.readyState === 2;
    fetch('/api/auth/status', { credentials: 'same-origin', cache: 'no-store' })
      .then((r) => (r.ok ? r.json() : null))
      .then((st) => {
        if (events !== es || !auth.signedIn) return;
        if (st?.signedIn === false) {
          es.close();
          events = null;
          if (inAccount()) lock();
          else signedOut();
        } else if (dead) eventsAgain(es);
      })
      .catch(() => {
        if (events !== es) return;
        shell.offline(true, tryNow);
        if (dead) eventsAgain(es);
      });
  };
}
/** Connects again after a wait that grows. */
function eventsAgain(es) {
  es.close();
  events = null;
  const wait = RETRY_MS[Math.min(eventsTries, RETRY_MS.length - 1)];
  eventsTries += 1;
  clearTimeout(eventsTimer);
  eventsTimer = setTimeout(() => { eventsTimer = null; syncEvents(); }, wait);
}
function tryNow() {
  if (!auth.signedIn) return;
  shell.offline(false);
  events?.close();
  events = null;
  clearTimeout(eventsTimer);
  eventsTimer = null;
  syncEvents();
  happened('all');
}
window.addEventListener('online', tryNow);
window.addEventListener('offline', () => { if (auth.signedIn) shell.offline(true, tryNow); });
document.addEventListener('visibilitychange', async () => {
  if (document.hidden || !auth.signedIn) return;
  happened('all');
  try { // the PIN, for example, can be another one now
    const status = await getAuthStatus();
    if (!auth.signedIn) return;
    if (inAccount() && !status.signedIn) { lock(); return; } // signed out in another window
    if (inAccount() && status.sessionId && status.sessionId !== activeSession) { // another sign-in, in another window
      window.__loopAnalytics?.reset();
      leaving = true;
      lock(false);
      location.reload();
      return;
    }
    if (status.signedIn) readStatus(status);
  } catch { /* the next time */ }
});

/** The person types, or the page says that it must not change now. */
function isBusy() {
  const el = document.activeElement;
  const typing = el && (el.matches('input:not([type=checkbox]):not([type=radio]), textarea, select') || el.isContentEditable) && String(el.value || el.textContent || '').length > 0;
  return Boolean(typing || document.querySelector('[data-busy], .CF[data-strip]') || current?.page?.busy?.());
}

/* ===========================
   KEYS, AND THE START
   =========================== */
document.addEventListener('keydown', (e) => {
  if (!auth.signedIn || e.defaultPrevented || document.body.classList.contains('bare')) return;
  const typing = e.target instanceof Element && e.target.closest('input, textarea, select, [contenteditable]');
  if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    const field = document.querySelector('[data-ask]');
    if (field && current?.route.section === 'add') field.focus();
    else go('#add');
    return;
  }
  if (e.key === 'Escape') {
    // What is open in place closes first (ui/kit.js). A field with text lets go first. Then the X of the menu.
    const x = $('nav-add');
    if (!x.hasAttribute('aria-current')) return;
    e.preventDefault();
    if (typing && String(typing.value ?? typing.textContent).trim() && current?.route.section !== 'add') typing.blur();
    else go(x.getAttribute('href'));
    return;
  }
  if (typing || e.altKey || e.shiftKey) return;
  if ((e.metaKey || e.ctrlKey) && e.key === 'Enter' && !e.repeat && current?.route.section === 'approvals') {
    // The yes of the question on screen, but not where Loop advises a no (there the yes is the quiet button).
    const yes = document.querySelector('.view:not([hidden]) .ak-p .B[data-act=yes]:not(.g)');
    if (yes) { e.preventDefault(); yes.click(); }
    return;
  }
  if (e.metaKey || e.ctrlKey) return;
  const to = { h: '#home', a: '#agents', s: '#skills', v: '#vault', ',': '#settings' }[e.key.toLowerCase()];
  if (to) { e.preventDefault(); go(to); }
});

document.addEventListener('click', (e) => {
  const link = e.target instanceof Element ? e.target.closest('a[href^="#"]') : null;
  if (!link || e.defaultPrevented || e.metaKey || e.ctrlKey || e.shiftKey || e.button) return;
  viaLink = !link.matches('#top-back');
  if (link.getAttribute('href') === location.hash) { e.preventDefault(); window.scrollTo({ top: 0, behavior: calm?.matches ? 'auto' : 'smooth' }); viaLink = false; }
});
$('skip-link').addEventListener('click', (e) => { e.preventDefault(); $('main').focus(); });

const status = startStatus({ data, shell, isSignedIn: () => auth.signedIn, section: () => current?.route.section || '' });
registerResetHook(() => status.clear());

window.addEventListener('hashchange', render);
window.addEventListener('pagehide', (e) => { if (e.persisted && inAccount() && auth.signedIn) lock(false); });
window.addEventListener('pageshow', (e) => { if (e.persisted && inAccount()) location.reload(); });

captureOAuthFromHash();
render();
