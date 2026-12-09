// Loop — dashboard (Home, Profiles, Skills, Memory, Vault, Settings).

import './inline-expand.js'; // pop-ups and dialogs open inline under their row
import { renderImportFromAgents } from './agents-view.js';
import { closeAgentPopup, openAgentPopup } from './agent-popup.js';
import { openAddAgent } from './add-agent.js';
import { canAddLocalProgram, closeConnectionPopup, openAddConnectionPopup, openConnectionPopup } from './connection-popup.js';
import { destroyMemoryView, renderMemory } from './memory-view.js';
import { resetPeople } from './people.js';
import { INSTALL_KINDS } from './agent-mark.js';
import { SIGN_IN_PATH, clerkAuthPage, deviceCodeParam, getAuthStatus, loadClerkApp, oauthTxId, signUpPage, withAuthTimeout } from './clerk-app.js';
import { confirmDialog } from './components/confirm-dialog.js';
import { isMode, stricterMode, vaultSecretName } from './approval-modes.js';
import { createSessionClient } from './core/session-client.js';
import { createApprovalDialogController } from './views/approval-dialog.js';
import { createApprovalBannerController } from './views/approval-banner.js';
import { renderVault as renderVaultView } from './views/vault-view.js';
import { renderSkills as renderSkillsView } from './views/skills-view.js';
import { renderProfiles } from './views/profiles-view.js';
import { renderInstallProfile } from './views/install-profile-view.js';
import { renderHome as renderHomeView } from './views/home-view.js';
import { renderCatalog } from './views/catalog-view.js';
import { destroyOnboarding, renderOnboarding, writeForYouCache } from './views/onboarding-view.js';
import { LN_CHEV, createSettingsController, lnIcon } from './views/settings-view.js';
import { PF_CHECK_ICON, PF_GEAR_ICON, createProfileManager, extractProfileRecords, itemInActiveProfile as itemInProfile, profileNameOf } from './views/profile-manager.js';
import { recoverOAuthConsentError, renderDeviceApprovalScreen as renderDeviceApprovalView, renderOAuthLocalRestore, wireOAuthConsentActions } from './views/oauth-and-device.js';
import { customProfilesOf, formatToolResult, formatUpdatedAt, getToolCounts, groupConnectionsByCategory, openLogoDialog, parseArgsInput, parseEnvLines, parseHeaderLines, renderConnLogo } from './views/connection-helpers.js';
import { createSideChromeController, pageTop, railHtml, whenShown, wireSideRail } from './views/side-chrome.js';
import { createDashboardEventsController } from './views/dashboard-events.js';
import { OAUTH_ERROR_MESSAGES, formatOAuthError, handleConnectionOAuthRoute, renderAuthScreen, renderAuthUnavailable, renderClerkScreen, signOutOfLoop, startInstantSignIn } from './views/auth-screens.js';

// The five places in the top bar, Settings behind the gear, and the addresses that open over a page.
const PAGES = {
  home: 'Home',
  profiles: 'Profiles', // #profiles, #profiles/<id> (views/profiles-view.js)
  skills: 'Skills', // #skills, #skills/<id>
  memory: 'Memory',
  catalog: 'Catalog', // #catalog (views/catalog-view.js): opens from Home
  vault: 'Vault',
  settings: 'Settings',
  connections: 'Connections', // no page of its own: the sign-in return and old links open a connection on Home
  agents: 'Agents', // no page of its own: opens an agent over Home, or Settings › Agents
  welcome: 'Set up Loop', // Onboarding (views/onboarding-view.js): the whole page, no menus
  install: 'Install Profile', // #install, #install=v1.<link> (views/install-profile-view.js)
};
// The top bar's place for each page.
const NAV_OF = { connections: 'home', agents: 'home', welcome: 'home', install: 'profiles', catalog: 'home' };
const navOf = (section) => NAV_OF[section] || section;

const DEFAULT_POLICIES = {
  default: 'auto',
  vaultTypes: {
    payment: 'always_ask',
    login: 'always_ask',
    api_key: 'auto',
    note: 'auto',
  },
  categories: {},
  connections: {},
  tools: {},
  // By what a tool says about itself; mirrors lib/policies.mjs.
  toolKinds: {
    write: 'auto',
    destructive: 'auto',
    unmarked: 'auto',
  },
  actions: {
    delete: 'always_ask',
    add_local: 'always_ask',
    repoint: 'always_ask',
  },
};

// What a tool says about itself, from its annotations; mirrors toolKindOf in lib/policies.mjs.
function toolKindOf(annotations) {
  const a = annotations && typeof annotations === 'object' && !Array.isArray(annotations) ? annotations : null;
  if (a?.readOnlyHint === true) return 'read';
  if (a?.destructiveHint === true) return 'destructive';
  if (a?.destructiveHint === false) return 'write';
  return 'unmarked';
}

const VAULT_TYPE_META = {
  api_key: { label: 'API Key', option: 'API Key', desc: 'Tokens and developer API keys' },
  login: { label: 'Login', option: 'Login / Password', desc: 'Account passwords and sign-in credentials' },
  payment: { label: 'Payment', option: 'Payment / Card', desc: 'Cards, billing, and checkout credentials' },
  note: { label: 'Note', option: 'Note', desc: 'Private notes and misc values' },
};

const PROFILE_MENU_ACTIONS = [
  ['name', 'Edit name', '✎'],
  ['icon', 'Change Icon', '☻'],
  ['color', 'Change Color', '◉'],
  ['settings', 'Settings', PF_GEAR_ICON],
  ['delete', 'Delete profile', '×'],
];
const EXPORT_SETTINGS_SUB = 'Settings and connections only (no Vault secrets and no Memory)';

const uiState = {
  activeProfile: 'all',
  vaultModeOpen: '',
  profileMenu: false,
  profileQuery: '',
  skillSearch: '',
  skillCache: new Map(), // skillId -> { loading, error, data }
  homeSearch: '',
  homeProfile: '', // the profile that Home shows ('' = not read yet, 'all' = everything)
  vaultSearch: '',
};

let latestProfileRecords = [];
let profileRecordsLoaded = false;
// Profiles have a page of their own (#profiles). The other pages filter by profile with a pill of their own,
// so the top bar has no profile switcher.
const PROJECTS_IN_UI = false;
const switcherRows = () => [];

let renderSeq = 0;
let pendingApprovals = [];
// The other lists of "Needs you" from GET /api/approvals: open Vault forms, "Which account?" questions and
// computers that an agent could not reach. Home shows a row for each one, and the Home badge counts them.
const NO_NEEDS_MORE = Object.freeze({ keyRequests: [], accountChoices: [], offlineComputers: [], memoryProblems: [], memoryWaiting: [], memoryConfig: null });
let needsMore = NO_NEEDS_MORE;
const setNeedsMore = (next) => { needsMore = { ...NO_NEEDS_MORE, ...(next || {}) }; };
// An estimate away from Home (Home counts its own rows): a memory app that is signed out can also have a sign-in row.
const needsMoreCount = () => needsMore.keyRequests.length + needsMore.accountChoices.length + needsMore.offlineComputers.length
  + needsMore.memoryProblems.length + needsMore.memoryWaiting.filter((w) => w && w.count > 0).length;
const inFlightApprovals = new Set();
// Home lists pending approvals in its Needs you group; while it is on screen it registers a repaint
// here and the banner above the page stays empty so a request is not shown twice.
let approvalsOnHome = null;
const phoneHome = window.matchMedia?.('(max-width: 640px)') || { matches: false };
phoneHome.addEventListener?.('change', () => approvalsOnHome?.());

const auth = { mode: null, setUp: true, signedIn: false, name: '', email: '' };
let clerk = null;
let activeClerkSession = null;
let authCheck = null;
let authFailed = false;
let leavingDashboard = false;
const canImportFromMac = () => auth.mode !== 'clerk' ||
  (auth.workspace === 'local' && auth.canImportLocal === true);
const canRestoreMac = () => auth.mode === 'clerk' && auth.workspace === 'personal' && auth.localAvailable === true;
let oauthFinishing = false;

const PENDING_OAUTH_KEY = 'loop_pending_oauth';
const POST_LOGIN_HASH_KEY = 'loop_post_login_hash';
const PENDING_OAUTH_TTL_MS = 15 * 60 * 1000;
let pendingOAuthMemory = null;
let pendingApprovalsFocus = false;
let pendingApprovalFocusId = '';

// Who lends which connection to this Loop (lib/people.mjs), from the last Home.
let lentBy = new Map();

// The page on screen, so render() can tell a move to another page from a redraw of the same one.
let shownSection = null;
// Resolves once the page being drawn is on screen and loaded, or a newer draw has replaced it.
let pageShown = Promise.resolve();
let currentPageTurn = null;
const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)');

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
  } catch {
    // sessionStorage may be unavailable in restricted contexts
  }
}

// Pulls OAuth callback parameters out of the fragment immediately at boot (before Clerk loads)
// so the one-time code never lingers in the address bar or history and survives a full sign-in.
function captureOAuthFromHash() {
  const rawHash = location.hash.replace(/^#\/?/, '');
  const qIndex = rawHash.indexOf('?');
  if (qIndex < 0) return;
  const section = rawHash.slice(0, qIndex).split('/')[0].toLowerCase();
  if (section !== 'connections') return;
  const hashParams = new URLSearchParams(rawHash.slice(qIndex + 1));
  const code = hashParams.get('oauth_code');
  const state = hashParams.get('oauth_state');
  const iss = hashParams.get('oauth_iss') ?? hashParams.get('iss');
  const error = hashParams.get('oauth_error');
  if (code && state) {
    pendingOAuthMemory = { code, state, ...(iss ? { iss } : {}), at: Date.now() };
    writeSessionValue(PENDING_OAUTH_KEY, pendingOAuthMemory);
    history.replaceState(null, '', '#connections');
  } else if (error) {
    const codeKey = String(error).trim().toLowerCase();
    const safeCode = /^[a-z0-9_-]{1,64}$/.test(codeKey) && Object.hasOwn(OAUTH_ERROR_MESSAGES, codeKey)
      ? codeKey
      : 'oauth_failed';
    pendingOAuthMemory = { error: safeCode, at: Date.now() };
    writeSessionValue(PENDING_OAUTH_KEY, pendingOAuthMemory);
    history.replaceState(null, '', '#connections');
  }
}

function takePendingOAuth() {
  const stored = readSessionJson(PENDING_OAUTH_KEY);
  writeSessionValue(PENDING_OAUTH_KEY, null);
  const candidate = stored || pendingOAuthMemory;
  pendingOAuthMemory = null;
  if (!candidate || typeof candidate !== 'object') return null;
  if (!Number.isFinite(candidate.at) || Date.now() - candidate.at > PENDING_OAUTH_TTL_MS) return null;
  return candidate;
}

// The page of an invite (people-join.js) keeps its address here while the person signs in, to a service or to
// this Loop. Only that page can be the target.
const INVITE_RETURN_KEY = 'loop_invite_return';
function takeInviteReturn(why) {
  const back = readSessionJson(INVITE_RETURN_KEY);
  if (!back || back.why !== why) return null;
  writeSessionValue(INVITE_RETURN_KEY, null);
  const fresh = Number.isFinite(back.at) && Date.now() - back.at <= PENDING_OAUTH_TTL_MS;
  const safe = typeof back.to === 'string' && /^\/p\/(?:[a-z0-9]{14}|#s1\.[A-Za-z0-9_-]{1,6000})$/.test(back.to);
  return fresh && safe ? back : null;
}

// A sign-in that started on the page of an invite ends there, with its result.
function returnToInvite(connectedId, error) {
  const back = error || connectedId ? takeInviteReturn('signin') : null;
  if (!back || (!error && back.connId !== connectedId)) return false;
  if (error) writeSessionValue('loop_invite_error', formatOAuthError(error));
  location.replace(back.to);
  return true;
}

function isSafeRouteHash(hash) {
  if (typeof hash !== 'string' || !hash.startsWith('#')) return false;
  const seg = hash.replace(/^#\/?/, '').split(/[/?=]/)[0].toLowerCase();
  const maxLen = seg === 'install' ? 28 * 1024 : 2048;
  if (hash.length > maxLen) return false;
  return seg === 'approvals' || Object.hasOwn(PAGES, seg);
}

function savePostLoginHash() {
  if (isSafeRouteHash(location.hash)) {
    writeSessionValue(POST_LOGIN_HASH_KEY, location.hash);
  }
}

function restorePostLoginHash() {
  let saved = null;
  try {
    saved = sessionStorage.getItem(POST_LOGIN_HASH_KEY);
    sessionStorage.removeItem(POST_LOGIN_HASH_KEY);
  } catch {
    saved = null;
  }
  if (!location.hash && isSafeRouteHash(saved)) {
    history.replaceState(null, '', saved);
  }
}

const SIGN_OUT_STORAGE_KEY = 'loop.auth.signout';

function notifyOtherTabsSignOut() {
  try {
    localStorage.setItem(SIGN_OUT_STORAGE_KEY, String(Date.now()));
  } catch {
    // Ignore storage errors in private browsing or restricted iframes.
  }
}

if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
  window.addEventListener('storage', (e) => {
    if (e.key !== SIGN_OUT_STORAGE_KEY || !e.newValue || !auth.signedIn) return;
    clearPendingAuthStorage();
    window.__loopAnalytics?.reset();
    closeSettings({ immediate: true });
    clearApprovalBanner();
    auth.signedIn = false;
    authCheck = null;
    if (auth.mode === 'clerk') {
      leavingDashboard = true;
      lockDashboard(false);
      location.replace(SIGN_IN_PATH);
      return;
    }
    render();
  });
}

function clearPendingAuthStorage() {
  pendingOAuthMemory = null;
  writeSessionValue(PENDING_OAUTH_KEY, null);
  writeSessionValue(POST_LOGIN_HASH_KEY, null);
  try {
    const toClear = [];
    for (let i = 0; i < sessionStorage.length; i += 1) {
      const k = sessionStorage.key(i);
      if (k && k.startsWith('loop.join.')) toClear.push(k);
    }
    for (const k of toClear) sessionStorage.removeItem(k);
  } catch {
    // sessionStorage may be unavailable
  }
}

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[ch]));
}

function clearToast({ keepErrors = false } = {}) {
  const el = document.getElementById('toast');
  if (keepErrors && el?.classList.contains('show') && el.classList.contains('err')) return;
  clearTimeout(toast._timer);
  if (!el) return;
  el.classList.remove('show');
  el.querySelector('.toast-x')?.remove(); // a hidden message keeps no button that Tab can reach
}

// A message goes away by itself. An error stays until the owner closes it or a newer message takes its place.
function toast(msg, kind = '') {
  const el = document.getElementById('toast');
  if (!el) return;
  clearTimeout(toast._timer);
  el.setAttribute('aria-live', kind === 'err' ? 'assertive' : 'polite');
  el.textContent = String(msg || '');
  el.className = 'toast show' + (kind === 'ok' ? ' ok' : kind === 'err' ? ' err' : '');
  if (kind === 'err') {
    const close = document.createElement('button');
    close.type = 'button';
    close.className = 'toast-x';
    close.setAttribute('aria-label', 'Dismiss');
    close.textContent = '\u00d7';
    close.addEventListener('click', () => clearToast());
    el.appendChild(close);
    return;
  }
  toast._timer = setTimeout(() => {
    el.classList.remove('show');
  }, 2800);
}

async function copyText(text, successMsg = 'Copied to clipboard.') {
  const str = String(text ?? '');
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(str);
    } else {
      const ta = document.createElement('textarea');
      ta.value = str;
      ta.className = 'offscreen';
      document.body.appendChild(ta);
      ta.select();
      try {
        if (!document.execCommand('copy')) throw new Error('Copy failed');
      } finally {
        ta.remove();
      }
    }
    toast(successMsg, 'ok');
  } catch {
    toast('Could not copy to clipboard.', 'err');
  }
}

// Data for a page starts loading when a link to it is hovered, focused or pressed, so the
// page is usually ready by the time the click lands. Each early response is used at most once,
// only within PREFETCH_MS, and any change made through the API discards them all.
const sessionClient = createSessionClient({
  getAuth: () => auth,
  getActiveClerkSession: () => activeClerkSession,
  getClerk: () => clerk,
  getClerkSessionToken: (sessionId, opts) => clerkSessionToken(sessionId, opts),
  getShownSection: () => shownSection,
  onLockDashboard: () => lockDashboard(),
  onSessionExpired: () => {
    auth.signedIn = false;
    authCheck = null;
    clearApprovalBanner();
    setTimeout(render, 0);
  },
  onOAuthStart: () => writeSessionValue(INVITE_RETURN_KEY, null),
});
const { api, prefetchPage, clearPrefetch, registerResetHook, runResetHooks } = sessionClient;
registerResetHook(() => uiState.skillCache.clear());
registerResetHook(() => resetPeople());

for (const type of ['pointerover', 'pointerdown', 'focusin']) {
  document.addEventListener(type, (e) => {
    const link = e.target instanceof Element ? e.target.closest('a[href^="#"]') : null;
    if (link) prefetchPage(link);
  }, { passive: true });
}

function normalizeVaultType(raw) {
  const clean = String(raw || '').trim().toLowerCase();
  return Object.hasOwn(VAULT_TYPE_META, clean) ? clean : 'api_key';
}

// The Vault group an item shows under: its category, or its type when it has none.
// A category named like a built-in group ("API keys") joins that group.
function vaultGroupOf(item, groups) {
  const category = String(item?.category || '').trim();
  if (!category) return normalizeVaultType(item?.type);
  const builtIn = groups.find(([, title]) => title.toLowerCase() === category.toLowerCase());
  return builtIn ? builtIn[0] : `cat-${category.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'other'}`;
}

function normalizeApprovalMode(raw, fallback = 'inherit') {
  const clean = String(raw || '').trim().toLowerCase();
  if (clean === 'inherit' || isMode(clean)) return clean;
  return fallback;
}

function normalizeDecisionMode(raw, fallback = 'auto') {
  const clean = String(raw || '').trim().toLowerCase();
  if (isMode(clean)) return clean;
  return fallback;
}

// What a Vault row is called: one title, in words. TYPESAFE_API_KEY is "Typesafe API key". A card, and an item
// whose key Loop made (capture_<hex>), take their description.
const VAULT_WORDS = {
  ai: 'AI', api: 'API', aws: 'AWS', db: 'DB', id: 'ID', jwt: 'JWT', mcp: 'MCP', oauth: 'OAuth', qa: 'QA', sms: 'SMS', ssh: 'SSH', url: 'URL',
  // Services that write their own capitals.
  agentmail: 'AgentMail', github: 'GitHub', openai: 'OpenAI', openrouter: 'OpenRouter', typesafe: 'TypeSafe',
};
const vaultItemName = (s) => {
  const type = normalizeVaultType(s.type);
  const label = String(s.description || '').replace(/\s+/g, ' ').trim();
  const named = label && label !== 'Credential';
  if (type === 'payment') return label || s.key;
  if (s.key.startsWith('capture_')) return named ? label : `Saved ${{ api_key: 'API key', login: 'login', note: 'note' }[type] || 'item'}`;
  // The description wins when it is the same name with its own capitals ("TypeSafe API key").
  const plain = (text) => text.toLowerCase().replace(/[^a-z0-9]/g, '');
  const joined = /\b(access|refresh|api|client|secret|private|public)(token|key|secret|id)\b/gi; // "accesstoken"
  if (named && plain(label) === plain(s.key) && !label.match(joined)) return label;
  const title = s.key.replace(/(^|[_\-\s])(access|refresh|api|client|secret|private|public)(token|key|secret|id)(?=$|[_\-\s])/gi, '$1$2_$3')
    .split(/[_\-\s]+/).filter(Boolean).map((w) => VAULT_WORDS[w.toLowerCase()] || w.toLowerCase()).join(' ');
  return title ? title.charAt(0).toUpperCase() + title.slice(1) : s.key;
};
const passwordName = () => vaultSecretName(auth);

function normalizePolicies(raw) {
  const src = raw?.policies && typeof raw.policies === 'object' ? raw.policies : (raw && typeof raw === 'object' ? raw : {});
  return {
    default: normalizeDecisionMode(src.default, DEFAULT_POLICIES.default),
    vaultTypes: {
      ...DEFAULT_POLICIES.vaultTypes,
      ...(src.vaultTypes && typeof src.vaultTypes === 'object' ? src.vaultTypes : {}),
    },
    categories: { ...(src.categories && typeof src.categories === 'object' ? src.categories : {}) },
    connections: { ...(src.connections && typeof src.connections === 'object' ? src.connections : {}) },
    tools: { ...(src.tools && typeof src.tools === 'object' ? src.tools : {}) },
    // null when the running Loop does not have tool-kind rules yet (it has not been restarted
    // since the update); the dashboard then leaves them out instead of showing rules that
    // would not be enforced.
    toolKinds: src.toolKinds && typeof src.toolKinds === 'object'
      ? { ...DEFAULT_POLICIES.toolKinds, ...src.toolKinds }
      : null,
    actions: {
      ...DEFAULT_POLICIES.actions,
      ...(src.actions && typeof src.actions === 'object' ? src.actions : {}),
    },
  };
}

function effectiveSecretApproval(secret, policies) {
  const mode = normalizeApprovalMode(secret?.approval, 'inherit');
  return mode !== 'inherit' ? mode : vaultKindMode(normalizeVaultType(secret?.type), policies);
}

// The rule of a whole Vault kind (Cards, Logins …).
function vaultKindMode(kind, policies) {
  return normalizeDecisionMode(policies?.vaultTypes?.[kind], DEFAULT_POLICIES.vaultTypes[kind] || 'auto');
}

function effectiveConnectionApproval(conn, policies) {
  const connId = typeof conn === 'string' ? conn : conn?.id;
  const explicit = normalizeApprovalMode(conn?.approval ?? policies?.connections?.[connId], 'inherit');
  if (explicit !== 'inherit') return explicit;
  const cat = typeof conn === 'object' ? conn?.category : null;
  if (cat) {
    const catMode = normalizeApprovalMode(policies?.categories?.[cat], 'inherit');
    if (catMode !== 'inherit') return catMode;
  }
  if (isMode(conn?.effectiveApproval)) return conn.effectiveApproval;
  return normalizeDecisionMode(policies?.default, DEFAULT_POLICIES.default);
}

function effectiveToolApproval(conn, toolName, policies) {
  const connId = typeof conn === 'string' ? conn : conn?.id;
  const tName = typeof toolName === 'object' ? toolName?.name : toolName;
  const key = connId && tName ? `${connId}__${tName}` : String(tName || '');
  const toolMap = policies?.tools && typeof policies.tools === 'object'
    ? policies.tools
    : (policies && typeof policies === 'object' && !policies.connections && !policies.default ? policies : {});
  const override = normalizeApprovalMode(toolMap?.[key], 'inherit');
  if (override !== 'inherit') return override;
  // What the tool says about itself asks first, unless the connection or its category has a
  // rule of its own. Only known when the caller passes the tool itself, not just its name.
  if (policies?.toolKinds && toolName && typeof toolName === 'object') {
    const connMode = normalizeApprovalMode(conn?.approval ?? policies?.connections?.[connId], 'inherit');
    const cat = conn && typeof conn === 'object' ? conn.category : null;
    const catMode = cat ? normalizeApprovalMode(policies?.categories?.[cat], 'inherit') : 'inherit';
    if (connMode === 'inherit' && catMode === 'inherit') {
      const kindMode = normalizeDecisionMode(policies.toolKinds[toolKindOf(toolName.annotations)]);
      return stricterMode(kindMode, effectiveConnectionApproval(conn, policies));
    }
  }
  return effectiveConnectionApproval(conn, policies);
}

function defaultPinnedTools(tools) {
  return (Array.isArray(tools) ? tools : [])
    .map((t) => (typeof t === 'string' ? t : t?.name))
    .filter((name) => typeof name === 'string' && /(^|_)(catalog_search|search_catalog)$/i.test(name))
    .slice(0, 2);
}

function effectivePinnedTools(conn) {
  const saved = Array.isArray(conn?.pinnedTools) ? conn.pinnedTools : [];
  if (conn?.pinsCustomized === true || saved.length > 0) return saved;
  return defaultPinnedTools(Array.isArray(conn?.tools) ? conn.tools : conn?.toolNames);
}

/* ===========================
   LIVE APPROVAL BANNER (#banner)
   =========================== */
function formatApprovalValue(val, depth = 0) {
  if (val === null) return 'null';
  if (val === undefined) return '';
  if (typeof val === 'string') {
    if (val.length <= 240) return val;
    const head = `${val.slice(0, 200)}…`;
    const tailRefs = val.slice(200).match(/\{\{vault:[^}]+\}\}/g);
    return tailRefs ? `${head} [${tailRefs.join(', ')}]` : head;
  }
  if (typeof val === 'number' || typeof val === 'boolean') {
    return String(val);
  }
  if (Array.isArray(val)) {
    if (val.length === 0) return '[]';
    return val.map((item) => {
      if (item && typeof item === 'object' && !Array.isArray(item) && typeof item.key === 'string') {
        const meta = item.type ? ` (${formatApprovalValue(item.type, depth + 1)})` : '';
        return `${item.key}${meta}`;
      }
      return formatApprovalValue(item, depth + 1);
    }).join(', ');
  }
  if (typeof val === 'object') {
    const entries = Object.entries(val).filter(([, v]) => v !== undefined);
    if (entries.length === 0) return '{}';
    if (depth > 4) {
      try { return JSON.stringify(val); } catch { return String(val); }
    }
    return `{ ${entries.map(([k, v]) => `${k}: ${formatApprovalValue(v, depth + 1)}`).join(', ')} }`;
  }
  return String(val);
}

function formatSinkObject(sink) {
  if (!sink) return '';
  if (typeof sink === 'string') return sink.trim();
  if (typeof sink !== 'object' || Array.isArray(sink)) return String(sink);
  if (typeof sink.origin === 'string' && sink.origin.trim()) {
    return sink.origin.trim();
  }
  if (typeof sink.url === 'string' && sink.url.trim()) {
    return sink.url.trim();
  }
  if (typeof sink.command === 'string' && sink.command.trim()) {
    const args = Array.isArray(sink.args) ? sink.args.map(String).filter((s) => s.length > 0) : [];
    const cmdLine = [sink.command.trim(), ...args].join(' ');
    const cwd = typeof sink.cwd === 'string' && sink.cwd.trim() ? sink.cwd.trim() : '';
    return cwd ? `${cmdLine} (cwd: ${cwd})` : cmdLine;
  }
  return '';
}

function extractApprovalDestination(detail) {
  if (!detail || typeof detail !== 'object' || Array.isArray(detail)) return '';
  if (typeof detail.destination === 'string' && detail.destination.trim()) {
    return detail.destination.trim();
  }
  if (detail.destination && typeof detail.destination === 'object') {
    const formatted = formatSinkObject(detail.destination);
    if (formatted) return formatted;
  }
  if (detail.sink) {
    const formatted = formatSinkObject(detail.sink);
    if (formatted) return formatted;
  }
  return '';
}

function formatApprovalDetail(detail) {
  if (detail === null || detail === undefined) return '';
  if (typeof detail === 'string') {
    const trimmed = detail.trim();
    return trimmed.length > 480 ? `${trimmed.slice(0, 400)}…` : trimmed;
  }
  if (Array.isArray(detail)) {
    return detail.length === 0 ? '' : formatApprovalValue(detail);
  }
  if (typeof detail === 'object') {
    const entries = Object.entries(detail).filter(([, v]) => v !== undefined);
    if (entries.length === 0) return '';
    const destination = extractApprovalDestination(detail);
    const lines = [];
    if (destination) {
      lines.push(`destination: ${destination}`);
    }
    for (const [key, val] of entries) {
      if (destination && (key === 'destination' || (key === 'sink' && formatSinkObject(val) === destination))) {
        continue;
      }
      if (key === 'rule') continue; // Loop's own rule id; the reason line says it in words
      if (key === 'arguments' && val && typeof val === 'object' && !Array.isArray(val)) {
        const argEntries = Object.entries(val).filter(([, av]) => av !== undefined);
        if (argEntries.length === 0) {
          lines.push('arguments: {}');
        } else {
          for (const [argKey, argVal] of argEntries) {
            lines.push(`arguments.${argKey}: ${formatApprovalValue(argVal)}`);
          }
        }
      } else {
        lines.push(`${key}: ${formatApprovalValue(val)}`);
      }
    }
    return lines.join('\n');
  }
  return String(detail);
}

function humanApprovalReason(reason) {
  const clean = String(reason || '').trim();
  if (/^Action "delete" requires approval$/i.test(clean)) return 'Needs your OK before deleting.';
  return clean;
}

function isInternalApprovalTarget(target) {
  const raw = String(target || '').trim();
  return Boolean(raw && !raw.includes('__') && /^[a-z_]+:[a-z0-9_:-]+$/i.test(raw));
}

function cleanDisplayDestination(raw, { isDelete = false } = {}) {
  const text = String(raw || '').trim();
  if (!text) return '';
  if (!isDelete) return text;
  if (/^(?:\/(?:Users|home)\/|[A-Za-z]:\\Users\\)/i.test(text)) return 'Local tool on this computer';
  try {
    const u = new URL(text);
    return u.hostname || text;
  } catch {
    return text;
  }
}

function renderApprovalDetail(detail, { isDelete = false } = {}) {
  if (detail === null || detail === undefined) return '';
  if (typeof detail === 'string' || Array.isArray(detail) || typeof detail !== 'object') {
    const text = formatApprovalDetail(detail);
    return text ? `<p class="vd-note mono">${esc(text)}</p>` : '';
  }

  const entries = Object.entries(detail).filter(([, v]) => v !== undefined);
  if (entries.length === 0) return '';

  const rawDestination = extractApprovalDestination(detail);
  const destination = cleanDisplayDestination(rawDestination, { isDelete });
  const isSavePlumbing = Boolean(detail.type && detail.action);
  const skipPlumbing = new Set(['type', 'action', 'id', 'name', 'connectionId']);
  const topRows = [];
  let argRows = [];
  let secretsVal = null;

  for (const [key, val] of entries) {
    if (rawDestination && (key === 'destination' || (key === 'sink' && formatSinkObject(val) === rawDestination))) {
      continue;
    }
    if (key === 'rule') continue; // Loop's own rule id; the reason line says it in words
    if (isSavePlumbing && skipPlumbing.has(key)) continue;
    if (key === 'arguments' && val && typeof val === 'object' && !Array.isArray(val)) {
      argRows = Object.entries(val).filter(([, av]) => av !== undefined);
    } else if (key === 'referencedSecrets') {
      if (Array.isArray(val) ? val.length > 0 : Boolean(val)) {
        secretsVal = val;
      }
    } else {
      topRows.push([key, val]);
    }
  }

  const rows = [];
  if (destination) {
    rows.push(`
      <div class="apg-row">
        <dt>${isDelete ? 'Source' : 'Destination'}</dt>
        <dd>${isDelete ? esc(destination) : `<strong>${esc(destination)}</strong>`}</dd>
      </div>
    `);
  }
  for (const [k, v] of topRows) {
    rows.push(`
      <div class="apg-row">
        <dt>${esc(k)}</dt>
        <dd>${esc(formatApprovalValue(v))}</dd>
      </div>
    `);
  }
  const renderValCell = (v) => {
    const shortVal = formatApprovalValue(v);
    const fullStr = typeof v === 'string'
      ? v
      : (v && typeof v === 'object' ? (() => { try { return JSON.stringify(v, null, 2); } catch { return String(v); } })() : String(v ?? ''));
    if (fullStr.length > 240 && fullStr !== shortVal) {
      return `${esc(shortVal)} <details class="ap-val-full"><summary>Show full value (${fullStr.length} chars)</summary><pre class="mono">${esc(fullStr)}</pre></details>`;
    }
    return esc(shortVal);
  };
  for (const [k, v] of argRows) {
    rows.push(`
      <div class="apg-row">
        <dt>${esc(k)}</dt>
        <dd>${renderValCell(v)}</dd>
      </div>
    `);
  }
  if (secretsVal !== null) {
    rows.push(`
      <div class="apg-row">
        <dt>Vault secrets <span class="sr-only">(referencedSecrets)</span></dt>
        <dd>${esc(formatApprovalValue(secretsVal))}</dd>
      </div>
    `);
  }

  if (rows.length === 0) return '';
  return `<dl class="apg-rows">${rows.join('')}</dl>`;
}

// Only the ask of a tool, a connection, a category or the default can be permanently allowed on a tool. A tool
// kind rule (also the payment rule) is a lock: "auto" on the tool does not open it (lib/policies.mjs,
// canAlwaysAllow), so the owner changes it in the Vault's Tools section.
const ALWAYS_ALLOW_RULE_PREFIXES = ['tool:', 'connection:', 'category:'];
function canAlwaysAllowApproval(item) {
  const rule = String(item?.detail?.rule || '');
  const ruleAllowable = rule === 'default' || ALWAYS_ALLOW_RULE_PREFIXES.some((prefix) => rule.startsWith(prefix));
  return Boolean(
    item &&
    item.kind === 'run' &&
    !item.guard &&
    ruleAllowable &&
    typeof item.target === 'string' &&
    item.target.includes('__'),
  );
}

// "Always allow all of this connection" was the answer to a tool kind ask. A tool kind rule now applies
// whatever the connection says ("Allow" on a connection does not cancel "ask before a tool that can delete"),
// and the server refuses this choice, so the page does not offer it.
function canAlwaysAllowConnection() {
  return false;
}

// Loop management actions the owner can switch to Auto right from an approval card.
const ALWAYS_ALLOW_ACTIONS = new Set(['delete']);
function alwaysAllowActionName(item) {
  if (!item || item.guard) return null;
  const rule = String(item?.detail?.rule || '');
  if (!rule.startsWith('action:')) return null;
  const action = rule.slice('action:'.length);
  return ALWAYS_ALLOW_ACTIONS.has(action) ? action : null;
}

function alwaysAllowActionLabel(action) {
  if (action === 'delete') return 'Always allow deletes';
  return 'Always allow';
}

// An agent asks to add something new. `target` is made by Loop, not by the agent.
const isAddQuestion = (item) => item?.kind === 'save' && /^(connection|skill):add$/.test(String(item.target || ''));

function approvalConnectionName(item) {
  return String(item?.detail?.connection || item?.detail?.connectionId || 'this connection');
}

function isDeleteApproval(item) {
  if (!item || typeof item !== 'object') return false;
  // A run approval is never a delete: the connection name can contain words like "cleanup".
  if (item.kind === 'run') return false;
  if (item.kind === 'delete') return true;
  const target = String(item.target || '');
  const title = String(item.title || '');
  return target.includes(':delete:') || target.endsWith(':delete') || /^Delete\b/i.test(title);
}

let homeNeedsOther = 0;

function syncHomeNavBadge(total = null) {
  const navHome = document.querySelector?.('.top-nav [data-nav="home"]');
  if (!navHome) return;
  const n = total === null ? pendingApprovals.length + needsMoreCount() + homeNeedsOther : Math.max(0, Number(total) || 0);
  let badge = navHome.querySelector('.badge');
  if (n <= 0 || !auth.signedIn) {
    badge?.remove();
    return;
  }
  if (!badge) {
    badge = document.createElement('span');
    badge.className = 'badge';
    navHome.appendChild(badge);
  }
  badge.setAttribute('aria-label', `${n} ${n === 1 ? 'item needs' : 'items need'} you`);
  badge.textContent = n > 99 ? '99+' : String(n);
}

// Away from Home, one short line says that approvals wait and links to them. The requests show only
// on Home, in Needs you (views/approval-row.js), where the owner opens and decides each one. Nothing
// here approves or denies, so a line that appears under the pointer cannot take a click as an OK.
function renderApprovalBanner() {
  syncHomeNavBadge();
  const banner = document.getElementById('banner');
  if (!banner) return;
  if (approvalsOnHome) {
    if (isPanelOpenOnPage()) {
      eventsCtrl.setConnectionsRefreshWaiting(true);
    } else {
      banner.innerHTML = '';
      approvalsOnHome();
      return;
    }
  }
  if (!auth.signedIn || pendingApprovals.length === 0) {
    banner.innerHTML = '';
    return;
  }
  const count = pendingApprovals.length;
  const first = pendingApprovals[0];
  const href = count === 1 ? `#approvals?id=${encodeURIComponent(first.id)}` : '#approvals';
  const text = count === 1 ? `${first.agentName || 'An agent'} needs your OK` : `${count} approvals need your OK`;
  banner.innerHTML = `<a class="approval-line" id="approvals-banner" href="${esc(href)}"><span class="approval-line-dot" aria-hidden="true"></span><span class="approval-line-t">${esc(text)}</span><span class="approval-line-go">Review</span></a>`;
}

const approvalBannerCtrl = createApprovalBannerController({
  api,
  toast,
  uiState,
  inFlightApprovals,
  getPendingApprovals: () => pendingApprovals,
  setPendingApprovals: (next) => { pendingApprovals = next; },
  setNeedsMore,
  getShownSection: () => shownSection,
  isAddQuestion,
  approvalConnectionName,
  openApprovalFocusDialog: (id) => openApprovalFocusDialog(id),
  refreshApprovals: () => refreshApprovals(),
  renderApprovalBanner,
  passwordName,
});
const {
  clearApprovalBanner,
  isPanelOpenOnPage,
  handleApproveAllDecision,
  focusApprovalsBanner,
  handleApprovalDecision,
} = approvalBannerCtrl;

const approvalDialogs = createApprovalDialogController({
  api,
  auth,
  esc,
  toast,
  passwordName,
  isAddQuestion,
  isInternalApprovalTarget,
  humanApprovalReason,
  alwaysAllowActionName,
  alwaysAllowActionLabel,
  extractApprovalDestination,
  renderApprovalDetail,
  canAlwaysAllowApproval,
  canAlwaysAllowConnection,
  approvalConnectionName,
  clearApprovalBanner,
  renderApprovalBanner,
  focusApprovalsBanner,
  onHomeShown: (fn) => onHomeShown(fn),
  getPendingApprovals: () => pendingApprovals,
  setPendingApprovals: (next) => { pendingApprovals = next; },
  getNeedsMore: () => needsMore,
  setNeedsMore,
  getApprovalsOnHome: () => approvalsOnHome,
  getPendingApprovalFocusId: () => pendingApprovalFocusId,
  setPendingApprovalFocusId: (next) => { pendingApprovalFocusId = next; },
  getPendingApprovalsFocus: () => pendingApprovalsFocus,
  setPendingApprovalsFocus: (next) => { pendingApprovalsFocus = next; },
  getShownSection: () => shownSection,
});
const {
  closeActiveApprovalDialog,
  holdApprovalDialog,
  openApprovalFocusDialog,
  refreshApprovals,
} = approvalDialogs;
registerResetHook(() => closeActiveApprovalDialog());

// Old addresses from before the revamp: each one goes to the page that took its place.
const LEGACY_ROUTES = {
  library: 'profiles', knowledge: 'profiles', brain: 'profiles', agentmap: 'profiles', projects: 'profiles', departments: 'profiles',
  saved: 'home', save: 'home', files: 'home', tasks: 'home', schedules: 'home', apps: 'home', fleets: 'home', work: 'home',
  setup: 'home', service: 'home', chat: 'home', team: 'home', news: 'home', templates: 'home', categories: 'home', history: 'home',
  dream: 'memory', memories: 'memory',
};
// Parts that the revamp removed with no page in their place. An old bookmark must not open Home with no word,
// and a user who had schedules must learn that Loop does not run them now.
const REMOVED_PAGES = {
  saved: 'Saved items are', save: 'Saved items are', files: 'Files are', tasks: 'Tasks are', work: 'Tasks are',
  schedules: 'Schedules are', apps: 'Apps are', fleets: 'Fleets are', news: 'News is', templates: 'Templates are',
  categories: 'Categories are', history: 'History is', dream: 'Dream is',
};
function removedPageNote(rawHashInput = location.hash) {
  const seg = String(rawHashInput || '').replace(/^#\/?/, '').split(/[/?]/)[0].toLowerCase();
  if (!Object.hasOwn(REMOVED_PAGES, seg)) return '';
  return `${REMOVED_PAGES[seg]} no longer a part of Loop.${seg === 'schedules' ? ' Loop no longer runs them.' : ''}`;
}
// The part of an old Library address keeps its place: #library/skills, #knowledge/memories.
const LEGACY_PARTS = { skills: 'skills', memories: 'memory', memory: 'memory', notes: 'memory', agents: 'profiles', map: 'profiles', projects: 'profiles' };

/** The new address for an old one, or '' when the address is current. */
function legacyHash(rawHashInput = location.hash) {
  const raw = String(rawHashInput || '').replace(/^#\/?/, '');
  const q = raw.indexOf('?');
  const path = (q >= 0 ? raw.slice(0, q) : raw).split('/');
  const seg = (path[0] || '').toLowerCase();
  if (!Object.hasOwn(LEGACY_ROUTES, seg)) return '';
  const params = new URLSearchParams(q >= 0 ? raw.slice(q + 1) : '');
  const sub = (path[1] || '').toLowerCase();
  const focus = params.get('focus');
  if (sub === 'profile' && path[2]) return `#profiles/${path[2]}`;
  const wasLibrary = seg === 'knowledge' || seg === 'brain' || seg === 'library';
  const to = LEGACY_PARTS[sub] || (wasLibrary && focus ? 'memory' : LEGACY_ROUTES[seg]);
  return to === 'memory' && focus ? `#memory?focus=${encodeURIComponent(focus)}` : `#${to}`;
}

function parseRoute(rawHashInput = location.hash, rawSearchInput = location.search) {
  const rawHash = String(rawHashInput || '').replace(/^#\/?/, '');
  const qIndex = rawHash.indexOf('?');
  const pathPart = qIndex >= 0 ? rawHash.slice(0, qIndex) : rawHash;
  const hashQuery = qIndex >= 0 ? rawHash.slice(qIndex + 1) : '';
  // "#install=v1.<link>": the link is case sensitive, so it is read from the raw address and not from `first`.
  const installMatch = /^install=(v1\.[A-Za-z0-9_-]+)$/.exec(pathPart);
  const installLink = installMatch ? installMatch[1] : '';
  const first = installMatch ? 'install' : pathPart.split('/')[0].toLowerCase();
  const seg = first === 'main' ? '' : first; // "#main" is the skip link's target, not a page

  const params = new URLSearchParams(String(rawSearchInput || ''));
  for (const [k, v] of new URLSearchParams(hashQuery).entries()) params.set(k, v);
  const queryTab = !seg ? String(params.get('tab') || '').toLowerCase() : '';
  const effectiveSeg = seg || (Object.hasOwn(PAGES, queryTab) ? queryTab : '');
  const focusApprovals = effectiveSeg === 'approvals';
  const approvalId = focusApprovals ? String(params.get('id') || '').trim() : '';
  const subSeg = (pathPart.split('/')[1] || '').trim();
  const legacy = focusApprovals ? '' : legacyHash(rawHashInput);
  // An empty address is Home. An address that names no page says so (renderNotFound).
  const section = focusApprovals || !effectiveSeg || effectiveSeg === 'loop'
    ? 'home'
    : legacy
      ? legacy.replace(/^#/, '').split(/[/?]/)[0]
      : Object.hasOwn(PAGES, effectiveSeg) ? effectiveSeg : 'notfound';
  return { section, part: null, subSeg, taskId: '', legacy, params, hasHashQuery: qIndex >= 0, focusApprovals, approvalId, installLink };
}

const safeDecode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };

function renderLoading(root, label = 'Loading…') {
  if (!root || root.childElementCount > 0) return;
  root.innerHTML = `
    <div class="loading-skeleton" role="status" aria-label="${esc(label)}">
      <div class="skel-bar skel-title"></div>
      <div class="skel-row"></div>
      <div class="skel-row"></div>
      <div class="skel-row"></div>
    </div>
  `;
}

function renderNotFound(root) {
  root.innerHTML = `
    <div class="empty">
      <h1 class="et">Page not found</h1>
      <p class="ed">Loop has no page at this address.</p>
      <div class="acts center">
        <a class="btn sm fill" href="#home">Go to Home</a>
      </div>
    </div>
  `;
}

function renderErrorState(root, err, onRetry) {
  root.innerHTML = `
    <div class="empty err">
      <p class="et">Could not load data</p>
      <p class="ed">${esc(err?.message || 'Unexpected error.')}</p>
      <div class="acts center">
        <button type="button" class="btn sm" id="retry-view">Try again</button>
      </div>
    </div>
  `;
  root.querySelector('#retry-view')?.addEventListener('click', onRetry);
}

/* ===========================
   VIEW CONTROLLERS
   =========================== */
const profileMgr = createProfileManager({
  api,
  auth,
  esc,
  toast,
  copyText,
  render: () => render(),
  uiState,
  VAULT_TYPE_META,
  normalizeVaultType,
  switcherRows,
  getHomeProfilePick: () => null,
  getLatestProfileRecords: () => latestProfileRecords,
  setLatestProfileRecords: (next) => { latestProfileRecords = next; },
  isProfileRecordsLoaded: () => profileRecordsLoaded,
  getClerk: () => clerk,
  agentPopupCtx: (extra) => agentPopupCtx(extra),
  profileMenuActions: PROFILE_MENU_ACTIONS,
});
const {
  clearProfileMenu,
  setActiveProfile,
  normalizeActiveProfile,
  profileSwitcherHtml,
  wireProfileSwitcher,
  openNewProfileDialog,
  openProfileManager,
} = profileMgr;

function itemInActiveProfile(item, activeProfile = uiState.activeProfile) {
  return itemInProfile(item, activeProfile);
}

const sideChrome = createSideChromeController({
  api,
  auth,
  oauthTxId,
  uiState,
  reducedMotion,
  parseRoute,
  switcherRows,
  getLatestProfileRecords: () => latestProfileRecords,
  setLatestProfileRecords: (next) => { latestProfileRecords = next; },
  setProfileRecordsLoaded: (next) => { profileRecordsLoaded = next; },
  profileSwitcherHtml,
  wireProfileSwitcher,
  clearProfileMenu,
  getApprovalsOnHome: () => approvalsOnHome,
  signOutOfLoop: (btn) => doSignOut(btn),
  render: () => render(),
});
const { syncTopChrome, alignSideColumn, showSideCurrent } = sideChrome;

const settingsCtrl = createSettingsController({
  api,
  auth,
  toast,
  copyText,
  renderErrorState,
  PAGES,
  uiState,
  canImportFromMac,
  canRestoreMac,
  getClerk: () => clerk,
  pageTop,
  railHtml,
  wireSideRail,
  whenShown,
  syncTopChrome,
  agentPopupCtx: (extra) => agentPopupCtx(extra),
  lockDashboard: (blocked) => lockDashboard(blocked),
  signOutOfLoop: (btn) => doSignOut(btn),
  exportSettingsSub: EXPORT_SETTINGS_SUB,
});
const { openSettings, renderSettings, closeSettings, getSettingsPop } = settingsCtrl;

const eventsCtrl = createDashboardEventsController({
  api,
  auth,
  toast,
  render: () => render(),
  uiState,
  PROJECTS_IN_UI,
  oauthTxId,
  deviceCodeParam,
  parseRoute,
  clearPrefetch,
  clearApprovalBanner,
  refreshApprovals: () => refreshApprovals(),
  lockDashboard: (blocked) => lockDashboard(blocked),
  clerkSessionToken: (sessionId) => clerkSessionToken(sessionId),
  getClerk: () => clerk,
  getActiveClerkSession: () => activeClerkSession,
  getShownSection: () => shownSection,
  getOAuthFinishing: () => oauthFinishing,
  getSettingsPop,
  setAuthCheck: (next) => { authCheck = next; },
  onHomeShown: (fn) => onHomeShown(fn),
  agentPopupCtx: (extra) => agentPopupCtx(extra),
  connectionPopupCtx: () => connectionPopupCtx(),
  openNewProfileDialog: (opts = {}) => openNewProfileDialog({ word: 'profile', ...opts }),
  getLatestProfileRecords: () => latestProfileRecords,
  setLatestProfileRecords: (next) => { latestProfileRecords = next; },
  setActiveProfile,
  syncTopChrome,
});
const { syncDashboardEvents } = eventsCtrl;

/* ===========================
   VIEW DELEGATORS
   =========================== */
async function renderHome(root, seq) {
  return renderHomeView(root, seq, {
    api,
    toast,
    copyText,
    render,
    renderLoading,
    renderErrorState,
    getRenderSeq: () => renderSeq,
    uiState,
    PAGES,
    LN_CHEV,
    SIDE_MQ: sideChrome.SIDE_MQ,
    phoneHome,
    reducedMotion,
    canImportFromMac,
    parseRoute,
    syncTopChrome,
    normalizeActiveProfile,
    setActiveProfile,
    openProfileManager,
    getLatestProfileRecords: () => latestProfileRecords,
    getLentBy: () => lentBy,
    setLentBy: (next) => { lentBy = next; },
    getPendingApprovals: () => pendingApprovals,
    inFlightApprovals,
    getPendingApprovalsFocus: () => pendingApprovalsFocus,
    setPendingApprovalsFocus: (next) => { pendingApprovalsFocus = next; },
    setApprovalsOnHome: (next) => { approvalsOnHome = next; },
    setConnectionsRefreshWaiting: (next) => eventsCtrl.setConnectionsRefreshWaiting(next),
    isPanelOpenOnPage,
    holdApprovalDialog,
    renderApprovalBanner,
    handleApproveAllDecision,
    handleApprovalDecision,
    isAddQuestion,
    isDeleteApproval,
    isInternalApprovalTarget,
    extractApprovalDestination,
    cleanDisplayDestination,
    renderApprovalDetail,
    humanApprovalReason,
    alwaysAllowActionName,
    alwaysAllowActionLabel,
    canAlwaysAllowConnection,
    approvalConnectionName,
    canAlwaysAllowApproval,
    agentPopupCtx,
    connectionPopupCtx,
    startInstantSignIn: (id, opts) => startInstantSignIn(id, opts, { api, toast }),
    getShownSection: () => shownSection,
    setHomeNeedsCount: (total, other = 0) => {
      homeNeedsOther = Math.max(0, Number(other) || 0);
      syncHomeNavBadge(total);
    },
    // A Guard request is allowed in its Home row with the Vault PIN (views/home-view.js startGuardPin).
    setPendingApprovals: (next) => { pendingApprovals = next; },
    getNeedsMore: () => needsMore,
    setNeedsMore,
    refreshApprovals: () => refreshApprovals(),
    auth,
  });
}

async function renderVault(root, seq, routeParams = null) {
  return renderVaultView(root, seq, routeParams, {
    api,
    auth,
    esc,
    toast,
    copyText,
    render,
    renderLoading,
    renderErrorState,
    getRenderSeq: () => renderSeq,
    uiState,
    PAGES,
    LN_CHEV,
    lnIcon,
    pageTop,
    railHtml,
    wireSideRail,
    extractProfileRecords,
    syncTopChrome,
    normalizeActiveProfile,
    profileNameOf,
    itemInActiveProfile,
    customProfilesOf,
    normalizePolicies,
    normalizeVaultType,
    vaultGroupOf,
    vaultItemName,
    vaultKindMode,
    effectiveSecretApproval,
    formatUpdatedAt,
    passwordName,
    openSettings,
  });
}

async function renderSkills(root, seq, routeParams = null, skillId = '') {
  return renderSkillsView(root, seq, routeParams, {
    skillId,
    api,
    esc,
    toast,
    copyText,
    render,
    renderLoading,
    renderErrorState,
    getRenderSeq: () => renderSeq,
    uiState,
    pageTop,
    extractProfileRecords,
    syncTopChrome,
    normalizeActiveProfile,
    profileNameOf,
    itemInActiveProfile,
    customProfilesOf,
    setActiveProfile,
    openProfileManager,
    canImportFromMac,
    showProjects: PROJECTS_IN_UI,
    checkIcon: PF_CHECK_ICON,
  });
}

function doSignOut(button) {
  return signOutOfLoop(button, {
    auth,
    api,
    toast,
    render,
    getClerk: () => clerk,
    setLeavingDashboard: (next) => { leavingDashboard = next; },
    setAuthCheck: (next) => { authCheck = next; },
    clearPendingAuthStorage,
    notifyOtherTabsSignOut,
    lockDashboard,
    closeSettings,
    runResetHooks,
    clearApprovalBanner,
    resetView,
  });
}

/* ===========================
   ROUTER & LIFECYCLE
   =========================== */
// One place in the top bar is lit: the page's own place (the gear for Settings).
function syncNavCurrent() {
  const { section } = parseRoute();
  const current = navOf(section);
  document.querySelectorAll('.top [data-nav]').forEach((a) => {
    if (a.dataset.nav === current) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  });
}

// A page draws into a hidden view while the one on screen stays put, then the two swap in one
// step, so moving between tabs never shows an empty page while data loads.
const VIEW_SWAP_WAIT_MS = 800; // a slow page shows anyway after this, with whatever it has drawn
function stageView(main) {
  const view = document.createElement('div');
  view.className = 'view is-staged'; // app.css: rules about the page on screen skip a staged one
  view.style.display = 'none';
  main.appendChild(view);
  return view;
}
function showView(main, view) {
  if (!view.isConnected || view.style.display !== 'none') return;
  for (const el of [...main.children]) if (el !== view) el.remove();
  view.classList.remove('is-staged');
  view.style.display = '';
  view.dispatchEvent(new Event('view-shown'));
  alignSideColumn(); // the side menu is in its place in the first frame
  showSideCurrent();
}

function resetView(main) {
  destroyMemoryView();
  main.innerHTML = '<div class="view"></div>';
  return main.lastElementChild;
}

function makeUi(seq) {
  return {
    esc,
    api,
    toast,
    copyText,
    refreshApprovals,
    confirmDialog,
    renderLoading,
    renderErrorState,
    canImportFromMac,
    isCurrent: () => seq === renderSeq,
  };
}

// Runs fn once Home is on screen. A panel opened any earlier goes away with the page Home replaces.
async function onHomeShown(fn) {
  let waited;
  do {
    waited = pageShown;
    await waited;
  } while (waited !== pageShown);
  if (auth.signedIn && shownSection === 'home') fn();
}

// What the agent popups need from the dashboard. Closing one after a change redraws the page.
function agentPopupCtx(extra = {}) {
  return {
    ...extra,
    esc,
    api,
    toast,
    copyText,
    refreshApprovals,
    canImportFromMac,
    renderConnLogo,
    groupConnectionsByCategory,
    addAgent: (opts) => openAddAgent(agentPopupCtx(extra), opts),
    openConnection: (connId, opts = {}) => openConnectionPopup(connectionPopupCtx(), connId, opts),
    vaultModeOf: async () => {
      const policies = normalizePolicies(await api('/api/policies'));
      return (secret) => effectiveSecretApproval(secret, policies);
    },
    ownerName: () => auth.name || clerk?.user?.fullName || clerk?.user?.firstName || '',
    passwordName,
    onClose: (changed) => {
      if (changed && auth.signedIn) render();
    },
  };
}

// What the connection popups need from the dashboard.
function connectionPopupCtx() {
  return {
    api,
    esc,
    toast,
    copyText,
    renderConnLogo,
    openLogoDialog: (mcp, onDone) => openLogoDialog(mcp, onDone, { api, toast }),
    getToolCounts,
    formatToolResult,
    formatOAuthError,
    parseArgsInput,
    parseEnvLines,
    parseHeaderLines,
    normalizeApprovalMode,
    effectiveConnectionApproval,
    effectiveToolApproval,
    effectivePinnedTools,
    passwordName,
    lentBy: (id) => lentBy.get(id) || '',
    isPersonalWorkspace: () => auth.mode === 'clerk' && !canImportFromMac(),
    canRunLocalPrograms: () => auth.localPrograms === true,
    activeProfile: () => uiState.activeProfile,
    renderImportFromAgents: (container, onDone) => renderImportFromAgents(container, makeUi(renderSeq), onDone),
    openAgent: (id, tab = 'access') => openAgentPopup(agentPopupCtx(), id, tab),
    onClose: (changed) => {
      if (changed && auth.signedIn) render();
    },
  };
}

function hideDashboardNavigation() {
  closeSettings({ immediate: true });
  closeAgentPopup({ immediate: true, quiet: true });
  closeConnectionPopup({ immediate: true, quiet: true });
  clearProfileMenu();
  for (const selector of ['.top-nav', '#top-more-slot']) {
    const el = document.querySelector(selector);
    if (el) el.hidden = true;
  }
}

function lockDashboard(blocked = true) {
  auth.signedIn = false;
  authFailed = blocked;
  activeClerkSession = null;
  shownSection = null;
  latestProfileRecords = [];
  profileRecordsLoaded = false;
  ++renderSeq;
  runResetHooks('lock');
  uiState.skillCache.clear();
  syncDashboardEvents();
  clearApprovalBanner();
  homeNeedsOther = 0;
  syncHomeNavBadge(0);
  if (currentPageTurn) currentPageTurn.skipTransition();
  const notice = document.getElementById('toast');
  if (notice) {
    clearTimeout(toast._timer);
    notice.textContent = '';
    notice.className = 'toast';
  }
  hideDashboardNavigation();
  if (blocked) {
    const onSignInAgain = auth.mode === 'clerk' ? async () => {
      clearPendingAuthStorage();
      try {
        if (clerk?.loaded && clerk.session) await withAuthTimeout(clerk.signOut({ redirectUrl: SIGN_IN_PATH }));
      } catch {
        // Proceed straight to sign-in even if Clerk sign-out fails.
      }
      location.replace(SIGN_IN_PATH);
    } : null;
    renderAuthUnavailable(undefined, { resetView, onSignInAgain });
  }
  else document.getElementById('main')?.replaceChildren();
}

async function clerkSessionToken(sessionId, { skipCache = false } = {}) {
  const session = clerk?.session;
  if (session?.id !== sessionId || clerk.status === 'degraded') throw new Error('Sign-in required');
  const token = await withAuthTimeout(session.getToken(skipCache ? { skipCache: true } : undefined));
  if (!token || clerk.session?.id !== sessionId || clerk.status === 'degraded') throw new Error('Sign-in required');
  return token;
}

/* ===========================
   OAUTH CONSENT & DEVICE APPROVAL
   =========================== */
async function renderOAuthConsentScreen({ quiet = false } = {}) {
  hideDashboardNavigation();
  const main = document.getElementById('main');
  if (!main) return;
  document.title = 'Connect agent · Loop';
  // After an inline unlock or a workspace switch, keep the same screen up while the request reloads.
  const reuse = quiet ? main.querySelector?.('.view') : null;
  const view = reuse || resetView(main);
  if (!reuse) {
    view.innerHTML = `
      <section class="hero" id="loop-oauth-screen">
        <div class="loading" role="status"><div class="spin" aria-hidden="true"></div><p>Loading connection request&hellip;</p></div>
      </section>
    `;
  }

  try {
    const data = await api(`/api/oauth/requests/${encodeURIComponent(oauthTxId)}`);
    const req = data.request || {};
    const clientName = req?.clientName || 'MCP Client';
    const workspaceLabel = data.workspace === 'local' ? 'Local Mac workspace' : 'Personal workspace';

    if (!data.canApprove) {
      if (data.needsLocalRestore && typeof renderOAuthLocalRestore === 'function') {
        // The local Loop password unlock sits inline on the consent screen itself.
        renderOAuthLocalRestore(view, clientName, {
          api,
          toast,
          oauthTxId,
          onRestored: () => renderOAuthConsentScreen({ quiet: true }),
        });
        return;
      }
      if (data.workspaceMismatch && data.canSwitchWorkspace) {
        // The signed-in owner owns the target workspace: one button switches and reloads this exact request.
        const targetName = data.targetWorkspaceName || 'Personal workspace';
        view.innerHTML = `
          <section class="hero" id="loop-oauth-screen">
            <h1>Connect "${esc(clientName)}" to your ${esc(targetName)}</h1>
            <p class="intro"><strong>${esc(clientName)}</strong> asked for your <strong>${esc(targetName)}</strong>. You are in your ${esc(workspaceLabel)} now.</p>
            <div class="acts center">
              <button type="button" class="btn fill" id="oauth-switch-workspace">Switch workspace and continue</button>
              <button type="button" class="btn" id="oauth-deny">Cancel</button>
            </div>
          </section>
        `;
        view.querySelector('#oauth-switch-workspace')?.addEventListener('click', async (e) => {
          const btn = e.currentTarget;
          btn.disabled = true;
          btn.textContent = 'Switching…';
          try {
            await api(`/api/oauth/requests/${encodeURIComponent(oauthTxId)}/switch-workspace`, { method: 'POST' });
            await renderOAuthConsentScreen({ quiet: true });
          } catch (err) {
            toast(err?.message || 'Could not switch workspace.', 'err');
            btn.disabled = false;
            btn.textContent = 'Switch workspace and continue';
          }
        });
        view.querySelector('#oauth-deny')?.addEventListener('click', async () => {
          try {
            const res = await api(`/api/oauth/requests/${encodeURIComponent(oauthTxId)}/deny`, { method: 'POST' });
            if (res?.redirectUrl) location.assign(res.redirectUrl);
            else location.replace('/');
          } catch {
            location.replace('/');
          }
        });
        return;
      }
      // Not this owner's workspace: plain words, never the raw /w/<id>/mcp address.
      view.innerHTML = `
        <section class="hero" id="loop-oauth-screen">
          <h1>Cannot connect this agent here</h1>
          <p class="intro" role="alert">This link belongs to a different Loop account or workspace.</p>
          <p class="intro">Sign in to Loop with the account that the agent uses, or start sign-in again in the agent from this account.</p>
          <div class="acts center">
            <a class="btn fill" href="/">Open Loop</a>
          </div>
        </section>
      `;
      return;
    }

    const callbackDisplay = req.redirectUri || req.redirectHost || '';
    const oauthProfiles = Array.isArray(req?.profileRecords) && req.profileRecords.length > 0
      ? req.profileRecords
      : (Array.isArray(data?.profileRecords) ? data.profileRecords : []);
    const requestedProfile = typeof req?.requestedProfile === 'string' ? req.requestedProfile : '';
    const agentProfile = typeof data?.agentAccess?.profile === 'string' ? data.agentAccess.profile : '';
    const activePref = typeof uiState !== 'undefined' && uiState?.activeProfile ? uiState.activeProfile : 'all';
    const defaultOauthProfile = (requestedProfile && oauthProfiles.some((p) => p && p.id === requestedProfile))
      ? requestedProfile
      : (agentProfile && (agentProfile === 'all' || oauthProfiles.some((p) => p && p.id === agentProfile)))
        ? agentProfile
        : (oauthProfiles.some((p) => p && p.id === activePref) ? activePref : 'all');
    const currentAgent = data.agent ? { ...data.agent, ...(data.agentAccess || {}) } : null;
    const isLocalCallback = (raw) => {
      if (!raw) return true;
      try {
        const u = new URL(raw);
        if (u.protocol === 'http:') {
          const h = u.hostname.toLowerCase();
          return h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === '[::1]';
        }
        return u.protocol !== 'https:';
      } catch {
        return false;
      }
    };
    const isSingleConnShare = Boolean(currentAgent?.toolGrants);
    const isNarrowShare = isSingleConnShare || defaultOauthProfile !== 'all';
    const isLocal = isLocalCallback(callbackDisplay);
    view.innerHTML = isNarrowShare ? `
      <section class="hero oc-hero" id="loop-oauth-screen">
        <h1>Connect ${esc(clientName)} to your Loop</h1>
        <p class="intro"><strong>${esc(clientName)}</strong> wants access to your ${esc(workspaceLabel)}.${callbackDisplay ? ` After you approve, Loop sends a sign-in code to <code class="mono oc-cb-url">${esc(callbackDisplay)}</code>.` : ''} Approve only if you started this sign-in.</p>
        <div class="acts center">
          <button type="button" class="btn fill" id="oauth-allow">Connect</button>
          <button type="button" class="btn ghost" id="oauth-deny">Cancel</button>
        </div>
      </section>
      <section class="oc-drawer" id="oc-drawer" aria-label="Choose what ${esc(clientName)} can access">
        <div class="oc-drawer-in">
          <div id="oc-picker"></div>
        </div>
      </section>
    ` : `
      <section class="hero oc-hero" id="loop-oauth-screen">
        <h1>Connect ${esc(clientName)} to your Loop</h1>
        <p class="intro">${!isLocal && callbackDisplay
          ? `An app calling itself <strong>${esc(clientName)}</strong> (unverified name) wants your tools, memory, and skills. Sends a sign-in code to <code class="mono oc-cb-url">${esc(callbackDisplay)}</code>.`
          : 'Uses your tools, memory, and skills.'} Change permissions anytime in Settings.</p>
        <div class="acts center">
          <button type="button" class="btn fill" id="oauth-allow">Connect</button>
          <button type="button" class="btn ghost" id="oauth-deny">Cancel</button>
        </div>
        <div class="oc-panel oc-expand-wrap">
          <button type="button" class="oc-expand-btn" id="oauth-expand" aria-expanded="false" aria-controls="oc-drawer">
            <span id="oc-expand-label">Customize access</span>
            <span class="oc-expand-arrow" aria-hidden="true">›</span>
          </button>
        </div>
      </section>
      <section class="oc-drawer" id="oc-drawer" aria-label="Choose what ${esc(clientName)} can access" inert>
        <div class="oc-drawer-in">
          <div id="oc-picker"></div>
        </div>
      </section>
    `;

    if (typeof wireOAuthConsentActions === 'function') {
      wireOAuthConsentActions(view, {
        api,
        toast,
        copyText,
        oauthTxId,
        oauthProfiles,
        defaultOauthProfile,
        clientName,
        currentAgent,
      });
    }
  } catch (err) {
    if (typeof recoverOAuthConsentError === 'function' && await recoverOAuthConsentError(view, err, { api, copyText, oauthTxId })) {
      return;
    }
    view.innerHTML = `
      <section class="hero" id="loop-oauth-screen">
        <h1>Sign-in request expired</h1>
        <p class="intro" role="alert">${esc(err?.message || 'Click Authenticate again in your agent to start a fresh sign-in.')}</p>
        <div class="acts center"><a class="btn fill" href="/">Open Loop</a></div>
      </section>
    `;
  }
}

function renderDeviceApprovalScreen(initialCode = deviceCodeParam) {
  return renderDeviceApprovalView(initialCode, {
    api,
    toast,
    uiState,
    hideDashboardNavigation,
    resetView,
  });
}

async function checkAuth() {
  try {
    const initial = await getAuthStatus();
    auth.mode = initial.mode || 'local';
    if (auth.mode !== 'clerk') {
      if (typeof initial.setUp !== 'boolean') throw new Error('Invalid sign-in status');
      auth.setUp = initial.setUp;
      auth.signedIn = initial.signedIn;
      auth.name = String(initial.name || '').trim();
      if (auth.signedIn) {
        if (initial.analyticsId) window.__loopAnalytics?.identify(initial.analyticsId, { auth_mode: auth.mode });
        if (oauthTxId) {
          window.__loopAnalytics?.pageview('oauth-consent', { section: 'oauth_consent' });
          await renderOAuthConsentScreen();
        } else if (deviceCodeParam) {
          window.__loopAnalytics?.pageview('device-approval', { section: 'device_approval' });
          await renderDeviceApprovalScreen();
        } else render();
      } else {
        document.title = 'Sign in · Loop';
        window.__loopAnalytics?.pageview('auth-local', { section: 'auth' });
        const main = document.getElementById('main');
        if (main) renderAuthScreen(resetView(main), { auth, api, toast, render });
      }
      return;
    }

    clerk = await loadClerkApp(initial, clerkAuthPage || Boolean(oauthTxId || deviceCodeParam));
    const sessionId = clerk.session?.id;
    if (!sessionId) {
      if (oauthTxId || deviceCodeParam) {
        window.__loopAnalytics?.pageview(signUpPage ? 'auth-sign-up' : 'auth-sign-in', {
          section: 'auth',
          flow: oauthTxId ? 'oauth' : 'device',
        });
        renderClerkScreen(false, signUpPage ? 'Create your Loop account. Then your agent connects.' : 'Sign in to Loop to connect your agent.', { clerk, resetView });
      } else if (clerkAuthPage) {
        window.__loopAnalytics?.pageview(signUpPage ? 'auth-sign-up' : 'auth-sign-in', { section: 'auth' });
        renderClerkScreen(false, '', { clerk, resetView });
      } else {
        savePostLoginHash();
        location.replace(SIGN_IN_PATH);
      }
      return;
    }

    // A dev session may not be visible to the server until Clerk obtains its first token.
    let status = await getAuthStatus(await clerkSessionToken(sessionId));
    if (clerk.session?.id === sessionId && status.mode === 'clerk' && !status.signedIn) {
      // Cached Clerk tokens can belong to another host (www/accounts) or sit near expiry.
      status = await getAuthStatus(await clerkSessionToken(sessionId, { skipCache: true }));
    }
    if (clerk.session?.id !== sessionId || status.mode !== 'clerk' || !status.signedIn ||
        (status.userId && status.userId !== clerk.user?.id)) throw new Error('Could not verify session');
    if (clerkAuthPage && !oauthTxId && !deviceCodeParam) {
      // No automatic redirect from here for an existing session. This prevents a redirect loop.
      renderClerkScreen(true, '', { clerk, resetView });
      clerk.addListener(({ session }) => {
        if (session?.id !== sessionId) location.reload();
      }, { skipInitialEmit: true });
      return;
    }

    activeClerkSession = sessionId;
    auth.workspace = status.workspace;
    auth.analyticsId = status.analyticsId || '';
    auth.name = String(status.name || clerk.user?.fullName || clerk.user?.firstName || '').trim();
    auth.email = String(status.email || clerk.user?.primaryEmailAddress?.emailAddress || '').trim();
    auth.canImportLocal = status.canImportLocal === true;
    auth.localPrograms = status.localPrograms === true;
    auth.localAvailable = status.localAvailable === true;
    auth.signedIn = true;
    if (auth.analyticsId) {
      window.__loopAnalytics?.identify(auth.analyticsId, {
        auth_mode: auth.mode,
      });
    }
    clerk.addListener(({ session }) => {
      if (!leavingDashboard && auth.signedIn && session?.id !== activeClerkSession) {
        // A fresh document also clears state retained inside the Agents module.
        window.__loopAnalytics?.reset();
        leavingDashboard = true;
        lockDashboard(false);
        location.reload();
      }
    }, { skipInitialEmit: true });
    if (oauthTxId) {
      window.__loopAnalytics?.pageview('oauth-consent', { section: 'oauth_consent' });
      await renderOAuthConsentScreen();
      return;
    }
    if (deviceCodeParam) {
      window.__loopAnalytics?.pageview('device-approval', { section: 'device_approval' });
      await renderDeviceApprovalScreen();
      return;
    }
    restorePostLoginHash();
    render();
  } catch (err) {
    console.warn('[Loop auth]', err?.message || err);
    window.__loopAnalytics?.trackError('auth_check_failed');
    lockDashboard();
  }
}

// Onboarding v3: read the account's setup once for each page load. A new workspace that opens the
// bare dashboard (no address of its own) goes to #welcome. Any deep link wins: OAuth, device and
// invite returns finish before this point, and a page address keeps its page. The account's Look is
// applied here too, so a second device shows the Look that was picked on the first one.
let onboardingChecked = false;
async function checkOnboarding() {
  onboardingChecked = true;
  let ob = null;
  try { ob = await api('/api/onboarding'); } catch { return; }
  if (ob?.account && ob.forYou) writeForYouCache(ob.account, ob.forYou);
  const saved = ob?.onboarding || {};
  const theme = window.loopTheme?.get?.();
  const autoNight = typeof saved.autoNight === 'boolean' ? saved.autoNight : theme?.autoNight;
  if (saved.look && theme && (theme.look !== saved.look || theme.autoNight !== autoNight)) {
    window.loopTheme.set(saved.look, { autoNight });
  }
  const bare = !location.hash || /^#\/?(?:home)?\/?$/i.test(location.hash);
  if (ob?.needsOnboarding && bare && !new URLSearchParams(location.search).has('tab')) {
    history.replaceState(null, '', '#welcome');
  }
}

async function render() {
  if (!auth.signedIn) {
    hideDashboardNavigation();
    syncDashboardEvents();
    if (!authFailed && !authCheck) authCheck = checkAuth();
    return;
  }
  if (oauthTxId) {
    await renderOAuthConsentScreen();
    return;
  }
  if (deviceCodeParam) {
    await renderDeviceApprovalScreen();
    return;
  }
  const inviteBack = takeInviteReturn('login');
  if (inviteBack) {
    location.replace(inviteBack.to);
    return;
  }
  const seq = ++renderSeq;
  eventsCtrl.clearWaitingFlags(); // this draw loads current data
  if (!onboardingChecked) {
    await checkOnboarding();
    if (seq !== renderSeq || !auth.signedIn) return;
  }
  syncDashboardEvents();
  const navEl = document.querySelector('.top-nav');
  if (navEl) navEl.hidden = false;
  const topMore = document.getElementById('top-more-slot');
  if (topMore) topMore.hidden = false;

  const route = parseRoute();
  // An old address (#library, #knowledge, #saved, #tasks…) shows the address of the page that took its place.
  if (route.legacy) {
    const removedNote = removedPageNote();
    history.replaceState(null, '', route.legacy);
    await render();
    if (removedNote) toast(removedNote);
    return;
  }
  const { section, part, subSeg, params, focusApprovals, approvalId, installLink } = route;
  document.body.classList.toggle('ob-on', section === 'welcome');
  const requestedProfileParam = params.get('project') || params.get('profile');
  if (requestedProfileParam && requestedProfileParam !== uiState.activeProfile) {
    setActiveProfile(requestedProfileParam);
  }
  if (section !== 'connections' || focusApprovals) {
    closeConnectionPopup({ immediate: true, quiet: true });
  }
  if (section !== 'agents' || focusApprovals) {
    closeAgentPopup({ immediate: true, quiet: true });
  }
  if (section === 'agents') {
    // Old #agents links open the agent they name over Home, or else the list of agents in Settings.
    const agentId = params.get('agent');
    history.replaceState(null, '', '#home');
    if (agentId) {
      if (shownSection !== 'home') render();
      return onHomeShown(() => openAgentPopup(agentPopupCtx(), agentId, params.get('tab') || ''));
    }
    // The list of agents is in Settings now.
    history.replaceState(null, '', '#settings?tab=agents');
    return render();
  }
  // The page of an invite goes on here: the new Loop, with Add agent open at the app that was picked.
  if (section === 'home' && !focusApprovals && params.get('add')) {
    const kind = params.get('add');
    history.replaceState(null, '', '#home');
    if (shownSection !== 'home') render();
    return onHomeShown(() => {
      openAddAgent(agentPopupCtx(), { project: uiState.activeProfile, ...(INSTALL_KINDS.includes(kind) ? { kind } : { allApps: true }) });
    });
  }
  if (section === 'connections') {
    return handleConnectionOAuthRoute(params, seq, {
      api,
      auth,
      toast,
      render,
      uiState,
      getRenderSeq: () => renderSeq,
      getShownSection: () => shownSection,
      setOAuthFinishing: (next) => { oauthFinishing = next; },
      setConnectionsRefreshWaiting: (next) => eventsCtrl.setConnectionsRefreshWaiting(next),
      captureOAuthFromHash,
      takePendingOAuth,
      returnToInvite,
      onHomeShown,
      connectionPopupCtx,
    });
  }
  pendingApprovalsFocus = Boolean(focusApprovals && !approvalId);
  pendingApprovalFocusId = focusApprovals ? approvalId : '';
  if (focusApprovals) {
    uiState.homeProfile = 'all'; // a link to an approval must find it on Home
  }
  if (pendingApprovalFocusId && auth.signedIn) {
    const idToOpen = pendingApprovalFocusId;
    pendingApprovalFocusId = '';
    // After this draw has started, so it waits for the Home it opens on.
    setTimeout(() => onHomeShown(() => openApprovalFocusDialog(idToOpen)));
  }
  refreshApprovals();

  document.title = focusApprovals ? 'Approvals \u00b7 Loop' : `${PAGES[section] || 'Page not found'} \u00b7 Loop`;

  syncNavCurrent();

  const isPageChange = shownSection !== null && shownSection !== section;
  // Moving to another page animates; redrawing the page on screen (live agent updates) does not.
  // Update shownSection before syncTopChrome so switcherRows() sees the target page.
  shownSection = section;
  const pageTab = section === 'settings' ? (params.get('tab') || 'general') : '';
  if (section !== 'vault' && !(section === 'settings' && pageTab === 'vault')) {
    const pageKey = focusApprovals
      ? '#approvals'
      : part
        ? `#${section}/${part}`
        : pageTab
          ? `#settings?tab=${pageTab}`
          : `#${section}`;
    window.__loopAnalytics?.pageview(pageKey, {
      section: focusApprovals ? 'approvals' : section,
      ...(part ? { part } : {}),
      ...(pageTab ? { tab: pageTab } : {}),
    });
  }
  if (isPageChange) {
    clearToast({ keepErrors: true });
    // Memory opens on all the notes when you come to it from another page. A ?focus= of this visit
    // picks its note after this.
    if (section === 'memory') {
      uiState.memoryEditId = null;
      uiState.memoryAdding = false;
    }
    if (uiState.profileMenu) clearProfileMenu();
  }
  syncTopChrome(latestProfileRecords);

  const main = document.getElementById('main');
  if (!main) return;

  // Returns the page's load promise. The page shows when it has loaded, by which time a newer
  // render may have started. turn: the old page fades into this one (turnPage).
  const draw = ({ turn = null } = {}) => {
    if (seq !== renderSeq) return null;
    const view = stageView(main);
    const loading = drawInto(view);
    let settled;
    pageShown = Promise.all([new Promise((resolve) => { settled = resolve; }), Promise.resolve(loading).catch(() => {})]);
    let revealed = false;
    const swap = () => {
      settled();
      if (seq !== renderSeq) {
        view.remove();
        return;
      }
      if (section !== 'memory') destroyMemoryView();
      if (section !== 'welcome') destroyOnboarding();
      if (section !== 'settings') closeSettings();
      if (turn) main.scrollTop = 0;
      showView(main, view);
    };
    const reveal = () => {
      if (revealed) return;
      revealed = true;
      if (seq !== renderSeq || !turn) swap();
      else turn(swap);
    };
    const timer = setTimeout(reveal, VIEW_SWAP_WAIT_MS);
    Promise.resolve(loading).catch(() => {}).finally(() => {
      clearTimeout(timer);
      reveal();
    });
    return loading;
  };
  const drawInto = (view) => {
    if (section === 'notfound') return renderNotFound(view);
    if (section === 'home') return renderHome(view, seq);
    if (section === 'catalog') {
      return renderCatalog(view, {
        ...makeUi(seq),
        onRetry: () => render(),
        // "Add your own" rows open the add form on one tab: add (an address), api, agents, or a local program.
        openAddOwn: (opts = {}) => openAddConnectionPopup(connectionPopupCtx(), { profile: uiState.activeProfile, ...opts }),
        canAddLocal: () => canAddLocalProgram(connectionPopupCtx()),
      });
    }
    if (section === 'welcome') {
      return renderOnboarding(view, {
        ...makeUi(seq),
        auth,
        ownerName: auth.name || clerk?.user?.fullName || clerk?.user?.firstName || '',
        subSeg: decodeURIComponent(subSeg || ''),
        params,
        onDone: () => { location.hash = '#home'; },
      });
    }
    if (section === 'vault') return renderVault(view, seq, params);
    if (section === 'skills') return renderSkills(view, seq, params, safeDecode(subSeg));
    // Profiles: a card for General and for each named profile; #profiles/<id> opens one (views/profiles-view.js).
    if (section === 'profiles') {
      return renderProfiles(view, {
        ...makeUi(seq),
        uiState,
        profileId: safeDecode(subSeg),
        freshVisit: isPageChange,
        openAgent: (rowId, tab = '') => openAgentPopup(agentPopupCtx(), rowId, tab),
        addAgent: (opts = {}) => openAddAgent(agentPopupCtx(), opts),
        newProfile: () => openNewProfileDialog({
          word: 'profile',
          onCreated: (created) => {
            if (created?.id) location.hash = `#profiles/${encodeURIComponent(created.id)}`;
            else render();
          },
        }),
        onChanged: () => render(),
      });
    }
    if (section === 'install') {
      return renderInstallProfile(view, {
        ...makeUi(seq),
        installLink,
        // The link is in the address only to start the page. Loop takes it out so that a refresh or a copy of the address does not install again.
        clearLink: () => history.replaceState(null, '', '#install'),
        onChanged: () => render(),
      });
    }
    if (section === 'settings') return renderSettings(view, seq, params);
    if (section === 'memory') {
      return renderMemory(view, {
        ...makeUi(seq),
        params,
        uiState,
        onRetry: () => render(),
        pageTop,
        activeProfile: () => uiState.activeProfile,
        profileName: (id, recs) => profileNameOf(id, recs),
        syncTopChrome: (recs) => syncTopChrome(recs, { loaded: true }),
        profileSwitcher: {
          records: extractProfileRecords,
          normalize: normalizeActiveProfile,
          active: (records) => normalizeActiveProfile(records),
          name: profileNameOf,
        },
      });
    }
    return null;
  };

  if (section !== 'home' && approvalsOnHome) {
    approvalsOnHome = null;
    renderApprovalBanner();
  }
  draw({ turn: isPageChange ? turnPage : null });
}

// Moves to another page: the old page stays on screen while the new one loads, then fades into it
// ("Page turns" in app.css). What the two pages share (Loop, the side menu's place, the profile,
// the nav) is the same picture in both, so it stays still. Browsers without view transitions swap
// the pages in one step.
function turnPage(swap) {
  if (typeof document.startViewTransition !== 'function' || document.hidden || reducedMotion?.matches) return swap();
  const turn = document.startViewTransition(swap);
  currentPageTurn = turn;
  turn.ready.catch(() => {}); // skipped (a newer page turn, a hidden tab): the pages have swapped all the same
  turn.finished.catch(() => {}).finally(() => { if (currentPageTurn === turn) currentPageTurn = null; });
}

sideChrome.startChrome();
eventsCtrl.initDashboardCommandPalette();
eventsCtrl.startDeferredRefreshListeners();

window.addEventListener('hashchange', render);
// The skip link moves the focus only. As an address, "#main" would draw another page.
document.getElementById('skip-link')?.addEventListener('click', (e) => {
  e.preventDefault();
  document.getElementById('main')?.focus();
});
document.querySelector('.top-nav [data-nav="vault"]')?.addEventListener('click', () => {
  if (location.hash === '#vault' && document.querySelector('[data-capture-view]')) render();
});
window.addEventListener('pagehide', (e) => {
  if (e.persisted && auth.mode === 'clerk' && auth.signedIn) lockDashboard(false);
});
window.addEventListener('pageshow', (e) => {
  if (e.persisted && auth.mode === 'clerk') location.reload();
});
// Pages start on All profiles; each page has its own profile filter.
uiState.activeProfile = 'all';

captureOAuthFromHash();
render();
