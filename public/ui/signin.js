// The sign-in to an app: one click. The page of the app opens in a window of its own, and Loop waits.
// The app sends that window back to Loop (#connections?oauth_code=…). It finds the page that waits, gives it
// the answer and closes. A phone, or a browser that stops the window, does the sign-in in this same tab.

const CHANNEL = 'loop-signin';
const FROM_KEY = 'loop_signin_from'; // where a sign-in in this same tab began
const waiting = new Map(); // app id → the sign-in that waits in this window
let bus = null;
try { bus = new BroadcastChannel(CHANNEL); bus.unref?.(); /* Node keeps a program alive for an open channel */ } catch { /* an old browser: this tab does the sign-in */ }

// Only these codes become words on screen: the address of a return can hold any text.
const DEFAULT_PROBLEM = 'The sign-in was not complete. Try again.';
export const PROBLEMS = Object.freeze({
  expired: 'The sign-in took too long. Start it again.',
  denied: 'You said no, or the app did.',
  access_denied: 'You said no, or the app did.',
  invalid_request: 'The app did not accept the sign-in. Try again.',
  issuer_mismatch: 'The app was not who it said it is. Loop stopped the sign-in to protect you.',
  state_mismatch: 'The sign-in took too long. Start it again.',
  invalid_state: 'The sign-in took too long. Start it again.',
  token_exchange_failed: 'The app did not finish the sign-in. Try again.',
  callback_failed: 'The app did not finish the sign-in. Try again.',
  not_found: 'This app is not in your Loop now.',
  unauthorized: 'Your account cannot sign in to this app.',
  unauthorized_client: 'The app does not let Loop sign in.',
  server_error: 'The app has a problem now. Try again later.',
  temporarily_unavailable: 'The app has a problem now. Try again later.',
  invalid_scope: 'The app said no to what Loop asked for.',
  invalid_client: 'The app does not know Loop now. Sign in again.',
  invalid_grant: 'This sign-in is used already. Start it again.',
  unsupported_response_type: 'The app does not have this kind of sign-in.',
  discovery_failed: 'You are signed in, but the app did not show its tools. Try again.',
  oauth_failed: DEFAULT_PROBLEM,
});
export function problemText(code) {
  const key = String(code || '').trim().toLowerCase();
  return Object.hasOwn(PROBLEMS, key) ? PROBLEMS[key] : DEFAULT_PROBLEM;
}
/** The code for an error of POST /api/mcps/oauth/finish. */
export function problemCode(err) {
  const msg = String(err?.message || '').toLowerCase();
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

/** The page of a sign-in must be https, or on this computer. */
export function safeSignInUrl(raw) {
  let url;
  try { url = new URL(String(raw || '')); } catch { throw new Error('The app gave no sign-in page.'); }
  const host = url.hostname.toLowerCase();
  if (url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(host))) return url.href;
  throw new Error('The sign-in page of this app is not safe (https).');
}

const onPhone = () => Boolean(globalThis.matchMedia?.('(max-width: 600px), (pointer: coarse)').matches);

/** Opens the empty sign-in window. Only inside a click, before the first await. null = use this same tab. */
function openWindow(name) {
  if (onPhone() || !bus) return null;
  const w = 540;
  const tall = Math.min(760, Math.round((globalThis.screen?.availHeight || 800) * 0.9));
  const left = Math.max(0, Math.round((window.screenX || 0) + ((window.outerWidth || 1200) - w) / 2));
  const top = Math.max(0, Math.round((window.screenY || 0) + ((window.outerHeight || 800) - tall) / 3));
  let win = null;
  try { win = window.open('about:blank', 'loop-signin', `popup,width=${w},height=${tall},left=${left},top=${top}`); } catch { /* stopped */ }
  if (!win) return null;
  try { // the window is Loop's own until the app's page loads
    const css = getComputedStyle(document.body);
    const d = win.document;
    d.title = `Sign in to ${name}`;
    Object.assign(d.body.style, { margin: '0', minHeight: '100vh', display: 'grid', placeItems: 'center', background: css.backgroundColor, color: css.color, font: '15px -apple-system, sans-serif' });
    d.body.textContent = `Loop opens ${name}…`;
  } catch { /* already on another page */ }
  return win;
}

/**
 * Starts the sign-in of an app. Call it in the click.
 *   const job = signIn(ui, { id, name, onState })                     an app that is in Loop
 *   const job = signIn(ui, { add: async () => ({ id, url }), name })   add() puts the app in Loop first · url: its
 *                          sign-in page, when Loop has it now · unsure: the window waits until add() wants a sign-in
 * job.state: opening, waiting, done, problem, key (the app wants a key or a login), client (it wants the ID of an
 * OAuth app). onState(job) runs at each change. job.again() opens the window again, job.cancel() stops.
 * job.done is a promise of the last job. job.problem has the words for the person, job.ready is false when the app
 * still does not work after the sign-in (job.next says what to do).
 */
export function signIn(ui, { id = '', name = 'the app', add = null, unsure = false, onState = () => {} }) {
  const job = { id, name, state: 'opening', problem: '', ready: true, next: '', url: '', host: '', win: unsure ? null : openWindow(name), stopped: false };
  let settle;
  let poll = 0;
  let wentAt = 0;
  job.done = new Promise((resolve) => { settle = resolve; });

  const set = (state, more = {}) => {
    if (job.stopped) return;
    Object.assign(job, more, { state });
    try { onState(job); } catch (err) { console.warn('[Loop] sign-in', err); }
    if (state !== 'opening' && state !== 'waiting') end();
  };
  function end() {
    clearInterval(poll);
    if (waiting.get(job.id) === job) waiting.delete(job.id);
    window.removeEventListener('focus', look);
    document.removeEventListener('visibilitychange', look);
    settle(job);
  }
  const shut = () => { try { job.win?.close(); } catch { /* gone */ } };

  /** Is the app signed in now? The answer can also come from a tab that did the sign-in by itself. */
  let looking = false;
  async function look() {
    if (looking || job.state !== 'waiting' || document.hidden) return;
    looking = true;
    try {
      const st = await ui.api(`/api/mcps/${encodeURIComponent(job.id)}/read-status`);
      if (job.state === 'waiting' && st?.readiness?.ready) { shut(); set('done', { ready: true }); }
    } catch { /* ask again later */ } finally { looking = false; }
  }
  function watch() {
    waiting.set(job.id, job);
    window.addEventListener('focus', look);
    document.addEventListener('visibilitychange', look);
    let n = 0;
    poll = setInterval(() => {
      n += 1;
      if (n % 4 === 0) look();
      // Some apps hide their window from us at once, and it looks closed. Only a window that closes later was closed by the person.
      if (job.win?.closed && job.state === 'waiting') {
        if (Date.now() - wentAt < 4000) { job.win = null; return; }
        job.win = null;
        setTimeout(async () => {
          await look();
          if (job.state === 'waiting') set('problem', { code: 'closed', problem: `The ${job.name} window closed before the sign-in was complete.` });
        }, 1500);
      }
    }, 800);
  }

  job.take = async ({ ok, code, ready, next }) => { // the answer from the sign-in window
    if (job.state !== 'waiting') return;
    if (!ok) { set('problem', { code, problem: problemText(code) }); return; }
    set('done', { ready: ready !== false, next: next || '' });
  };
  job.again = () => {
    clearInterval(poll);
    job.stopped = false;
    job.win = openWindow(job.name);
    job.done = new Promise((resolve) => { settle = resolve; });
    if (!job.url) { start(); return; }
    if (!job.win) { leave(); return; }
    job.win.location.replace(job.url);
    wentAt = Date.now();
    set('waiting');
    watch();
  };
  job.cancel = () => {
    shut();
    if (job.state === 'opening' || job.state === 'waiting') set('problem', { code: 'cancel', problem: '' });
    job.stopped = true;
    end();
  };
  function leave() { // this tab goes to the app's page, and comes back
    try { sessionStorage.setItem(FROM_KEY, JSON.stringify({ hash: location.hash, id: job.id, at: Date.now() })); } catch { /* it comes back to Home */ }
    location.assign(job.url);
  }
  async function start() {
    set('opening');
    try {
      let url = '';
      if (!job.id) {
        ({ id: job.id, url } = await add());
        if (unsure) job.win ||= openWindow(job.name);
      }
      url ||= (await ui.api(`/api/mcps/${encodeURIComponent(job.id)}/oauth/start`, { method: 'POST' }))?.authorizeUrl;
      if (job.stopped) { shut(); return; }
      job.url = safeSignInUrl(url);
      job.host = new URL(job.url).host;
      if (job.win && !job.win.closed) {
        job.win.location.replace(job.url);
        wentAt = Date.now();
        set('waiting');
        watch();
      } else leave();
    } catch (err) {
      shut();
      const hint = err?.data?.authModeHint;
      if (hint === 'oauth_client') set('client', { problem: err.message });
      else if (hint) set('key', { hint, problem: err.message });
      else set('problem', { code: 'start', problem: err?.message || DEFAULT_PROBLEM, error: err });
    }
  }
  start();
  return job;
}

/** The sign-in that waits for this app in this window, if there is one. */
export const signInOf = (id) => waiting.get(id) || null;

/* ---------- the return ---------- */

bus?.addEventListener('message', ({ data }) => {
  if (!data || typeof data !== 'object') return;
  const job = data.id ? waiting.get(data.id) : [...waiting.values()].at(-1);
  if (!job) return;
  if (data.type === 'who-waits') bus.postMessage({ type: 'i-wait', to: data.from });
  if (data.type === 'answer') job.take(data);
});

/** In the window that came back: does another window of Loop wait for this sign-in? */
export function someoneWaits(id = '') {
  if (!bus) return Promise.resolve(false);
  const from = Math.random().toString(36).slice(2);
  return new Promise((resolve) => {
    const hear = ({ data }) => { if (data?.type === 'i-wait' && data.to === from) end(true); };
    const end = (yes) => { bus.removeEventListener('message', hear); clearTimeout(late); resolve(yes); };
    const late = setTimeout(() => end(false), 450);
    bus.addEventListener('message', hear);
    bus.postMessage({ type: 'who-waits', id, from });
  });
}
/** Gives the answer to the window that waits. */
export const tellWaiting = (answer) => bus?.postMessage({ ...answer, type: 'answer' });

/** Where a sign-in in this same tab began: { hash, id } or null. Read once. */
export function signInCameFrom() {
  try {
    const at = JSON.parse(sessionStorage.getItem(FROM_KEY) || 'null');
    sessionStorage.removeItem(FROM_KEY);
    return at && Date.now() - at.at < 30 * 60000 ? at : null;
  } catch { return null; }
}
