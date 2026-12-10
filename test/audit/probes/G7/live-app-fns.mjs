// Draws the live pages of the dashboard (public/ui/*.js) without a browser, so dashboard checks follow the real code.
// (The audit used a frozen copy of the old pages, which no fix could ever change.)
// linkedom gives the DOM. The globals of a browser are there only while a page is open, because a probe runs a Loop
// server in the same process.
import { readFileSync } from 'node:fs';
import { parseHTML } from 'linkedom';

const PUBLIC = new URL('../../../../public/', import.meta.url);
const load = (file) => import(new URL(`ui/${file}`, PUBLIC).href);
const BLANK = '<!doctype html><html><head></head><body><main id="main"></main></body></html>';
let browser = null; // the one that is open

/** Opens a browser without a window: the globals that the pages use. close() puts back what was there before. */
export function openBrowser(html = BLANK) {
  browser?.close();
  const { window, document } = parseHTML(html);
  const location = {
    origin: 'http://127.0.0.1', hostname: '127.0.0.1', pathname: '/', search: '', hash: '', href: 'http://127.0.0.1/',
    assigned: [], // each address that the page opened
    assign(url) { location.assigned.push(url); },
    replace() {},
    reload() {},
  };
  for (const name of ['focus', 'select', 'scrollIntoView']) window.HTMLElement.prototype[name] ??= () => {}; // linkedom has no screen
  const globals = {
    window, document, location, Element: window.Element, HTMLElement: window.HTMLElement,
    history: { replaceState(_state, _title, url) { if (String(url).startsWith('#')) location.hash = url; } },
    matchMedia: () => ({ matches: false }),
    scrollTo() {},
    stop() {},
  };
  const before = Object.keys(globals).map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]);
  for (const [name, value] of Object.entries(globals)) Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
  const mine = {
    window, document, location,
    close() {
      if (browser !== mine) return;
      browser = null;
      for (const [name, was] of before) {
        if (was) Object.defineProperty(globalThis, name, was);
        else delete globalThis[name];
      }
    },
  };
  browser = mine;
  return mine;
}

/**
 * Opens one page in a test: open(view, ctx, page). `answers` is what the server says, by address ('/api/x' or
 * 'POST /api/x'): a value, an Error, or a function of the body. The clock stands still until page.tick(ms).
 */
export async function openPage(t, open, answers) {
  t.mock.timers.reset();
  t.mock.timers.enable({ apis: ['setTimeout', 'setInterval', 'Date'], now: Date.now() });
  const { window, document, location, close } = openBrowser();
  t.after(close);
  const view = document.getElementById('main');
  const calls = [];
  const toasts = [];
  const copies = [];
  const api = async (url, { method = 'GET', body } = {}) => {
    const sent = body === undefined ? null : JSON.parse(body);
    calls.push({ method, url, body: sent });
    const answer = answers[`${method} ${url}`] ?? answers[url];
    const value = typeof answer === 'function' ? await answer(sent) : answer;
    if (value instanceof Error) throw value;
    if (value === undefined) throw Object.assign(new Error(`No answer for ${method} ${url}`), { status: 404 });
    return value;
  };
  const settle = async () => { for (let i = 0; i < 5; i += 1) await new Promise((resolve) => { setImmediate(resolve); }); };
  const page = {
    view, location, calls, toasts, copies, settle,
    text: () => visibleText(view.innerHTML),
    title: () => view.querySelector('.sh-h')?.textContent,
    find: (selector) => view.querySelector(selector),
    all: (selector) => [...view.querySelectorAll(selector)],
    /** The bodies that the page sent to one address. */
    sent: (method, url) => calls.filter((call) => call.method === method && call.url === url).map((call) => call.body),
    async click(selector) { view.querySelector(selector).click(); await settle(); },
    async tick(ms) { t.mock.timers.tick(ms); await settle(); },
    async yes() { await page.tick(500); await page.click('[data-act=yes]'); }, // a page takes a yes only after a moment
    async submit(values) {
      const form = view.querySelector('form');
      const fields = Object.fromEntries([...form.querySelectorAll('input')].map((input) => [input.getAttribute('name'), input]));
      for (const [name, value] of Object.entries(values)) fields[name].value = value;
      Object.defineProperty(form, 'elements', { configurable: true, value: fields }); // linkedom has none
      form.dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
      await settle();
    },
  };
  const ctx = {
    api, signOut() {},
    toast: (text) => toasts.push(text), copy: (text) => copies.push(text),
    auth: { mode: 'better-auth', name: '', email: 'owner@example.com' },
  };
  let failed = null;
  Promise.resolve(open(view, ctx, page)).catch((err) => { failed = err; }); // a page can wait for an answer for a long time
  await settle();
  if (failed) throw failed;
  return page;
}

/** The answers of the server for the page of an agent that wants to connect. `data` is the one of GET /api/oauth/requests/tx1. */
export function consentAnswers({ request = {}, ...data } = {}, more = {}) {
  const url = '/api/oauth/requests/tx1';
  return {
    [url]: { canApprove: true, ...data, request: { clientName: 'Claude Code', redirectUri: 'http://127.0.0.1:54321/cb', expiresAt: Date.now() + 600_000, ...request } },
    [`${url}/approve`]: { redirectUrl: 'http://127.0.0.1:54321/cb?code=c1&state=s1' },
    [`${url}/status`]: { status: 'waiting' },
    '/api/overview?schemas=0': { mcps: [], agentKeys: [] },
    '/api/billing': {},
    ...more,
  };
}

// What draw(document) gives. The browser is there only for that time: every answer is there already.
async function drawn(draw, html) {
  const { document, close } = openBrowser(html);
  const real = { setTimeout: globalThis.setTimeout, setInterval: globalThis.setInterval };
  const timers = [];
  for (const [name, start] of Object.entries(real)) {
    globalThis[name] = (...args) => {
      const timer = start(...args);
      timers.push(timer);
      return timer;
    };
  }
  try {
    return await draw(document);
  } finally {
    Object.assign(globalThis, real);
    for (const timer of timers) clearTimeout(timer); // a page that is gone draws nothing more, and lets the probe end
    close();
  }
}

/** The HTML of the page (public/ui/getin-agent.js) for one answer of GET /api/oauth/requests/<id>. */
export async function renderOAuthConsentHtml(consentResponse) {
  const { connectAgent } = await load('getin-agent.js');
  const answers = {
    '/api/oauth/requests/probe-request': consentResponse,
    '/api/overview?schemas=0': { mcps: [], agentKeys: [] },
    '/api/billing': {},
  };
  return drawn(async (document) => {
    const view = document.getElementById('main');
    await connectAgent(view, {
      api: async (url) => answers[url], toast() {}, copy() {}, signOut() {}, auth: { mode: 'better-auth', name: '', email: 'owner@example.com' },
    }, 'probe-request');
    return view.innerHTML;
  });
}

/**
 * The HTML of one approval (public/ui/asks.js): its row on Home, or with `open` its own page. The page is where the
 * owner reads all of it. The row has a yes only when all of it fits there.
 */
export async function renderApprovalRowHtml(item, { open = false } = {}) {
  const { default: asks, needRows } = await load('asks.js');
  const { needsOf } = await load('needs.js');
  const overview = { mcps: [], agentKeys: [] };
  const waits = { pending: [item] };
  if (!open) return needRows(needsOf(overview, waits), overview).join('');
  const answers = { '/api/approvals': waits, '/api/overview': overview };
  return drawn(async (document) => {
    const view = document.getElementById('main');
    await asks(view, {
      auth: { vaultPinSet: true, vaultPinDigits: 4 },
      api: async () => ({}), send: async () => ({}), fresh: async (url) => answers[url],
      load: async (url, fn) => { fn(answers[url]); return answers[url]; },
      isCurrent: () => true, onLeave() {}, back() {}, title() {}, toast() {}, go() {},
    }, { section: 'approvals', params: new URLSearchParams({ id: item.id }) });
    return view.innerHTML;
  });
}

/** The HTML of the line about these approvals, on every page but Home (public/ui/status.js and public/ui/shell.js). */
export async function renderApprovalBannerHtml(pending) {
  const { createData } = await load('data.js');
  const shell = await load('shell.js');
  const { startStatus, OVERVIEW, APPROVALS } = await load('status.js');
  const answers = { [OVERVIEW]: { mcps: [], agentKeys: [] }, [APPROVALS]: { pending } };
  return drawn(async (document) => {
    document.body.classList.remove('bare'); // this class is there until a person is signed in
    const data = createData(async (url) => answers[url]);
    await Promise.all([OVERVIEW, APPROVALS].map((url) => data.fresh(url)));
    startStatus({ data, shell, isSignedIn: () => true, section: () => 'agents' }).place();
    return document.getElementById('ask').innerHTML;
  }, readFileSync(new URL('index.html', PUBLIC), 'utf8'));
}

/**
 * What a person reads in a piece of dashboard HTML without clicking anything: tags dropped, entities decoded.
 * The body of a closed <details> does not count (its <summary> does). Anything hidden by CSS is beyond this check.
 */
export function visibleText(html) {
  return String(html)
    .replace(/<details\b(?![^>]*\bopen\b)[^>]*>([\s\S]*?)<\/details>/gi, (_, body) => /<summary\b[^>]*>[\s\S]*?<\/summary>/i.exec(body)?.[0] ?? '')
    .replace(/<(script|style|template)\b[\s\S]*?<\/\1>/gi, ' ')
    .replace(/<[^>]*>/g, ' ')
    .replace(/&hellip;/g, '…').replace(/&nbsp;/g, ' ')
    .replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ')
    .trim();
}
