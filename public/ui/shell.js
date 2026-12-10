// The frame around every page: back, Loop and Settings at the top, the menu at the bottom, and Loop's messages.
// index.html has its markup; ui/ui.css its look.
import { agentPicture, face, h, icon, logo, plural } from './kit.js';

const $ = (id) => document.getElementById(id);

/* ---------- the top and the menu ---------- */

/**
 * frame({ bare }) hides the menu (sign-in, set up, the page of a link). nav = home, agents, skills, memory, vault, add, settings. back = { label, href }.
 * With nav 'add' the + of the menu is an X: it goes to `close`, as Escape does (app.js).
 */
export function frame({ bare = false, nav = '', back = null, close = '#home' } = {}) {
  document.body.classList.toggle('bare', bare);
  for (const a of document.querySelectorAll('.ld-i')) mark(a, a.dataset.nav === nav);
  mark($('top-settings'), nav === 'settings');
  const add = $('nav-add');
  mark(add, nav === 'add');
  add.setAttribute('href', nav === 'add' ? close : '#add');
  add.setAttribute('aria-label', nav === 'add' ? 'Close' : 'Add or find anything');
  add.title = nav === 'add' ? 'Close (Esc)' : 'Add or find (⌘K)';
  setBack(back);
  if (bare) hideAsk();
}
function mark(a, on) {
  if (on) a?.setAttribute('aria-current', 'page');
  else a?.removeAttribute('aria-current');
}

/** The link at the top left: setBack({ label: 'Agents', href: '#agents' }), or null. */
export function setBack(back) {
  const a = $('top-back');
  a.hidden = !back;
  if (!back) return;
  a.href = back.href;
  a.querySelector('span').textContent = back.label;
  a.setAttribute('aria-label', `Back to ${back.label}`);
}

/** The amber number on Home. */
export function setNeeds(n) {
  const b = $('nav-needs');
  const text = n > 99 ? '99+' : n > 0 ? String(n) : '';
  if (b.textContent !== text) b.textContent = text;
  if (text) b.setAttribute('aria-label', `${plural(n, 'thing needs', 'things need')} you`);
  else b.removeAttribute('aria-label');
}

/** The faces of the agents at work now, in the menu. */
export function setAtWork(agents) {
  const html = String(agents.slice(0, 2).map((a) => face(a)).join(''));
  const box = $('nav-faces');
  if (box.dataset.is === html) return;
  box.dataset.is = html;
  box.innerHTML = html;
  box.title = agents.length ? `${agents.map((a) => a.name).join(', ')} ${agents.length === 1 ? 'is' : 'are'} at work` : '';
}

/** The lock in the menu is open and green while the Vault is unlocked. */
export function setVaultOpen(open) {
  document.querySelector('.ld-d').dataset.lock = open ? 'open' : '';
  $('nav-lock').textContent = open ? ', unlocked' : '';
}

/* ---------- messages ---------- */

let timer = null;
let saidAt = 0;
const MESSAGE_MS = 6000;

/**
 * toast('Saved'), toast('Copied', { kind: 'copy' }), toast('That did not work', { kind: 'err', again: fn }),
 * toast('Supabase is gone', { app, undo: fn }). An error stays until it is closed.
 */
export function toast(text, opts = {}) {
  const o = typeof opts === 'string' ? { kind: opts } : opts || {};
  const box = $('toast');
  clearTimeout(timer);
  const bad = o.kind === 'err';
  const act = o.undo ? ['Undo', o.undo] : o.again ? ['Try again', o.again] : null;
  box.setAttribute('aria-live', bad ? 'assertive' : 'polite');
  box.innerHTML = String(h`${o.app ? logo(o.app, 'ti') : icon(bad ? 'alert' : o.kind === 'copy' ? 'copy' : 'check', bad ? 'n' : o.kind === 'copy' ? '' : 'k')}<span>${text}</span>${act ? h`<button type="button" class="t">${act[0]}</button>` : ''}${bad ? h`<button type="button" class="J close" aria-label="Close this message"></button>` : ''}`);
  box.querySelector('.t')?.addEventListener('click', () => { hideToast(); act[1](); }, { once: true });
  box.querySelector('.close')?.addEventListener('click', hideToast, { once: true });
  box.classList.add('show');
  saidAt = Date.now();
  if (!bad) timer = setTimeout(hideToast, o.undo ? MESSAGE_MS + 4000 : MESSAGE_MS);
}
export function hideToast() {
  clearTimeout(timer);
  $('toast').classList.remove('show');
}
/** The next page is on screen: the message of the last one goes, but not an error, and not what it said while it left ("Sales is gone, Undo"). */
export function pageTurned() {
  if ($('toast').getAttribute('aria-live') !== 'assertive' && Date.now() - saidAt > 1500) hideToast();
}

/** Puts text on the clipboard, with a message. */
export async function copy(text, message = 'Copied') {
  const str = String(text ?? '');
  try {
    if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(str);
    else {
      const ta = document.createElement('textarea');
      ta.value = str;
      ta.className = 'offscreen';
      document.body.append(ta);
      ta.select();
      try { if (!document.execCommand('copy')) throw new Error('no'); } finally { ta.remove(); }
    }
    toast(message, { kind: 'copy' });
    return true;
  } catch {
    toast('Loop could not copy this. Select it and copy it yourself.', { kind: 'err' });
    return false;
  }
}

/* ---------- an agent that waits for a yes, on any page but Home ---------- */

let hidden = ''; // the question that the person closed the line of
/** showAsk({ id, agent, text: 'and 2 more wait', tail: ' for you', href }): `tail` is not on a phone. The line decides nothing: it opens the question. */
export function showAsk(ask) {
  const box = $('ask');
  if (!ask || ask.id === hidden) { hideAsk(); return; }
  if (!box.hidden && box.dataset.id === ask.id && box.dataset.text === ask.text) return;
  box.dataset.id = ask.id;
  box.dataset.text = ask.text;
  box.innerHTML = String(h`${face(ask.agent)}<span><b>${ask.agent?.name || 'An agent'}</b> ${ask.text}<i>${ask.tail || ''}</i></span><a class="go" href="${ask.href}">Look</a><button type="button" class="J close" aria-label="Hide"></button>`);
  box.querySelector('button').addEventListener('click', () => { hidden = ask.id; hideAsk(); }, { once: true });
  box.hidden = false;
}
export function hideAsk() {
  const box = $('ask');
  box.hidden = true;
  box.dataset.id = '';
}

/* ---------- no connection ---------- */

/** One line under the top, with one thing to do. Its color is amber only when Loop is not there ("nowifi"). */
function line(name, text, label, fn) {
  const box = $('offline');
  box.hidden = false;
  box.dataset.is = name;
  box.innerHTML = String(h`${icon(name)}<span>${text}</span><button type="button">${label}</button>`);
  box.querySelector('button').addEventListener('click', fn);
}

/** offline(true, tryNow) shows the line; offline(false) removes it. */
export function offline(on, tryNow) {
  const box = $('offline');
  if (on ? !box.hidden : box.hidden || box.dataset.is !== 'nowifi') return;
  if (on) line('nowifi', navigator.onLine === false ? 'You are offline. Loop shows what it knows. It tries again by itself.' : 'Loop does not answer. This page shows what it knew. It tries again by itself.', 'Try now', tryNow);
  else {
    box.hidden = true;
    box.replaceChildren();
  }
}

/** Loop has a new version. */
export const loopIsNew = (update) => line('sync', 'Loop is new. You keep your place on this page.', 'Update it', update);

/** This Loop, on a computer, only shows the account: it changes in the Loop on the web. */
export const lookOnly = (go) => line('mon', 'This is the Loop on this computer. You can look at it. You cannot change it from here.', 'Go to your Loop', go);

export { agentPicture };
