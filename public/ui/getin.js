// The pages before Loop: sign in, the first steps, and the question of an agent or a computer that wants to connect.
import { PRIVATE, acts, btn, busy, day, field, h, icon, need, paint, sheet, tile } from './kit.js';
import { mountAuthForm } from '../auth-app.js';
import { onThisComputer, state, thisComputer } from './getin-parts.js';

// The big pages load when they open.
export const connectAgent = async (...args) => (await import('./getin-agent.js')).connectAgent(...args);
export const connectComputer = async (...args) => (await import('./getin-computer.js')).connectComputer(...args);
export const welcome = async (...args) => (await import('./getin-welcome.js')).welcome(...args);

/** The person deleted their Loop in this window, some minutes ago (settings-delete.js). */
function justDeleted() {
  try { return Date.now() - Number(sessionStorage.getItem('loop.deleted')) < 10 * 60 * 1000; } catch { return false; }
}

/** They deleted it, and signed in again. */
export function deletedLoop(view, { signOut }, { until, bringBack }) {
  const draw = (bad = '') => paint(view, sheet({
    size: 'card',
    title: 'Welcome back',
    body: h`<div class="P gi-p">${state({
      lead: tile('undo', 'hg'),
      title: 'Your Loop is deleted',
      text: until > Date.now() ? `You can bring it back until ${day(until)}.` : 'Loop still has it.',
      more: bad ? h`<p class="er" role="alert">${bad}</p>` : '',
      action: h`${btn('Bring it back', { act: 'back', size: 'sm' })}${btn('Sign out', { act: 'out', kind: 'g', size: 'sm' })}`,
    })}</div>`,
  }));
  acts(view, {
    back: (hit) => busy(hit, async () => { try { await bringBack(); } catch (err) { draw(err.message); } }),
    out: (hit) => signOut(hit),
  });
  draw();
}

/** A Loop with a password (it runs on one computer). isNew: it has none yet. */
export function localSignIn(view, { api }, { isNew = false } = {}) {
  let until = 0; // Loop takes no password before this time
  let timer = 0;

  const left = () => Math.max(0, Math.ceil((until - Date.now()) / 1000));
  const wait = () => { const s = left(); return s > 90 ? `${Math.ceil(s / 60)} minutes` : s > 50 ? 'one minute' : s === 1 ? 'one second' : `${s} seconds`; };
  const form = () => h`<form class="in gi-pw ${PRIVATE}" method="post" novalidate>${state({
    lead: tile(isNew ? 'key' : 'lock', 'hg'),
    title: isNew ? 'Choose a password' : 'Type your password',
    text: isNew ? (onThisComputer ? `This Loop is on ${thisComputer} only.` : 'Nobody can open your Loop without it.') : onThisComputer ? `It opens the Loop on ${thisComputer}.` : 'It opens your Loop.',
  })}${field({ name: 'password', type: 'password', placeholder: isNew ? 'A new password' : 'Your password', auto: isNew ? 'new-password' : 'current-password', required: true })}${isNew ? field({ name: 'again', type: 'password', placeholder: 'The same one again', auto: 'new-password', required: true, hint: 'Keep it in a safe place. Loop cannot show it to you later.' }) : ''}<p class="er" role="alert" data-keep></p>${btn(isNew ? 'Choose it' : 'Sign in', { type: 'submit', size: 'lg fw' })}</form>`;
  const locked = () => state({ lead: tile('clock', 'hg nb'), title: 'Too many wrong tries', text: `Try again in ${wait()}.`, action: btn('Try again', { disabled: true, size: 'sm' }) });

  function draw() {
    clearTimeout(timer);
    paint(view, sheet({ size: 'card', title: 'Welcome to Loop', sub: justDeleted() ? 'Your Loop is deleted. Sign in to bring it back.' : 'One home for every AI agent.', body: h`<div class="P gi-p">${left() ? locked() : form()}</div>` }));
    if (left()) timer = setTimeout(draw, 1000);
    else if (!view.contains(document.activeElement)) view.querySelector('input')?.focus();
  }
  const say = (text) => { const box = view.querySelector('form .er'); if (box) box.textContent = text; };

  view.addEventListener('submit', (e) => {
    e.preventDefault();
    const { password, again } = e.target.elements;
    if (!password.value) { password.focus(); return; }
    if (isNew && password.value.length < 8) { say('Make it longer: 8 letters or numbers, or more.'); password.focus(); return; }
    if (isNew && password.value !== again.value) { say('The two passwords are not the same.'); again.focus(); return; }
    say('');
    busy(e.target.querySelector('[type=submit]'), async () => {
      try {
        await api(isNew ? '/api/auth/setup' : '/api/auth/login', { method: 'POST', body: JSON.stringify({ password: password.value }) });
        location.reload();
        await new Promise(() => {}); // the page loads again now
      } catch (err) {
        if (err?.status === 429) { until = Date.now() + 1000 * (Number(/\d+/.exec(err.message)?.[0]) || 60); draw(); return; }
        say(err?.status === 401 ? 'This is not your password.' : err?.status ? err.message : 'Loop does not answer. Try again.');
        password.select();
      }
    });
  });
  draw();
}

/** A Loop with accounts: the sign-in form of Loop itself (auth-app.js has the form and its words, getin.css its look). */
export function accountSignIn(view, { authClient, signUpPage = false, waitlistPage = false }, { signedIn = false } = {}) {
  if (signedIn) {
    paint(view, sheet({ size: 'card', title: 'Welcome to Loop', sub: 'You are signed in.', body: h`<div class="ct">${btn('Go to Loop', { href: '/', size: 'lg' })}</div>` }));
    return;
  }
  paint(view, h`<div class="sh" data-size="card">${justDeleted() ? need({ lead: icon('undo'), title: 'Your Loop is deleted', sub: 'Sign in to bring it back.' }) : ''}<div class="gi-auth ${PRIVATE}" data-keep></div></div>`);
  mountAuthForm(authClient, view.querySelector('.gi-auth'), { mode: waitlistPage ? 'waitlist' : signUpPage ? 'sign-up' : 'sign-in' });
}

/** Loop cannot show the account: the session ended, Loop does not answer, or this computer is offline. */
export function signInProblem(view, { authClient }, { message = '', again = null } = {}) {
  const off = navigator.onLine === false;
  const ended = !off && !message && again && authClient?.loaded && !authClient.session;
  let down = false; // the server of Loop does not answer
  const draw = () => paint(view, sheet({
    size: 'card',
    title: '',
    body: h`<div class="P gi-p">${off ? state({ lead: tile('nowifi', 'hg wb'), title: 'You are offline', text: 'Loop tries again by itself.', action: btn('Try now', { act: 'retry', size: 'sm' }) })
      : down ? state({ lead: tile('alert', 'hg nb'), title: 'Loop does not answer', text: 'The problem is in Loop. You did nothing wrong.', action: btn('Try again', { act: 'retry', size: 'sm' }) })
        : ended ? state({ lead: tile('login', 'hg'), title: 'Sign in again', text: 'You were away for a long time.', action: btn('Sign in', { act: 'again', size: 'sm' }) })
          : state({ lead: tile('alert', 'hg nb'), title: 'Loop cannot sign you in now', text: message || 'Look at your connection and try again.', action: h`${btn('Try again', { act: 'retry', size: 'sm' })}${again ? btn('Sign in again', { act: 'again', kind: 'g', size: 'sm' }) : ''}` })}</div>`,
  }));
  const look = async () => {
    const works = await fetch('/health', { cache: 'no-store' }).then((r) => r.ok, () => false);
    if (!view.isConnected) return;
    if (down && works) { location.reload(); return; }
    down = !works;
    draw();
    if (down) setTimeout(look, 5000);
  };
  acts(view, { retry: () => location.reload(), again: (hit) => busy(hit, () => again()) });
  draw();
  if (off) window.addEventListener('online', () => location.reload(), { once: true });
  else if (!message) look();
}
