// The Vault PIN, in place: Loop asks for it where the person is, and goes on with what they wanted.
//
//   const done = await withPin(host, ui, (pin) => ui.send('PATCH', '/api/policies', { ...patch, password: pin }));
//   if (done) …        done = { value: the answer } · null = the person closed it. Other errors are thrown.
//
// `host` is an element of the page (a panel, an opened row): the boxes open as its last child.
import { PIN_DIGITS, el, h, pinField, plural, slideIn, wirePin } from './kit.js';

const codeOf = (err) => err?.data?.code || '';
const asksPin = (err) => codeOf(err) === 'guard_password';
const hasNoPin = (err) => codeOf(err) === 'guard_no_password';

/** What to say about a wrong PIN: "That is not your PIN. You can try 4 more times." */
export function wrongPin(err) {
  const left = Number(err?.data?.triesLeft) || 0;
  return `That is not your PIN.${left ? ` You can try ${left === 1 ? 'one more time' : `${left} more times`}.` : ''}`;
}

/** Opens the PIN boxes in `host` and gives each full PIN to onPin. → { value } from onPin, or null when it is closed. */
function boxes(host, ui, { text, sub = '', digits, onPin, forgot = true }) {
  host.querySelector(':scope > .opn > div > .PS')?.querySelector('[data-no]')?.click();
  return new Promise((resolve, reject) => {
    const strip = el(h`<div class="PS" data-strip role="group" aria-label="${text}"><div class="PS-t"><b>${text}</b><s data-sub>${sub}</s></div>${pinField(digits, text)}<div class="PS-e">${forgot ? h`<a class="lk m" href="#settings/pin">I forgot it</a>` : ''}<button type="button" class="J close" data-no aria-label="Close"></button></div></div>`);
    const spot = document.createElement('i');
    spot.hidden = true;
    host.append(spot);
    const slide = slideIn(spot, strip);
    const pin = wirePin(strip, {
      onDone: async (value, box) => {
        box.lock(true);
        try {
          const answer = await onPin(value, { again: (line) => { say(line); box.lock(false); box.clear(); box.focus(); return AGAIN; } });
          if (answer === AGAIN) return;
          end();
          resolve({ value: answer });
        } catch (err) {
          box.lock(false);
          if (asksPin(err)) { say(wrongPin(err), true); box.wrong(); return; }
          if (err?.status === 429) { holdPin(strip.querySelector('.pb'), box, err, say); return; }
          end();
          reject(err);
        }
      },
    });
    const say = (line, bad = false) => { const s = strip.querySelector('[data-sub]'); s.textContent = line; s.classList.toggle('n', bad); };
    const gone = new MutationObserver(() => { if (!strip.isConnected) { gone.disconnect(); resolve(null); } });
    gone.observe(document.body, { childList: true, subtree: true });
    const end = () => { gone.disconnect(); slide.close(); spot.remove(); };
    const close = () => { end(); resolve(null); };
    strip.querySelector('[data-no]').addEventListener('click', (e) => { e.stopPropagation(); close(); }, { once: true });
    strip.addEventListener('keydown', (e) => { if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close(); } });
    pin.focus();
    setTimeout(() => slide.box.scrollIntoView({ block: 'nearest', behavior: 'smooth' }), 250); // when it is fully open
  });
}
const AGAIN = Symbol('again');

const WAIT_UNIT_MS = { second: 1000, minute: 60000, hour: 3600000 };
const WAIT_MAX_MS = 24 * 3600000; // Loop never locks the PIN for more than one day
const numberOf = (value) => (typeof value === 'number' && Number.isFinite(value) ? value
  : typeof value === 'string' && value.trim() !== '' && Number.isFinite(Number(value)) ? Number(value) : null);

/**
 * How long the PIN waits after too many wrong tries → { ms, exact }. `from` is the error of Loop (or only its message).
 *
 * The exact wait comes first, from the data of the error: `retryAfterMs`, `retryAfterSeconds` (or `retryAfter`, in
 * seconds), then a time of day in milliseconds, `retryAt` (or `lockedUntil`). A duration wins over a time of day,
 * because the clock of the browser can be wrong.
 *
 * With only the sentence ("Try again in 2 hours."), the number is rounded UP by Loop: "2 hours" is more than 1 hour
 * and not more than 2. The boxes then wait for the part that is sure (1 hour), and not for the 2 hours, so the page
 * never keeps the person out longer than Loop does. A try that is too early costs nothing (Loop does not count it),
 * and its answer has a smaller unit: hours, then minutes, then seconds. Seconds are exact enough as they are.
 * `exact: false` says that the wait can go on for up to one unit more.
 */
export function pinWaitOf(from, now = Date.now()) {
  const data = from && typeof from === 'object' && from.data && typeof from.data === 'object' ? from.data : {};
  const within = (ms) => Math.max(0, Math.min(WAIT_MAX_MS, ms));
  const ms = numberOf(data.retryAfterMs);
  if (ms !== null && ms >= 0) return { ms: within(ms), exact: true };
  const seconds = numberOf(data.retryAfterSeconds ?? data.retryAfter);
  if (seconds !== null && seconds >= 0) return { ms: within(seconds * 1000), exact: true };
  const at = numberOf(data.retryAt ?? data.lockedUntil);
  if (at !== null && at > 0) return { ms: within(at - now), exact: true };
  const message = typeof from === 'string' ? from : typeof from?.message === 'string' ? from.message : '';
  const [, n = '30', word = 'second'] = /(\d+)\s*(second|minute|hour)/i.exec(message) || [];
  const unit = word.toLowerCase();
  const count = Number(n);
  if (unit === 'second') return { ms: within(count * 1000), exact: true };
  return { ms: within(Math.max(1, count - 1) * WAIT_UNIT_MS[unit]), exact: count <= 1, upTo: within(count * WAIT_UNIT_MS[unit]) };
}

/**
 * Too many wrong PINs: the boxes wait as long as Loop says, and then work again.
 * `box` is the .pb element, `pin` what wirePin() gave, `from` the error of Loop (or its message), `say(text, bad)`
 * shows a line. See pinWaitOf for the wait.
 */
export function holdPin(box, pin, from, say) {
  const wait = pinWaitOf(from);
  const until = Date.now() + wait.ms;
  const shownUntil = Date.now() + (wait.exact ? wait.ms : wait.upTo); // the line never says less than Loop can ask
  pin.wrong();
  pin.lock(true);
  const tick = () => {
    if (!box.isConnected) return;
    if (until - Date.now() > 0) {
      const left = Math.ceil((shownUntil - Date.now()) / 1000);
      say(`Too many wrong tries. Try again in ${left < 120 ? plural(left, 'second') : left < 7200 ? plural(Math.ceil(left / 60), 'minute') : plural(Math.ceil(left / 3600), 'hour')}.`, true);
      setTimeout(tick, 1000);
      return;
    }
    pin.lock(false);
    pin.clear();
    say('Try again.');
    pin.focus();
  };
  tick();
}

/** The person has no PIN yet: choose one, then type it again. → the PIN, or null. */
export async function makePin(host, ui, { text = 'Choose a PIN' } = {}) {
  // A PIN that is off comes back only after a new sign-in (Loop says no to less): Settings asks for it.
  if (ui.auth.vaultPinOff) {
    ui.go('#settings/pin');
    ui.toast('The PIN is off. Choose a new one here.');
    return null;
  }
  let first = '';
  const done = await boxes(host, ui, {
    text,
    sub: 'Four digits. It opens the Vault, and it says yes to Guard.',
    forgot: false,
    onPin: async (value, { again }) => {
      if (!first) { first = value; return again('Type it one more time.'); }
      if (value !== first) { first = ''; return again('The two were not the same. Choose a PIN.'); }
      await ui.send('POST', '/api/auth/vault-pin', { next: value });
      Object.assign(ui.auth, { vaultPinSet: true, vaultPinDigits: PIN_DIGITS, vaultPinOff: false });
      return value;
    },
  });
  return done?.value || null;
}

/** Asks for the PIN and gives it to onPin (which can throw guard_password: the boxes turn red and stay). → { value } or null. */
export const askPin = (host, ui, { text = 'Type your PIN', sub = '', onPin }) => boxes(host, ui, { text, sub, digits: ui.auth.vaultPinDigits, onPin });

/**
 * Runs call(). When Loop wants the PIN for it, opens the boxes in `host` and runs call(pin).
 * A person with no PIN chooses one first. `ask: true` opens the boxes at once (the caller knows that Loop wants it);
 * `known` is the PIN of the open Vault: it goes along, and the person types nothing.
 */
export async function withPin(host, ui, call, { text = 'Type your PIN', sub = '', ask = false, known = '' } = {}) {
  if (ask && ui.auth.vaultPinSet) return askPin(host, ui, { text, sub, onPin: call });
  let problem = null;
  if (!ask) {
    try { return { value: await call(known || undefined) }; } catch (err) { problem = err; }
    if (!asksPin(problem) && !hasNoPin(problem)) throw problem;
  }
  if (problem ? hasNoPin(problem) : !ui.auth.vaultPinSet) {
    const pin = await makePin(host, ui, { text: 'Choose a PIN first' });
    if (!pin) return null;
    return { value: await call(pin) };
  }
  return askPin(host, ui, { text, sub, onPin: call });
}

