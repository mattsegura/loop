// The Vault is open for some minutes after the PIN. The server has no "open": this window keeps the PIN, in the one
// variable below and nowhere else (no storage, no address, no log). It is gone after those minutes without use, on
// "Lock it now", when the person signs out, when the page goes away, and after the computer slept.

const TICK_MS = 5000;
const SLEPT_MS = 90 * 1000; // a hidden tab ticks one time in a minute: a longer gap is a sleep

let pin = '';
let unlockedNoPin = false;
let ui = null;
let account = '';
let usedAt = 0;
let tickAt = 0;
let timer = null;
const watchers = new Set();

/* ---------- how long: Settings, Vault PIN ---------- */

const MINUTES_KEY = 'loop.vaultMinutes'; // in this browser only
export const MINUTES = [[5, '5 minutes'], [15, '15 minutes'], [30, '30 minutes'], [60, '1 hour']];
let chosen = 15;

/** How long the Vault stays open without use, in minutes. */
export function vaultMinutes() {
  try { chosen = Number(localStorage.getItem(MINUTES_KEY)) || chosen; } catch { /* a choice lasts as long as this page */ }
  return MINUTES.some(([n]) => n === chosen) ? chosen : 15;
}
export const minutesText = () => MINUTES.find(([n]) => n === vaultMinutes())[1];
export function setVaultMinutes(value) {
  chosen = Number(value);
  try { localStorage.setItem(MINUTES_KEY, String(chosen)); } catch { /* a choice lasts as long as this page */ }
}
const openMs = () => vaultMinutes() * 60000;

/* ---------- open and locked ---------- */

const accountOf = (auth) => (auth?.signedIn ? [auth.mode, auth.analyticsId, auth.email].join('|') : 'none');
const tell = () => { for (const fn of [...watchers]) fn(); };

/** Is the Vault open now? A Vault that had to lock by now locks here. */
export function isOpen() {
  if (!pin && !unlockedNoPin) return false;
  const now = Date.now();
  const slept = now < tickAt || now - tickAt > SLEPT_MS;
  const over = unlockedNoPin ? !ui?.auth?.vaultPinOff : slept || now - usedAt >= openMs();
  if (over || accountOf(ui?.auth) !== account) { lockVault(); return false; }
  return true;
}

/** The server took this PIN (or the owner has no PIN): the Vault is open. */
export function openVault(pageUi, value = '') {
  const next = value === null || value === undefined ? '' : String(value);
  if (!next && !pageUi?.auth?.vaultPinOff) return;
  pin = next;
  unlockedNoPin = !next;
  ui = pageUi;
  account = accountOf(ui?.auth);
  usedAt = Date.now();
  tickAt = usedAt;
  clearInterval(timer);
  timer = setInterval(() => { if (isOpen()) { tickAt = Date.now(); tell(); } }, TICK_MS);
  ui?.vaultOpen?.(true);
  tell();
}

export function lockVault() {
  if (!pin && !unlockedNoPin) return;
  pin = '';
  unlockedNoPin = false;
  clearInterval(timer);
  ui?.vaultOpen?.(false);
  tell();
}

/** The PIN while the Vault is open, or ''. Never returns a sentinel when unlocked without a PIN. */
export const vaultPin = () => (isOpen() && !unlockedNoPin ? pin : '');
/** The person uses the Vault: its minutes start again. */
export const useVault = () => { if (isOpen()) usedAt = Date.now(); };
export const minutesLeft = () => Math.max(1, Math.ceil((openMs() - (Date.now() - usedAt)) / 60000));
/** fn runs when the Vault opens or locks, and every few seconds while it is open. Gives a function that stops it. */
export const onVault = (fn) => { watchers.add(fn); return () => watchers.delete(fn); };

if (typeof window !== 'undefined') {
  window.addEventListener('pagehide', lockVault);
  document.addEventListener('freeze', lockVault);
  document.addEventListener('visibilitychange', isOpen);
}
