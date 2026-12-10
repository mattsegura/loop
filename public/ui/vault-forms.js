// The fields for a secret that a person types or pastes: hidden, with an eye to look at it, and out of the hands of
// password managers (they would keep a copy of it).
import { field, h } from './kit.js';
import { brandOf, digitsOf, looksCard } from './vault-words.js';

export const NO_MANAGER = { '1p-ignore': '', lpignore: 'true', bwignore: '', 'form-type': 'other', 'protonpass-ignore': 'true' };

/** A hidden field with an eye. The page gives the click `peek` to peek(). */
export const secretField = ({ label, name = 'value', placeholder = '', focus = false, mode = '', max = null, error = '', hint = '' }) => field({
  label, name, type: 'password', placeholder, mode, max, error, hint,
  data: { ...NO_MANAGER, ...(focus ? { focus: '' } : {}) },
  end: h`<button type="button" class="J eye" data-act="peek" aria-label="Show what you typed"></button>`,
});

/** The eye: the field shows what is in it, or hides it again. */
export function peek(hit) {
  const input = hit.closest('.IN').querySelector('input');
  const show = input.type === 'password';
  input.type = show ? 'text' : 'password';
  hit.classList.toggle('eye', !show);
  hit.classList.toggle('eyeoff', show);
  hit.setAttribute('aria-label', show ? 'Hide what you typed' : 'Show what you typed');
  input.focus({ preventScroll: true });
}

/** The key of a site for one-time codes: Loop makes the codes from it. */
export const codeField = ({ placeholder = 'The key that the site shows for an app with codes', hint = '' } = {}) => field({ label: 'One-time code', name: 'otp', type: 'password', placeholder, hint, data: NO_MANAGER });

export const cardFields = ({ focus = true } = {}) => h`${secretField({ label: 'Number', name: 'number', placeholder: '0000 0000 0000 0000', mode: 'numeric', focus })}<div class="GR c3 m3 vt-g">${field({ label: 'Ends', name: 'ends', placeholder: 'MM/YY', mode: 'numeric', max: 7, data: NO_MANAGER })}${secretField({ label: 'Code', name: 'cvv', placeholder: '123', mode: 'numeric', max: 4 })}${field({ label: 'ZIP', name: 'zip', placeholder: 'Optional', max: 12, data: NO_MANAGER })}</div>`;

/** What the fields of a card hold → { value, description }. Throws a sentence when something is wrong. */
export function cardFrom(form) {
  const number = digitsOf(form.number);
  if (!looksCard(number)) throw new Error('This is not the number of a card. Look at it again.');
  const ends = /^\s*(0?[1-9]|1[0-2])\s*[/. -]\s*(?:20)?(\d{2})\s*$/.exec(form.ends || '') || /^(0[1-9]|1[0-2])(\d{2})$/.exec(digitsOf(form.ends));
  if (!ends) throw new Error('Type when the card ends: the month, then the year (08/28).');
  const cvv = digitsOf(form.cvv);
  if (!/^\d{3,4}$/.test(cvv)) throw new Error('The code of the card has 3 digits (4 on an Amex).');
  const last = number.slice(-4);
  return {
    value: JSON.stringify({ number, expiryMonth: ends[1].padStart(2, '0'), expiryYear: ends[2], cvv, billingZip: String(form.zip || '').trim(), lastFour: last }),
    description: `${brandOf(number)} ${last}`,
  };
}

/** A card of the Vault, read: { number, ends, cvv, zip } or null. */
export function readCard(value) {
  try {
    const c = JSON.parse(value);
    if (!c || typeof c !== 'object' || !c.number) return null;
    const number = digitsOf(c.number);
    const groups = number.length === 15 ? [number.slice(0, 4), number.slice(4, 10), number.slice(10)] : number.match(/.{1,4}/g);
    return { number, said: groups.join(' '), ends: [c.expiryMonth, c.expiryYear].filter(Boolean).join('/'), cvv: String(c.cvv || ''), zip: String(c.billingZip || '') };
  } catch { return null; }
}

/** The values of the fields inside an element: { name: value }. */
export const valuesIn = (root) => Object.fromEntries([...root.querySelectorAll('input[name], textarea[name]')].map((i) => [i.name, i.value]));
