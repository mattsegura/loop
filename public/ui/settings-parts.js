// What the rows of Settings share: an opened row, a line that a person can change, a line that says what happened.
import { attrs, btn, esc, h, icon, kv, raw } from './kit.js';

/** What an opened row holds. wide: from the left edge of the list, for cards. */
export const opened = (body, cls = '') => h`<div class="OP ${cls}">${body}</div>`;

/** The last line of an opened row: a quiet link at the left, a red one at the right. */
export const foot = (left, right = '', { first = false } = {}) => (left || right ? h`<div class="KV set-foot ${first ? 'nb' : ''}">${left}${right}</div>` : '');

/** Makes a part of a list one that can move: paint() knows it by its key. */
export const keyed = (key, html) => raw(String(html).replace(/^\s*<([a-z]+)/, `<$1 data-key="${esc(key)}"`));

/** What happened, or what Loop asks, in an opened row: say({ icon, tone: 'kb', title, text, end }). */
export const say = ({ icon: ic, tone = '', title, text = '', end = '' }) => h`<div class="set-say" role="status"><i class="I ${ic} ${tone}" aria-hidden="true"></i><div class="T wr"><b>${title}</b>${text ? h`<s>${text}</s>` : ''}</div>${end ? h`<span class="BS">${end}</span>` : ''}</div>`;

/**
 * A line that a person can change: its value with a pencil, or, when it is open, a field.
 * editLine({ name: 'name', label: 'Name', value: 'Alex', open: true }) → a form with data-form="name" and the field "value".
 */
export function editLine({ name, label, value, open = false, first = false, type = 'text', max = 80, placeholder = '', auto = 'off', save = 'Save', bad = '', start = value, pencil = `Change: ${label}` }) {
  if (!open) return keyed(`line:${name}`, kv(label, h`<b>${value}</b><button type="button" class="J edit" data-act="edit" data-name="${name}" aria-label="${pencil}"></button>`, { first }));
  return h`<form class="KV set-ed ${first ? 'nb' : ''}" data-form="${name}" data-key="edit:${name}" novalidate><label for="set-${name}">${label}</label><span class="IN ${bad ? 'er' : ''}"><input id="set-${name}" name="value" type="${type}" value="${start}" maxlength="${max}" placeholder="${placeholder}" autocomplete="${auto}" spellcheck="false" data-focus></span>${btn(save, { type: 'submit', size: 'sm' })}<button type="button" class="J close" data-act="edit-close" aria-label="Close"></button>${bad ? h`<p class="er" role="alert">${bad}</p>` : ''}</form>`;
}

/** A choice in a line: the words of the choice, and the list of the computer. The change gives data-change. */
export const pick = (label, name, options, value) => h`<label class="set-pick"><select data-change="${name}" aria-label="${label}">${options.map(([v, text]) => h`<option value="${v}"${attrs({ selected: String(v) === String(value) })}>${text}</option>`)}</select>${icon('down')}</label>`;

/** Words for a wide page, and shorter ones for a phone. */
export const short = (long, brief) => (long === brief ? long : h`<span class="set-l">${long}</span><span class="set-s">${brief}</span>`);

/** An address without its https://, as people say it. */
export const plainUrl = (url) => String(url || '').replace(/^https?:\/\//, '').replace(/\/$/, '');

/** The computer or phone that this page is open on, as Loop calls it. */
export function thisPlace() {
  const ua = navigator.userAgent;
  if (/iPhone|iPad|Android/.test(ua)) return 'This phone';
  return /Macintosh/.test(ua) ? 'This Mac' : /Windows/.test(ua) ? 'This PC' : 'This computer';
}
