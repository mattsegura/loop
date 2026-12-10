// The field of the skills and of the notes: it finds, and it adds. With a text in it, the field and what it
// found become one box. ↑ and ↓ choose a row of the box, Enter does it, Escape empties the field.
import { askField, h, row } from './kit.js';

/**
 * const ask = makeAsk(root, { placeholder, draw, q })
 *   ask.q         the text in the field
 *   ask.box(list, foot)  the markup. list = rows for row() of kit.js ({ title, … }), and h`…` between them
 *   ask.set(text) puts a text in the field
 * draw() runs at each change; it must paint ask.box(…) into root.
 */
export function makeAsk(root, { placeholder, draw, q = '' }) {
  const ask = { q, at: 0 };
  const input = () => root.querySelector('[data-ask]');

  ask.box = (list = [], foot = '') => {
    const found = list.filter(Boolean);
    const count = found.filter((item) => item.title).length;
    ask.at = Math.max(0, Math.min(ask.at, count - 1));
    let i = -1;
    const rows = found.map((item) => (item.title ? row({ ...item, cls: `${item.cls || ''} ${(i += 1) === ask.at ? 'on' : ''}` }) : item));
    const on = ask.q.trim() !== '';
    return h`<div class="skl-ask ${on ? 'X' : ''}"><div class="${on ? 'XH' : ''}">${askField({ placeholder, value: ask.q })}</div>${on ? h`<div class="XB">${rows}</div>` : ''}${on && foot ? h`<div class="PF">${foot}</div>` : ''}</div>`;
  };
  ask.set = (text) => {
    ask.q = text;
    ask.at = 0;
    if (input()) input().value = text;
    draw();
  };

  root.addEventListener('input', (e) => {
    if (!e.target.matches('[data-ask]')) return;
    ask.q = e.target.value;
    ask.at = 0;
    draw();
  });
  root.addEventListener('keydown', (e) => {
    if (!e.target.matches('[data-ask]') || e.isComposing) return;
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      const rows = root.querySelectorAll('.skl-ask > .XB > .R').length;
      if (!rows) return;
      e.preventDefault();
      ask.at = (ask.at + (e.key === 'ArrowDown' ? 1 : rows - 1)) % rows;
      draw();
      root.querySelector('.skl-ask .R.on')?.scrollIntoView({ block: 'nearest' });
    } else if (e.key === 'Enter') {
      const first = root.querySelector('.skl-ask .R.on');
      const hit = first?.querySelector(':scope > .hit, .B, .lk');
      if (hit) { e.preventDefault(); hit.click(); }
    } else if (e.key === 'Escape' && ask.q) {
      e.preventDefault();
      ask.set('');
    }
  });
  // The mouse chooses a row, too.
  root.addEventListener('mousemove', (e) => {
    const hit = e.target instanceof Element && e.target.closest('.skl-ask > .XB > .R');
    if (!hit || hit.classList.contains('on')) return;
    const rows = [...hit.parentElement.children].filter((el) => el.matches('.R'));
    ask.at = rows.indexOf(hit);
    rows.forEach((el, i) => el.classList.toggle('on', i === ask.at));
  });
  root.addEventListener('click', (e) => {
    if (!(e.target instanceof Element) || !e.target.closest('[data-act="ask-clear"]')) return;
    ask.set('');
    input()?.focus();
  });
  return ask;
}

/** The words of a text, for finding: every word must be in what is looked through. */
export const wordsOf = (text) => String(text || '').toLowerCase().split(/\s+/).filter(Boolean);
export const hasWords = (words, text) => { const low = String(text || '').toLowerCase(); return words.every((w) => low.includes(w)); };
/** A text that is the address of a page. */
export const looksLikeLink = (text) => /^(https?:\/\/\S+|[a-z0-9-]+(\.[a-z0-9-]+)+\/\S*)$/i.test(String(text || '').trim());
