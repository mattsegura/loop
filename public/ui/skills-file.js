// The text of a SKILL.md: its head (the lines between the two ---), its Markdown made safe for the page, and two
// texts side by side. A skill can come from a stranger: no HTML of it runs, nothing in it loads by itself.
import { renderSkillMarkdown } from '../skill-markdown.js';
import { PRIVATE, h, plural, raw } from './kit.js';
import { niceName } from './skills-text.js';

/* ---------- the head ---------- */

// The same head that the server reads (lib/skills.mjs): the first ---, its lines, the second ---.
const HEAD = /^(﻿?\s*---[ \t]*\r?\n)(?:([\s\S]*?)\r?\n)??(---[ \t]*(?:\r?\n|$))/;
const isKey = (line, key) => new RegExp(`^${key}[ \\t]*:`).test(line);
const isMore = (line) => /^[ \t]|^$/.test(line); // a line that goes on with the value above it

/** The text without its head: what the agent does. */
export const bodyOf = (text) => String(text ?? '').replace(HEAD, '').replace(/^(?:[ \t]*\r?\n)+/, '');
export const hasHead = (text) => HEAD.test(String(text ?? ''));

function value(lines, key) {
  const at = lines.findIndex((line) => isKey(line, key));
  if (at < 0) return '';
  const first = lines[at].slice(lines[at].indexOf(':') + 1).trim();
  const rest = [];
  for (let i = at + 1; i < lines.length && isMore(lines[i]); i += 1) rest.push(lines[i].trim());
  if (/^[>|][+-]?\d*$/.test(first)) return rest.join(' ').trim();
  const all = [first, ...rest].join(' ').trim();
  if (/^".*"$/.test(all)) { try { return String(JSON.parse(all)); } catch { return all.slice(1, -1); } }
  if (/^'.*'$/.test(all)) return all.slice(1, -1).replace(/''/g, "'");
  return all.replace(/(^|\s)#.*$/, '').trim();
}

/** The name and the description in the head of a file that is not in Loop yet. */
export function headOf(text) {
  const lines = (HEAD.exec(String(text ?? ''))?.[2] || '').split(/\r?\n/);
  return { name: value(lines, 'name'), description: value(lines, 'description') };
}

/** The same text with another name or description in its head, and nothing else changed: setHead(text, { name }). */
export function setHead(text, values) {
  const all = String(text ?? '');
  const got = HEAD.exec(all);
  if (!got) return all;
  const eol = got[1].includes('\r\n') ? '\r\n' : '\n';
  const lines = got[2] === undefined ? [] : got[2].split(/\r?\n/);
  for (const [key, text2] of Object.entries(values)) {
    const line = `${key}: ${JSON.stringify(text2)}`;
    const at = lines.findIndex((l) => isKey(l, key));
    if (at < 0) { lines.push(line); continue; }
    let end = at + 1;
    while (end < lines.length && isMore(lines[end])) end += 1;
    lines.splice(at, end - at, line);
  }
  return `${got[1]}${lines.join(eol)}${eol}${got[3]}${all.slice(got[0].length)}`;
}

/** The same head with another text under it. */
export function setBody(text, body) {
  const all = String(text ?? '');
  const head = HEAD.exec(all)?.[0] || '';
  const gap = /^(?:[ \t]*\r?\n)*/.exec(all.slice(head.length))[0];
  return `${head}${head && !head.endsWith('\n') ? '\n' : ''}${gap}${body.trimEnd()}\n`;
}

const wordsOf = (text) => String(text || '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
/** A text that starts with the name of the skill as its title: { title: '# Lead follow-up', rest }. The page shows that name already. */
export function splitTitle(body, name) {
  const got = /^#[ \t]+(.+?)[ \t#]*(?:\r?\n|$)/.exec(body);
  return got && wordsOf(got[1]) === wordsOf(name) ? { title: got[0].trim(), rest: body.slice(got[0].length).replace(/^(?:[ \t]*\r?\n)+/, '') } : { title: '', rest: body };
}

/* ---------- the Markdown ---------- */

const KEEP = new Set(['P', 'UL', 'OL', 'LI', 'BLOCKQUOTE', 'PRE', 'CODE', 'STRONG', 'EM', 'S', 'TABLE', 'THEAD', 'TBODY', 'TR', 'TH', 'TD', 'HR', 'BR']);
const HEADS = { H1: 'h3', H2: 'h3', H3: 'h4', H4: 'h4', H5: 'h5', H6: 'h5' }; // the title of the page is h1, its sections are h2

function become(el, made) { made.append(...el.childNodes); el.replaceWith(made); }

/** The text of a skill as a page part: skillText(content, { title, files }). A link to a file of the skill gives data-act="file". */
export function skillText(content, { title = '', files = [] } = {}) {
  const t = document.createElement('template');
  t.innerHTML = renderSkillMarkdown(`\n${splitTitle(bodyOf(content), title).rest}`); // a template runs nothing and loads nothing
  for (const el of [...t.content.querySelectorAll('*')]) {
    if (HEADS[el.tagName]) { become(el, document.createElement(HEADS[el.tagName])); continue; }
    if (el.tagName === 'A') {
      const to = el.getAttribute('href') || '';
      const file = files.find((f) => f === to.replace(/^\.\//, ''));
      const made = document.createElement(file ? 'button' : /^https:\/\//i.test(to) ? 'a' : 'span');
      if (file) { made.type = 'button'; made.className = 'lk'; made.dataset.act = 'file'; made.dataset.path = file; }
      else if (made.tagName === 'A') { made.href = to; made.target = '_blank'; made.rel = 'noopener noreferrer'; made.className = 'lk'; }
      if (el.previousSibling?.nodeType === 3) el.previousSibling.nodeValue = el.previousSibling.nodeValue.replace(/!$/, ''); // a picture does not load: its name is a link
      become(el, made);
      continue;
    }
    if (!KEEP.has(el.tagName)) { el.replaceWith(...el.childNodes); continue; }
    for (const { name } of [...el.attributes]) if (name !== 'start') el.removeAttribute(name);
  }
  return raw(t.innerHTML);
}

/* ---------- the other files of a skill ---------- */

/** A file that can run on a computer. */
export const isScript = (path) => /\.(sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl|php|ps1|bat|cmd|command|applescript)$/i.test(path);
/** A file, open in place. `head`: its name, for a file that is not open under a row with its name; `end` stands at its right. */
export const fileView = (path, text, { head = false, end = '' } = {}) => h`<div class="P">${head ? h`<div class="PH"><div class="T"><b>${path}</b><s>${plural(text.trimEnd().split('\n').length, 'line')}</s></div>${end}</div>` : ''}<div class="skl-file ${PRIVATE}">${/\.(md|markdown)$/i.test(path) ? h`<div class="skl-md">${skillText(text)}</div>` : h`<pre class="mo">${text}</pre>`}</div></div>`;

/* ---------- two texts side by side ---------- */

/** The text of a saved skill (or of a version of it) in lines that a person can compare. */
export const plainOf = ({ name = '', description = '', content = '' }) => `${niceName(name)}\n${description}\n\n${bodyOf(content)}`;

/** The lines of two texts: [{ sign: '' (in both) | '−' (only in the old one) | '+' (only in the new one), text }]. */
export function compare(was, now) {
  const a = String(was).trimEnd().split(/\r?\n/);
  const b = String(now).trimEnd().split(/\r?\n/);
  let top = 0;
  while (top < a.length && top < b.length && a[top] === b[top]) top += 1;
  let end = 0;
  while (end < a.length - top && end < b.length - top && a[a.length - 1 - end] === b[b.length - 1 - end]) end += 1;
  const x = a.slice(top, a.length - end);
  const y = b.slice(top, b.length - end);
  const both = (lines) => lines.map((text) => ({ sign: '', text }));
  const middle = [];
  if (x.length * y.length > 4000000) { // two long texts with nothing alike
    middle.push(...x.map((text) => ({ sign: '−', text })), ...y.map((text) => ({ sign: '+', text })));
  } else { // the longest list of lines that both have
    const w = y.length + 1;
    const t = new Uint32Array((x.length + 1) * w);
    for (let i = x.length - 1; i >= 0; i -= 1) for (let j = y.length - 1; j >= 0; j -= 1) t[i * w + j] = x[i] === y[j] ? t[(i + 1) * w + j + 1] + 1 : Math.max(t[(i + 1) * w + j], t[i * w + j + 1]);
    let i = 0;
    let j = 0;
    while (i < x.length || j < y.length) {
      if (i < x.length && j < y.length && x[i] === y[j]) { middle.push({ sign: '', text: x[i] }); i += 1; j += 1; }
      else if (j >= y.length || (i < x.length && t[(i + 1) * w + j] >= t[i * w + j + 1])) { middle.push({ sign: '−', text: x[i] }); i += 1; }
      else { middle.push({ sign: '+', text: y[j] }); j += 1; }
    }
  }
  return [...both(a.slice(0, top)), ...middle, ...both(a.slice(a.length - end))];
}

/** How many places are different, and how many lines came and went (empty lines do not count). */
export function changesIn(lines) {
  const real = lines.filter((l) => l.text.trim());
  return {
    added: real.filter((l) => l.sign === '+').length,
    removed: real.filter((l) => l.sign === '−').length,
    places: real.filter((l, i) => l.sign && !real[i - 1]?.sign).length,
  };
}

/** The lines that are different, each with the line before it: the look of H5. */
export function compareView(lines) {
  const real = lines.filter((l) => l.text.trim());
  const show = real.map((l, i) => ({ ...l, gap: false, on: Boolean(l.sign || real[i + 1]?.sign) }));
  return h`<div class="skl-df ${PRIVATE}">${show.map((l, i) => (l.on
    ? h`<div class="${l.sign === '+' ? 'pl' : l.sign ? 'mi' : ''}">${l.sign ? h`<i aria-hidden="true">${l.sign}</i><span class="sr-only">${l.sign === '+' ? 'New:' : 'Old:'} </span>` : ''}${l.text.replace(/^#+\s+/, '')}</div>${!show[i + 1]?.on && show.slice(i + 1).some((n) => n.on) ? h`<div class="gap" aria-hidden="true">…</div>` : ''}`
    : ''))}</div>`;
}
