// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// A small reader and editor for the `mcp_servers` part of a YAML config. Hermes keeps its MCP servers in
// `~/.hermes/config.yaml` (docs/arch-v2/PLAN.md 2.6d). Loop reads only that part, and it changes only the lines of
// the servers that it adds or removes: each other line stays as it is, with its comments.
//
// The reader follows PyYAML (YAML 1.1), as Hermes reads the file: yes, no, on and off are booleans, 0755 is an
// octal number and 1:30 is 90. A date (2024-01-01) stays text. Each error is a YamlLiteError of one kind:
// - `invalid`: YAML does not allow it, so Hermes cannot read the file either.
// - `unsupported`: good YAML that Loop does not read (a tag, a block scalar, a list in a list on one line). An edit
//   keeps such a value as it is, because the lines of a value do not move.
// - `refused`: Loop does not edit around it (the servers in one flow map, a quoted value on more than one line, an
//   anchor or an alias: a server that Loop removes can have the anchor of an alias in another server).
// The reader stops at each kind. An edit stops at `invalid` and `refused`, and then Loop changes nothing.

export class YamlLiteError extends Error {
  constructor(message, kind = 'invalid') {
    super(message);
    this.name = 'YamlLiteError';
    /** `invalid`, `unsupported` or `refused`. */
    this.kind = kind;
  }
}

function fail(message) {
  throw new YamlLiteError(message, 'invalid');
}

function unsupported(message) {
  throw new YamlLiteError(message, 'unsupported');
}

function refuse(message) {
  throw new YamlLiteError(message, 'refused');
}

/** Runs `read`, and puts the line number in front of an error that has none. */
function at(n, read) {
  try {
    return read();
  } catch (err) {
    if (err instanceof YamlLiteError && !/^Line \d+/.test(err.message)) err.message = `Line ${n + 1}: ${err.message}`;
    throw err;
  }
}

/** The settings of a Hermes server that the user tunes. A new Loop key keeps them; Loop sets the others. */
export const HERMES_KEPT_SETTINGS = Object.freeze([
  'timeout', 'connect_timeout', 'keepalive_interval', 'lazy', 'sampling', 'tools', 'tool_costs', 'spend_limit',
  'supports_parallel_tool_calls', 'elicitation', 'description', 'lifecycle',
]);

const isMap = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
// As JSON.parse does: a key "__proto__" is a key of the map, not its prototype.
const setOwn = (obj, key, value) => Object.defineProperty(obj, key, { value, enumerable: true, writable: true, configurable: true });

/* ---------------- Lines ---------------- */

function splitText(rawText) {
  const text = String(rawText ?? '');
  const bom = text.startsWith('\uFEFF') ? '\uFEFF' : '';
  const body = bom ? text.slice(1) : text;
  const eol = body.includes('\r\n') ? '\r\n' : '\n';
  const lines = body.split(/\r?\n/);
  if (lines.length && lines[lines.length - 1] === '') lines.pop();
  return { bom, eol, lines, finalEol: body === '' || body.endsWith('\n') };
}

/** The lines as text, with a new line at the end (see `checkEnd`). */
function joinText({ bom, eol }, lines) {
  return bom + lines.join(eol) + (lines.length ? eol : '');
}

const indentOf = (raw) => /^[ \t]*/.exec(raw)[0];
/** "-" and then a space, a tab or the end: a list item. */
const isSeqItem = (text) => /^-(?:[ \t]|$)/.test(text);
/** "?" and then a space, a tab or the end: a complex key. */
const isComplexKey = (text) => /^\?(?:[ \t]|$)/.test(text);

// PyYAML refuses a control character. It reads CR, U+0085, U+2028 and U+2029 as the end of a line, and Loop does not.
const CONTROL_CHAR = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x84\x86-\x9F\uFFFE\uFFFF]/;
const OTHER_BREAK = /[\r\x85\u2028\u2029]/;

function checkChars(line, n) {
  if (CONTROL_CHAR.test(line)) fail(`Line ${n + 1} has a control character.`);
  if (OTHER_BREAK.test(line)) refuse(`Line ${n + 1} has a line break that is not a new line (CR, U+0085, U+2028 or U+2029).`);
}

/**
 * Where the comment of a line starts (the length of the line when it has none), and whether the line has a tab
 * outside quotes before that. A "#" in quotes, or with no space before it, does not start a comment.
 */
function scanLine(line) {
  let quote = '';
  let tab = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote === '"') {
      if (ch === '\\') i += 1;
      else if (ch === '"') quote = '';
    } else if (quote === "'") {
      if (ch === "'") {
        if (line[i + 1] === "'") i += 1;
        else quote = '';
      }
    } else if (ch === '"' || ch === "'") {
      // A quote opens a quoted value only where a value or a key starts.
      const before = line.slice(0, i).trimEnd();
      if (before === '' || /(^|\s)-$/.test(before) || /[:[{,]$/.test(before)) quote = ch;
    } else if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]))) {
      return { cut: i, tab };
    } else if (ch === '\t') {
      tab = true;
    }
  }
  return { cut: line.length, tab };
}

/** The line without its comment. */
const stripComment = (line) => line.slice(0, scanLine(line).cut).trimEnd();

function trailingComment(line) {
  return line.slice(stripComment(line).length).trim();
}

/**
 * The lines from `from` to `to` that have content, for the parser: the indent, the text without the comment, the
 * number, and what is between the line and the line with content before it (empty lines, a comment line, a tab).
 */
function contentLines(lines, from, to) {
  const out = [];
  let blank = 0;
  let commentBefore = false;
  let tabBefore = null;
  for (let n = from; n < to; n += 1) {
    const raw = lines[n];
    const lead = indentOf(raw);
    const full = raw.slice(lead.length);
    const scan = scanLine(full);
    const text = full.slice(0, scan.cut).trimEnd();
    if (!text) {
      if (full.trim()) commentBefore = true;
      else blank += 1;
      // PyYAML refuses a tab in an empty line and in the indent of a comment line.
      if (tabBefore == null && lead.includes('\t')) tabBefore = n;
      continue;
    }
    out.push({ indent: lead.length, text, n, lead, full, tab: scan.tab, comment: scan.cut < full.length, blank, commentBefore, tabBefore });
    blank = 0;
    commentBefore = false;
    tabBefore = null;
  }
  return out;
}

/** PyYAML refuses a tab in a line that it reads as YAML, outside quotes and comments. */
function checkTabs(t) {
  if (t.tabBefore != null) fail(`Line ${t.tabBefore + 1} has a tab in its indent.`);
  if (t.lead.includes('\t')) fail(`Line ${t.n + 1} uses a tab to indent.`);
  if (t.tab) fail(`Line ${t.n + 1} has a tab outside quotes. YAML does not allow it there.`);
}

/* ---------------- Values ---------------- */

const ESCAPES = Object.freeze({
  0: '\0', a: '\x07', b: '\b', t: '\t', '\t': '\t', n: '\n', v: '\v', f: '\f', r: '\r', e: '\x1b', ' ': ' ',
  '"': '"', '/': '/', '\\': '\\', N: '\x85', _: '\xa0', L: '\u2028', P: '\u2029',
});

const MULTI_LINE_QUOTED = 'Loop does not read a quoted value, or a value in [ ] or { }, on more than one line.';

function readQuoted(text, pos) {
  const q = text[pos];
  let out = '';
  for (let i = pos + 1; i < text.length; i += 1) {
    const ch = text[i];
    if (q === "'") {
      if (ch !== "'") out += ch;
      else if (text[i + 1] === "'") {
        out += "'";
        i += 1;
      } else return { value: out, end: i + 1 };
    } else if (ch === '"') {
      return { value: out, end: i + 1 };
    } else if (ch === '\\') {
      const e = text[i + 1];
      // A backslash at the end of the line goes on to the next line.
      if (e === undefined) break;
      if (Object.hasOwn(ESCAPES, e)) {
        out += ESCAPES[e];
        i += 1;
        continue;
      }
      const len = e === 'x' ? 2 : e === 'u' ? 4 : e === 'U' ? 8 : 0;
      const hex = text.slice(i + 2, i + 2 + len);
      if (!len || hex.length !== len || !/^[0-9a-fA-F]+$/.test(hex)) fail('A quoted value has an escape that YAML does not know.');
      const code = Number.parseInt(hex, 16);
      if (code > 0x10ffff) fail('A quoted value has an escape that YAML does not know.');
      out += String.fromCodePoint(code);
      i += 1 + len;
    } else {
      out += ch;
    }
  }
  return refuse(`A quoted value has no end on its line. ${MULTI_LINE_QUOTED}`);
}

// The types that PyYAML gives a value without quotes.
const NULL_RE = /^(?:~|null|Null|NULL|)$/;
const TRUE_RE = /^(?:yes|Yes|YES|true|True|TRUE|on|On|ON)$/;
const FALSE_RE = /^(?:no|No|NO|false|False|FALSE|off|Off|OFF)$/;
const FLOAT_RE = /^(?:[-+]?[0-9][0-9_]*\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$/;
const INT_RE = /^(?:[-+]?0b[0-1_]+|[-+]?0[0-7_]+|[-+]?(?:0|[1-9][0-9_]*)|[-+]?0x[0-9a-fA-F_]+|[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+)$/;

const sixty = (parts) => parts.reduce((sum, part) => sum * 60 + part, 0);

function resolvePlain(s) {
  if (NULL_RE.test(s)) return null;
  if (TRUE_RE.test(s)) return true;
  if (FALSE_RE.test(s)) return false;
  if (s === '=' || s === '<<') fail(`YAML does not read "${s}" as a value. Put it in quotes.`);
  if (FLOAT_RE.test(s)) {
    const v = s.replace(/_/g, '').toLowerCase();
    const sign = v.startsWith('-') ? -1 : 1;
    const body = v.replace(/^[-+]/, '');
    if (body === '.inf') return sign * Infinity;
    if (body === '.nan') return NaN;
    return sign * (body.includes(':') ? sixty(body.split(':').map(Number)) : Number(body));
  }
  if (INT_RE.test(s)) {
    const v = s.replace(/_/g, '');
    const sign = v.startsWith('-') ? -1 : 1;
    const body = v.replace(/^[-+]/, '');
    if (body === '0') return 0;
    const digits = (text, radix) => {
      if (!text) fail(`"${s}" is not a number. Put it in quotes.`);
      return sign * Number.parseInt(text, radix);
    };
    if (body.startsWith('0b')) return digits(body.slice(2), 2);
    if (body.startsWith('0x')) return digits(body.slice(2), 16);
    if (body.startsWith('0')) return digits(body, 8);
    if (body.includes(':')) return sign * sixty(body.split(':').map((part) => Number.parseInt(part, 10)));
    return digits(body, 10);
  }
  return s;
}

/** A key without quotes must be text, as PyYAML reads it: "on" is true there, and "1" is a number. */
function checkPlainKey(key) {
  if (key === '<<') refuse('Loop does not read merge keys (<<).');
  if (typeof resolvePlain(key) !== 'string') unsupported(`Loop reads only keys that YAML reads as text. Put the key "${key}" in quotes.`);
}

const isEndOrSpace = (ch) => ch === undefined || ch === ' ' || ch === '\t';

const skipSpaces = (text, pos) => {
  while (pos < text.length && (text[pos] === ' ' || text[pos] === '\t')) pos += 1;
  return pos;
};

/** A value that starts with "|" or ">". */
function blockScalar(header) {
  if (/^[|>][-+0-9]*\+/.test(header)) refuse('Loop does not edit next to a block scalar that keeps its blank lines (|+ or >+).');
  unsupported('Loop does not read block scalars (| or >) in mcp_servers.');
}

/** A value that starts with "&", "*" or "!". */
function anchorOrTag(ch) {
  if (ch === '!') unsupported('Loop does not read tags (!) in mcp_servers.');
  refuse('Loop does not read anchors or aliases (& or *) in mcp_servers.');
}

/**
 * Where PyYAML does not start a value without quotes. `item`: the value of a list item, where "- -" (a list in a
 * list) and "- ? x" (a complex key) are good YAML that Loop does not read.
 */
function checkPlainStart(text, pos, inFlow, item) {
  const ch = text[pos];
  if (ch === undefined) return;
  if ((ch === '-' || ch === '?' || ch === ':') && isEndOrSpace(text[pos + 1])) {
    if (item && !inFlow && ch === '-') unsupported('Loop does not read a list in a list on one line.');
    if (item && !inFlow && ch === '?') refuse('Loop does not read complex keys (?).');
    fail(`A value cannot start with "${ch}" and a space. Put it in quotes.`);
  }
  if (inFlow && ch === '?') refuse('Loop does not read complex keys (?).');
  if (inFlow && ch === ':') fail('A value in [ ] or { } cannot start with ":". Put it in quotes.');
  if (",[]{}#&*!|>'\"%@`".includes(ch)) fail(`A value cannot start with "${ch}". Put it in quotes.`);
}

/** The text of a value without quotes from `pos`, as PyYAML reads it: where it stops, and why it must stop there. */
function readPlain(text, pos, inFlow) {
  let end = pos;
  for (; end < text.length; end += 1) {
    const ch = text[end];
    if (ch === ':' && (isEndOrSpace(text[end + 1]) || (inFlow && ',[]{}'.includes(text[end + 1])))) break;
    if (inFlow && ',?[]{}'.includes(ch)) break;
  }
  if (!inFlow && end < text.length) fail('A value cannot have ":" and a space in it, or ":" at its end. Put it in quotes.');
  if (inFlow && text[end] === '?') fail('A value in [ ] or { } cannot have "?" in it. Put it in quotes.');
  return { text: text.slice(pos, end).trimEnd(), pos: end };
}

function readValue(text, pos, inFlow, item = false) {
  pos = skipSpaces(text, pos);
  const ch = text[pos];
  if (ch === '"' || ch === "'") {
    const quoted = readQuoted(text, pos);
    return { value: quoted.value, pos: quoted.end };
  }
  if (ch === '[') return readFlowList(text, pos);
  if (ch === '{') return readFlowMap(text, pos);
  if (ch === '&' || ch === '*' || ch === '!') anchorOrTag(ch);
  if (!inFlow && (ch === '|' || ch === '>')) blockScalar(text.slice(pos));
  checkPlainStart(text, pos, inFlow, item);
  const plain = readPlain(text, pos, inFlow);
  return { value: resolvePlain(plain.text), pos: plain.pos };
}

function readFlowList(text, pos) {
  const out = [];
  pos += 1;
  for (;;) {
    pos = skipSpaces(text, pos);
    if (text[pos] === ']') return { value: out, pos: pos + 1 };
    if (pos >= text.length) refuse(`A list in [ ] has no end on its line. ${MULTI_LINE_QUOTED}`);
    const item = readValue(text, pos, true);
    out.push(item.value);
    pos = skipSpaces(text, item.pos);
    if (text[pos] === ',') pos += 1;
    else if (text[pos] === ':') unsupported('Loop does not read "key: value" in [ ] without { }.');
    else if (pos >= text.length) refuse(`A list in [ ] has no end on its line. ${MULTI_LINE_QUOTED}`);
    else if (text[pos] !== ']') fail('A list in [ ] is not good YAML.');
  }
}

function readFlowMap(text, pos) {
  const out = {};
  pos += 1;
  for (;;) {
    pos = skipSpaces(text, pos);
    if (text[pos] === '}') return { value: out, pos: pos + 1 };
    if (pos >= text.length) refuse(`A map in { } has no end on its line. ${MULTI_LINE_QUOTED}`);
    let key;
    if (text[pos] === '"' || text[pos] === "'") {
      const quoted = readQuoted(text, pos);
      key = quoted.value;
      pos = quoted.end;
    } else {
      checkPlainStart(text, pos, true, false);
      const plain = readPlain(text, pos, true);
      key = plain.text;
      pos = plain.pos;
      checkPlainKey(key);
    }
    if (Object.hasOwn(out, key)) unsupported(`The key "${key}" is there twice in { }.`);
    pos = skipSpaces(text, pos);
    let value = null;
    if (text[pos] === ':') {
      pos = skipSpaces(text, pos + 1);
      // "{a: , b: 1}": an empty value is null.
      if (pos < text.length && text[pos] !== ',' && text[pos] !== '}') {
        const read = readValue(text, pos, true);
        value = read.value;
        pos = skipSpaces(text, read.pos);
      }
    }
    setOwn(out, key, value);
    if (text[pos] === ',') pos += 1;
    else if (pos >= text.length) refuse(`A map in { } has no end on its line. ${MULTI_LINE_QUOTED}`);
    else if (text[pos] !== '}') fail('A map in { } is not good YAML.');
  }
}

function parseInline(text, item = false) {
  const read = readValue(text, 0, false, item);
  if (text.slice(read.pos).trim()) fail('A value has more text after its end.');
  return read.value;
}

/** "key: rest" gives { key, rest, quoted }. Another line gives null. */
function splitKey(text) {
  if (text[0] === '"' || text[0] === "'") {
    const quoted = readQuoted(text, 0);
    const m = /^\s*:(?:\s+(.*)|)$/.exec(text.slice(quoted.end));
    return m ? { key: quoted.value, rest: (m[1] || '').trim(), quoted: true } : null;
  }
  if (/^[[\]{},#&*!|>%@`]/.test(text) || /^[-?:](?:[ \t]|$)/.test(text)) return null;
  const m = /^(.*?)\s*:(?:\s+(.*)|)$/.exec(text);
  return m && m[1] ? { key: m[1], rest: (m[2] || '').trim(), quoted: false } : null;
}

/* ---------------- Blocks ---------------- */

/**
 * Runs `read` for a value. In a lenient read (the check before an edit), a value of good YAML that Loop does not
 * read is left out with its deeper lines, and the read goes on.
 */
function leniently(tokens, state, indent, read) {
  try {
    return read();
  } catch (err) {
    if (!state.lenient || !(err instanceof YamlLiteError) || err.kind !== 'unsupported') throw err;
    while (state.i < tokens.length && tokens[state.i].indent > indent) state.i += 1;
    return undefined;
  }
}

/** A check of a key line that a lenient read does not stop at. */
function soft(state, check) {
  try {
    check();
  } catch (err) {
    if (!state.lenient || !(err instanceof YamlLiteError) || err.kind !== 'unsupported') throw err;
  }
}

function parseBlockNode(tokens, state, indent) {
  return isSeqItem(tokens[state.i].text) ? parseBlockList(tokens, state, indent) : parseBlockMap(tokens, state, indent);
}

/** The value whose text on the line of `keyToken` is `rest`, with its deeper lines when it has more. */
function inlineOrMore(tokens, state, indent, rest, keyToken, item) {
  const n = keyToken.n;
  // The clear reason first: a block scalar or an anchor has its value on the next lines.
  if (/^[|>]/.test(rest)) at(n, () => blockScalar(rest));
  if (/^[&*!]/.test(rest)) at(n, () => anchorOrTag(rest[0]));
  const next = tokens[state.i];
  if (!next || next.indent <= indent) return at(n, () => parseInline(rest, item));
  if (/^["'[{]/.test(rest)) refuse(`Line ${next.n + 1}: ${MULTI_LINE_QUOTED}`);
  return at(n, () => plainLines(tokens, state, indent, rest, keyToken, item));
}

/**
 * A value without quotes that goes on over deeper lines, as PyYAML reads it: one space between two lines, a new line
 * for each empty line between them, and the end of the value at a comment.
 */
function plainLines(tokens, state, indent, rest, keyToken, item) {
  checkPlainStart(rest, 0, false, item);
  let text = readPlain(rest, 0, false).text;
  let ended = keyToken.comment;
  while (state.i < tokens.length && tokens[state.i].indent > indent) {
    const t = tokens[state.i];
    if (ended || t.commentBefore) fail(`Line ${t.n + 1}: YAML ends a value at a comment, so this line cannot go on with it.`);
    if (t.tabBefore != null) fail(`Line ${t.tabBefore + 1} has a tab in its indent.`);
    if (t.lead.includes('\t')) fail(`Line ${t.n + 1} uses a tab to indent.`);
    // In this text a quote is only a character, so each "#" after a space starts a comment.
    const m = /(^|[ \t])#/.exec(t.full);
    const head = m ? t.full.slice(0, m.index + m[1].length) : t.full;
    if (head.includes('\t')) fail(`Line ${t.n + 1} has a tab outside quotes. YAML does not allow it there.`);
    text += (t.blank ? '\n'.repeat(t.blank) : ' ') + at(t.n, () => readPlain(head.trimEnd(), 0, false).text);
    ended = Boolean(m);
    state.i += 1;
  }
  return resolvePlain(text);
}

function parseValueAfterKey(tokens, state, indent, rest, keyToken) {
  if (rest !== '') return inlineOrMore(tokens, state, indent, rest, keyToken, false);
  const next = tokens[state.i];
  if (next && next.indent > indent) return parseBlockNode(tokens, state, next.indent);
  if (next && next.indent === indent && isSeqItem(next.text)) return parseBlockList(tokens, state, indent);
  return null;
}

function parseBlockMap(tokens, state, indent) {
  const out = {};
  while (state.i < tokens.length) {
    const t = tokens[state.i];
    if (t.indent < indent || (t.indent === indent && isSeqItem(t.text))) break;
    if (t.indent > indent) fail(`Line ${t.n + 1} has an indent that Loop does not expect.`);
    checkTabs(t);
    if (isComplexKey(t.text)) refuse(`Line ${t.n + 1}: Loop does not read complex keys (?).`);
    const kv = at(t.n, () => splitKey(t.text));
    if (!kv) fail(`Line ${t.n + 1} is not "key: value".`);
    if (!kv.quoted) soft(state, () => at(t.n, () => checkPlainKey(kv.key)));
    const twice = Object.hasOwn(out, kv.key);
    if (twice) soft(state, () => unsupported(`The key "${kv.key}" is there twice (line ${t.n + 1}).`));
    state.i += 1;
    const value = leniently(tokens, state, indent, () => parseValueAfterKey(tokens, state, indent, kv.rest, t));
    if (!twice) setOwn(out, kv.key, value);
  }
  return out;
}

function parseBlockList(tokens, state, indent) {
  const out = [];
  while (state.i < tokens.length) {
    const t = tokens[state.i];
    if (t.indent !== indent || !isSeqItem(t.text)) break;
    checkTabs(t);
    const item = t.text.slice(1).trimStart();
    out.push(leniently(tokens, state, indent, () => {
      if (item === '') {
        state.i += 1;
        const next = tokens[state.i];
        return next && next.indent > indent ? parseBlockNode(tokens, state, next.indent) : null;
      }
      if (!isSeqItem(item) && !isComplexKey(item) && at(t.n, () => splitKey(item))) {
        // "- key: value": a map whose keys start at the column of "key".
        const column = indent + (t.text.length - item.length);
        tokens[state.i] = { ...t, indent: column, text: item, lead: '', tab: false, tabBefore: null };
        return parseBlockMap(tokens, state, column);
      }
      state.i += 1;
      return inlineOrMore(tokens, state, indent, item, t, true);
    }));
  }
  return out;
}

function parseLines(lines, from, to, { lenient = false } = {}) {
  const tokens = contentLines(lines, from, to);
  if (!tokens.length) return null;
  const state = { i: 0, lenient };
  const value = parseBlockNode(tokens, state, tokens[0].indent);
  if (state.i < tokens.length) fail(`Line ${tokens[state.i].n + 1} has an indent that Loop does not expect.`);
  return value;
}

/* ---------------- The part of a key ---------------- */

/**
 * The top-level line of `key`, the line after its part and its value on the same line. The blank lines and the
 * comments at the left margin at the end go with the next key. Null when the file has no such key.
 */
function topLevelPart(lines, key) {
  let start = -1;
  let content = false;
  let marker = false;
  for (let n = 0; n < lines.length; n += 1) {
    const line = lines[n];
    checkChars(line, n);
    const mark = /^(---|\.\.\.)(?=[ \t]|$)/.exec(line);
    if (mark?.[1] === '---') {
      // Hermes reads one document. A "---" can start it, before its content.
      if (content || marker) fail(`Line ${n + 1}: The file has more than one YAML document.`);
      if (stripComment(line.slice(3)).trim()) refuse(`Line ${n + 1}: Loop does not read a value on the "---" line.`);
      marker = true;
      continue;
    }
    if (mark) {
      if (!content && !marker) fail(`Line ${n + 1}: YAML does not allow "..." (the end of a document) before the document.`);
      refuse(`Line ${n + 1}: Loop does not read a file with "..." (the end of a YAML document) in it.`);
    }
    if (!line.trim() || /^\s/.test(line) || line.startsWith('#')) continue;
    if (line.startsWith('%')) {
      if (content || marker) fail(`Line ${n + 1}: A line cannot start with "%". Put it in quotes.`);
      refuse(`Line ${n + 1}: Loop does not read YAML directives (%).`);
    }
    const text = stripComment(line);
    if (isSeqItem(text)) {
      // A list at the left margin is the value of the key before it ("toolsets:" and then "- web").
      if (!content) refuse(`Line ${n + 1}: The file is a list. Hermes expects a map of settings.`);
      continue;
    }
    content = true;
    const kv = at(n, () => splitKey(text));
    // Another line at the left margin goes on with a value from the lines before it, or YAML refuses it.
    if (!kv) refuse(`Line ${n + 1}: Loop expects "key: value" at the left margin.`);
    if (kv.key === key) {
      if (start >= 0) refuse(`The key "${key}" is there twice.`);
      start = n;
    }
  }
  if (start < 0) return null;
  let end = lines.length;
  for (let n = start + 1; n < lines.length; n += 1) {
    const line = lines[n];
    if (line.trim() && !/^\s/.test(line) && !line.startsWith('#')) {
      if (isSeqItem(stripComment(line))) refuse(`${key} is a list. Hermes expects a map of servers.`);
      end = n;
      break;
    }
  }
  while (end > start + 1 && (!lines[end - 1].trim() || lines[end - 1].startsWith('#'))) end -= 1;
  return { start, end, rest: splitKey(stripComment(lines[start])).rest };
}

/** The keys of a block (from the line after `start` to `end`): for each, its first line and the line after its last one. */
function blockKeys(lines, start, end) {
  let indent = -1;
  const keys = [];
  for (let n = start + 1; n < end; n += 1) {
    const raw = lines[n];
    const lead = indentOf(raw);
    const text = stripComment(raw.slice(lead.length));
    if (!text) continue;
    if (indent < 0) indent = lead.length;
    // A deeper line is a part of the key before it. The parser checks it.
    if (lead.length > indent) continue;
    if (lead.includes('\t')) fail(`Line ${n + 1} uses a tab to indent.`);
    if (lead.length < indent) fail(`Line ${n + 1} has an indent that Loop does not expect.`);
    if (isSeqItem(text)) {
      // A list at the indent of the keys is the value of the key before it ("args:" and then "- -y").
      if (!keys.length) refuse(`Line ${n + 1} is a list item where Loop expects a map.`);
      continue;
    }
    if (isComplexKey(text)) refuse(`Line ${n + 1}: Loop does not read complex keys (?).`);
    const kv = at(n, () => splitKey(text));
    if (!kv) fail(`Line ${n + 1} is not "name:".`);
    keys.push({ key: kv.key, rest: kv.rest, line: n });
  }
  // A key ends before the next one. The blank lines and the comments at its end that are not deeper than the
  // keys go with the next key.
  const loose = (raw) => !raw.trim() || (/^\s*#/.test(raw) && indentOf(raw).length <= indent);
  for (let k = 0; k < keys.length; k += 1) {
    let last = k + 1 < keys.length ? keys[k + 1].line : end;
    while (last > keys[k].line + 1 && loose(lines[last - 1])) last -= 1;
    keys[k].end = last;
  }
  return { indent: indent < 0 ? null : indent, keys };
}

/**
 * Stops an edit of a part with a line that YAML refuses, or with lines that Loop cannot place. A value of good YAML
 * that Loop does not read (a tag, a block scalar) can stay, because the edit does not move its lines.
 */
function checkPart(lines, part) {
  parseLines(lines, part.start + 1, part.end, { lenient: true });
}

/** True when the last line of the file can be in a block scalar with no "-" (strip) after its "|" or ">". */
function endsInBlockScalar(lines) {
  let below = Infinity;
  for (let n = lines.length - 1; n >= 0; n -= 1) {
    const raw = lines[n];
    if (!raw.trim()) continue;
    const indent = indentOf(raw).length;
    if (indent >= below) continue;
    const header = /(?:^|[:-])[ \t]*[|>]([1-9+-]*)$/.exec(stripComment(raw));
    if (header) return !header[1].includes('-');
    if (indent === 0) return false;
    below = indent;
  }
  return false;
}

/**
 * Loop ends the file with a new line. When the file has none, and it ends in a block scalar, that new line goes into
 * the value of the block scalar. Then Loop does not edit the file.
 */
function checkEnd(doc) {
  if (!doc.finalEol && endsInBlockScalar(doc.lines)) {
    refuse('The file ends in a block scalar (| or >) with no new line after it. Add a new line at the end of the file, then try again.');
  }
}

const yamlString = (s) => `"${String(s)
  .replace(/[\\"]/g, (c) => `\\${c}`)
  .replace(/[\x00-\x1F\x7F-\x9F\u2028\u2029]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)}"`;
// A name that YAML reads as text can stay without quotes ("on" is true and "1" is a number).
const yamlKey = (s) => (/^[A-Za-z_][A-Za-z0-9_.-]*$/.test(s) && typeof resolvePlain(s) === 'string' ? s : yamlString(s));

/* ---------------- Reading ---------------- */

/**
 * The value of `container` (default `mcp_servers`) as an object `{ mcp_servers: ... }`, as the importers read a config.
 * A file without it gives `{}`.
 */
export function readYamlMcpServers(rawText, { container = 'mcp_servers' } = {}) {
  const { lines } = splitText(rawText);
  const part = topLevelPart(lines, container);
  if (!part) return {};
  if (part.rest !== '') {
    if (contentLines(lines, part.start + 1, part.end).length) refuse(`${container} has a value on its line and lines under it.`);
    return { [container]: at(part.start, () => parseInline(part.rest)) };
  }
  return { [container]: parseLines(lines, part.start + 1, part.end) };
}

/**
 * The settings of one server, read from its own lines only; null when the file does not have it. A value that Loop
 * does not read (a block scalar in a description) is left out, so that it does not hide the address and the headers.
 */
export function readYamlServerEntry(rawText, serverName, { container = 'mcp_servers' } = {}) {
  const { lines } = splitText(rawText);
  const part = topLevelPart(lines, container);
  if (!part) return null;
  if (part.rest !== '') {
    const value = at(part.start, () => parseInline(part.rest));
    return isMap(value) && Object.hasOwn(value, serverName) ? value[serverName] : null;
  }
  const matches = blockKeys(lines, part.start, part.end).keys.filter((k) => k.key === serverName);
  if (matches.length > 1) refuse(`The server "${serverName}" is there twice.`);
  if (!matches.length) return null;
  const [entry] = matches;
  const value = parseLines(lines, entry.line, entry.end, { lenient: true })?.[serverName];
  return isMap(value) ? Object.fromEntries(Object.entries(value).filter(([, v]) => v !== undefined)) : value ?? null;
}

/* ---------------- Editing ---------------- */

/**
 * Adds the server `serverName` with `url` and the header `Authorization: Bearer <token>` at the start of the part,
 * or replaces it in its place. The other servers, the other keys and the comments stay as they are. A server that
 * is there keeps the settings that the user tunes (`keep`). The result is checked: each other server keeps its place.
 */
export function upsertYamlMcpServer(rawText, serverName, { url, token }, { container = 'mcp_servers', keep = HERMES_KEPT_SETTINGS } = {}) {
  const doc = splitText(rawText);
  const lines = [...doc.lines];
  const entryLines = (indent, sub, kept = []) => [
    `${' '.repeat(indent)}${yamlKey(serverName)}:`,
    `${' '.repeat(sub)}url: ${yamlString(url)}`,
    `${' '.repeat(sub)}headers:`,
    `${' '.repeat(sub + (sub - indent))}Authorization: ${yamlString(`Bearer ${token}`)}`,
    ...kept,
  ];
  const part = topLevelPart(lines, container);
  checkEnd(doc);
  let before = [];
  if (!part) {
    while (lines.length && !lines[lines.length - 1].trim()) lines.pop();
    if (lines.length) lines.push('');
    lines.push(`${container}:`, ...entryLines(2, 4));
  } else if (part.rest !== '') {
    // "mcp_servers: {}" or "mcp_servers: null": the servers go on the next lines. Loop does not edit servers in
    // one flow map.
    const value = at(part.start, () => parseInline(part.rest));
    const empty = value === null || (isMap(value) && !Object.keys(value).length);
    if (!empty || contentLines(lines, part.start + 1, part.end).length) {
      refuse(`${container} has its servers on one line. Loop edits only the form with each server on its own lines.`);
    }
    const comment = trailingComment(lines[part.start]);
    lines.splice(part.start, 1, `${container}:${comment ? ` ${comment}` : ''}`, ...entryLines(2, 4));
  } else {
    checkPart(lines, part);
    const { indent, keys } = blockKeys(lines, part.start, part.end);
    before = keys.map((k) => k.key);
    const names = indent ?? 2;
    const same = keys.filter((k) => k.key === serverName);
    if (same.length > 1) refuse(`The server "${serverName}" is there twice in ${container}.`);
    // The settings of a server are as deep as in the other servers, else twice as deep as the names.
    const settingsIndent = (k) => (k.rest === '' ? blockKeys(lines, k.line, k.end).indent : null);
    const sub = keys.map(settingsIndent).find((n) => n != null && n > names) ?? names * 2;
    if (!same.length) {
      // At the start: the last value of the part (a block scalar) keeps the lines after it.
      lines.splice(part.start + 1, 0, ...entryLines(names, sub));
    } else {
      const [old] = same;
      const kept = [];
      let oldSub = null;
      if (old.rest === '') {
        const inner = blockKeys(lines, old.line, old.end);
        oldSub = inner.indent;
        for (const k of inner.keys) if (keep.includes(k.key)) kept.push(...lines.slice(k.line, k.end));
      }
      const replaced = entryLines(names, oldSub != null && oldSub > names ? oldSub : sub, kept);
      const comment = trailingComment(lines[old.line]);
      if (comment) replaced[0] += ` ${comment}`;
      lines.splice(old.line, old.end - old.line, ...replaced);
    }
  }
  const out = joinText(doc, lines);
  // The check: the other servers are the same, in the same order, and the lines that Loop wrote give the address
  // and the key. Only those lines are read, so a setting that the user keeps cannot stop it.
  const outLines = splitText(out).lines;
  const after = topLevelPart(outLines, container);
  const afterKeys = blockKeys(outLines, after.start, after.end).keys;
  const expected = before.includes(serverName) ? before : [serverName, ...before];
  const mine = afterKeys.filter((k) => k.key === serverName);
  const head = mine.length === 1 ? parseLines(outLines, mine[0].line + 1, mine[0].line + 4) : null;
  if (afterKeys.map((k) => k.key).join('\n') !== expected.join('\n') || head?.url !== url || head?.headers?.Authorization !== `Bearer ${token}`) {
    refuse('Loop could not add itself to this file safely.');
  }
  return out;
}

/**
 * Removes the servers `names` from the file. It never throws: a file that Loop cannot edit safely comes back the
 * same, and the caller sees that nothing was removed. With no server left, the value is `{}`, because Hermes reads
 * an empty value as no map.
 */
export function removeYamlMcpServers(rawText, names, { container = 'mcp_servers' } = {}) {
  try {
    const doc = splitText(rawText);
    const lines = [...doc.lines];
    const part = topLevelPart(lines, container);
    if (!part || part.rest !== '') return rawText;
    checkEnd(doc);
    checkPart(lines, part);
    const { indent, keys } = blockKeys(lines, part.start, part.end);
    const wanted = new Set(names);
    const drop = keys.filter((k) => wanted.has(k.key));
    if (!drop.length) return rawText;
    for (const k of [...drop].reverse()) {
      // The comments right above a server (with no blank line between) go with it.
      let from = k.line;
      while (from - 1 > part.start && /^\s*#/.test(lines[from - 1]) && indentOf(lines[from - 1]).length <= indent) from -= 1;
      lines.splice(from, k.end - from);
    }
    if (drop.length === keys.length) {
      const comment = trailingComment(lines[part.start]);
      lines[part.start] = `${container}: {}${comment ? ` ${comment}` : ''}`;
    }
    return joinText(doc, lines);
  } catch (err) {
    if (err instanceof YamlLiteError) return rawText;
    throw err;
  }
}
