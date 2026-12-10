// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Loop Memory: plain notes that every agent of the owner shares, kept in `<workspace>/memory.json`.
//
// A note is `{ id, key, title, content, profile, pinned, createdAt, updatedAt, writtenBy }`. `profile` is ''
// for a global note, or the id of one Profile. Search is exact (id, key, title) and then by words. The
// compact `MEMORY.md`-style index (buildMemoryIndex) goes into the MCP instructions when memory is on.
// There are no embeddings, rerankers, graphs or dreams.
//
// Optional fields: `writerId` (the id of the agent that wrote the note over MCP; the label `writtenBy` is a name
// that two agents can share), `unshared` (an old global note that Profiles did not read, see unsharedFrom),
// `validUntil` and `validFrom` (dates from old notes, see notYetValid).
//
// Memory can also live in another service (mode 'external': Mem0, Supermemory, Obsidian, ... through a
// Connection), or be off. Raw secrets never go into a note: looksLikeSecret / containsSecretValue guard
// every write (and the Vault and tool execution use the same guard).

import { randomBytes } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { contextLabel, memoryPinnedBy } from './context-names.mjs';
import { atomicWriteFile } from './json-file-store.mjs';
import { normalizeProfileTag } from './profiles.mjs';
import { aliasesOf, stemToken, withoutPossessives } from './search-terms.mjs';
import {
  deleteMemoryNoteInLedger,
  findMemoryNoteForKeyInLedger,
  findMemoryNotesByIdOrKeyInLedger,
  syncMemoryLedger,
  updateMemoryConfigInLedger,
  upsertMemoryNoteInLedger,
} from './storage/workspace-ledger.mjs';
import { defaultDataDir } from './vault.mjs';

export const MEMORY_MODES = Object.freeze(['local', 'external', 'off']);
export const MEMORY_ACCESS = Object.freeze(['none', 'read', 'read_write']);
export const MEMORY_KINDS = Object.freeze(['fact', 'preference', 'decision', 'project', 'note']);
export const DEFAULT_MEMORY_CONFIG = Object.freeze({ mode: 'local', externalConnectionId: '' });

export const MAX_MEMORIES = 1000;
export const MAX_PINNED_MEMORIES = 12;
export const MAX_CONTENT_LEN = 4000;
export const MAX_TITLE_LEN = 120;
export const MAX_TAGS = 12;
export const MAX_HISTORY = 5;
export const INDEX_MAX_LINES = 200;
// A note states one fact: something and what is true of it. That takes two words at least ("Prefers pnpm"),
// and a few characters ("x y" is no fact). Only a short text is refused: one long run of text (a path, an id
// with its context) is not "too short".
export const MIN_NOTE_WORDS = 2;
export const MIN_NOTE_CHARS = 6;
const ONE_WORD_NOTE_CHARS = 40;
// A new note that shares this part of its words with a note of the same place is named in `similar`.
export const SIMILAR_NOTE_OVERLAP = 0.5;
const SIMILAR_NOTES_SHOWN = 3;
export const INDEX_MAX_BYTES = 25000;

const MEMORY_ID_RE = /^mem_[a-z0-9_-]+$/i;
const PINNED_LINE_MAX = 600;
// All the pins of the owner together, in the startup text. An app keeps only the start of the instructions of
// a server: Claude Code keeps 4,096 characters (2,048 before its version 2.1.296) and Hermes 2,000. The pins
// follow the core text (at most 1,199 characters, lib/mcp/surface-compiler.mjs) and one line that says what
// they are. 12 pins of 600 characters were about 7,900 characters, so an app gave its model 5 of the 12 and
// no sign of the others. With this total, 4 pins come in full, and more pins are each shorter.
export const PINNED_TOTAL_MAX = 2600;
const PINNED_BODY_MIN = 60;

/* ---------------- Secret guard ---------------- */

export const PEM_PRIVATE_KEY_RE = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g;
export const PEM_END_PRIVATE_KEY_RE = /-----END [A-Z ]*PRIVATE KEY-----/;

const SECRET_PATTERNS = [
  /\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{18,}|sk-ant-[A-Za-z0-9_-]{18,})\b/,
  /\b(?:pk_live_[A-Za-z0-9_-]{16,}|rk_live_[A-Za-z0-9_-]{16,})\b/,
  /\b(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,})\b/,
  /\b(?:npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|xai-[A-Za-z0-9_-]{20,})\b/,
  /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/,
  /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^/\s:@]+:[^/\s@]+@[^\s]+/i,
  /\bAuthorization\s*:\s*Basic\s+[A-Za-z0-9+/=]{12,}/i,
  /\b(?:ssn|social\s+security(?:\s+number)?)\b[^\n]{0,20}\b\d{3}-\d{2}-\d{4}\b/i,
  /\b(?:ghp_[A-Za-z0-9]{24,}|gho_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{24,})\b/,
  /\b(?:xox[baprs]-[A-Za-z0-9-]{16,})\b/,
  /\b(?:AIza[0-9A-Za-z_-]{30,}|AKIA[0-9A-Z]{16})\b/,
  /\bloop_[A-Za-z0-9_-]{32,}\b/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b/,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{24,}\b/i,
];

const KEY_VALUE_SECRET_RE =
  /\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|password|passwd|private[_-]?key)\s*[:=]\s*["']?([A-Za-z0-9._~+/=-]{12,})["']?/gi;
const SAFE_SECRET_PLACEHOLDER_RE = /^(?:process\.env\.|env\.|\/|~\/|your[_-]|stored[_-]in[_-])/i;
const ENV_VAR_NAME_RE = /^[A-Z][A-Z0-9]*_[A-Z0-9_]+$/;

function hasPaymentCardBin(digits) {
  const len = digits.length;
  if (digits.startsWith('4') && (len === 13 || len === 16 || len === 19)) return true;
  if (len === 15 && (digits.startsWith('34') || digits.startsWith('37'))) return true;
  if (len === 16) {
    const p2 = Number(digits.slice(0, 2));
    const p3 = Number(digits.slice(0, 3));
    const p4 = Number(digits.slice(0, 4));
    if ((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720)) return true;
    if (digits.startsWith('6011') || digits.startsWith('65') || (p3 >= 644 && p3 <= 649)) return true;
  }
  return false;
}

function looksLikeCardNumber(text) {
  const digits = String(text || '').replace(/\D/g, '');
  if (!hasPaymentCardBin(digits)) return false;
  // Luhn, so ordinary long ids and timestamps do not match.
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = Number(digits[i]);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

export function looksLikeSecret(text) {
  const raw = String(text || '');
  if (!raw) return false;
  if (SECRET_PATTERNS.some((re) => re.test(raw))) return true;
  KEY_VALUE_SECRET_RE.lastIndex = 0;
  let kv;
  while ((kv = KEY_VALUE_SECRET_RE.exec(raw)) !== null) {
    const val = kv[1] || '';
    if (!SAFE_SECRET_PLACEHOLDER_RE.test(val) && !ENV_VAR_NAME_RE.test(val)) return true;
  }
  const withoutUrls = raw.replace(/https?:\/\/\S+/g, ' ');
  const cards = withoutUrls.match(/\b(?:\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{3,4}|\d{4}[ -]?\d{6}[ -]?\d{5}|\d{13,19})\b/g);
  return Boolean(cards && cards.some(looksLikeCardNumber));
}

/**
 * The keys and passwords that looksLikeSecret sees in a text: [{ value, word }], the longest first. `word` is what the
 * text calls it ("password"). A card and a social security number are not here: they need more than a name.
 */
export function secretsIn(text) {
  const raw = String(text || '').replace(/\{\{vault:[^{}]+\}\}/g, ' ');
  const found = new Map();
  PEM_PRIVATE_KEY_RE.lastIndex = 0;
  for (const [value] of raw.matchAll(PEM_PRIVATE_KEY_RE)) found.set(value, 'private key');
  for (const re of SECRET_PATTERNS) {
    for (const [match] of raw.matchAll(new RegExp(re.source, `${re.flags}g`))) {
      const value = match.replace(/^(?:Bearer|Authorization\s*:\s*Basic)\s+/i, '');
      if (!/\s/.test(value)) found.set(value, '');
    }
  }
  for (const [match, value] of raw.matchAll(KEY_VALUE_SECRET_RE)) {
    if (!SAFE_SECRET_PLACEHOLDER_RE.test(value) && !ENV_VAR_NAME_RE.test(value) && !found.has(value)) found.set(value, match.split(/[:=]/)[0].trim());
  }
  return [...found].map(([value, word]) => ({ value, word }))
    .sort((a, b) => b.value.length - a.value.length)
    .filter(({ value }, i, all) => !all.slice(0, i).some((longer) => longer.value.includes(value)));
}

/** True when a value (strings, arrays, plain objects) holds a raw secret. `{{vault:KEY}}` placeholders are fine. */
export function containsSecretValue(value, depth = 0) {
  if (depth > 8 || value == null) return false;
  if (typeof value === 'string') return looksLikeSecret(value.replace(/\{\{vault:[^{}]+\}\}/g, ''));
  if (Array.isArray(value)) return value.some((item) => containsSecretValue(item, depth + 1));
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      if (containsSecretValue(k, depth + 1) || containsSecretValue(v, depth + 1)) return true;
    }
  }
  return false;
}

/* ---------------- Memory access of an agent ---------------- */

/** 'none' | 'read' | 'read_write'. The old 'read_offer' reads only now. Anything else reads and writes. */
export function normalizeMemoryAccess(raw) {
  if (raw === 'none' || raw === 'read' || raw === 'read_write') return raw;
  if (raw === 'read_offer') return 'read';
  return 'read_write';
}

export function isMemoryAccess(raw) {
  return MEMORY_ACCESS.includes(raw) || raw === 'read_offer';
}

/** The Memory switch of an agent: off when the owner (or the agent itself) turned it off. */
export function memoryIsOff(agent) {
  return Boolean(agent && (agent.memoryOff === true || agent.memoryAccess === 'none'));
}

/** For a resolved access (lib/mcp/access-control.mjs: `memoryEnabled`, `memoryAccess`). */
export function canReadMemory(access) {
  return Boolean(access) && access.memoryEnabled !== false && normalizeMemoryAccess(access.memoryAccess) !== 'none';
}

export function canWriteMemory(access) {
  return Boolean(access) && access.memoryEnabled !== false && normalizeMemoryAccess(access.memoryAccess) === 'read_write';
}

/* ---------------- Notes ---------------- */

function memoryError(message, status = 400, code = undefined) {
  return Object.assign(new Error(message), { status, ...(code ? { code } : {}) });
}

function slugifyKey(raw) {
  return String(raw || '').trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64);
}

export function normalizeKind(raw) {
  const k = String(raw || '').trim().toLowerCase();
  return MEMORY_KINDS.includes(k) ? k : '';
}

export function normalizeTags(raw) {
  const list = Array.isArray(raw)
    ? raw
    : typeof raw === 'string'
      ? raw.split(',')
      : [];
  const out = [];
  const seen = new Set();
  for (const item of list) {
    const tag = String(item || '').trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32);
    if (!tag || seen.has(tag)) continue;
    seen.add(tag);
    out.push(tag);
    if (out.length >= MAX_TAGS) break;
  }
  return out;
}

function normalizeHistory(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const entry of raw) {
    if (!entry || typeof entry !== 'object') continue;
    const content = cleanContent(entry.content);
    if (!content) continue;
    const updatedAt = isoOr(entry.updatedAt, '');
    const writtenBy = String(entry.writtenBy || 'Owner').trim().slice(0, 80) || 'Owner';
    out.push({ content, ...(updatedAt ? { updatedAt } : {}), writtenBy });
  }
  return out.slice(-MAX_HISTORY);
}

function cleanTitle(raw) {
  return String(raw || '').replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, MAX_TITLE_LEN);
}

function cleanContent(raw) {
  return String(raw || '').replace(/\r\n?/g, '\n').replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim().slice(0, MAX_CONTENT_LEN);
}

const WORD_SEGMENTER = new Intl.Segmenter('und', { granularity: 'word' });

function wordCount(text) {
  let n = 0;
  for (const seg of WORD_SEGMENTER.segment(String(text || ''))) if (seg.isWordLike) n += 1;
  return n;
}

/** The refusal of a text too short to be a fact ('' = long enough). */
export function tooShortForNote(text) {
  const value = String(text || '').trim();
  if (value.length >= ONE_WORD_NOTE_CHARS || (value.length >= MIN_NOTE_CHARS && wordCount(value) >= MIN_NOTE_WORDS)) return '';
  return `A memory note states one fact, preference or decision in at least ${MIN_NOTE_WORDS} words (${MIN_NOTE_CHARS}+ characters), so nothing was saved. Write the full fact, for example "Prefers pnpm over npm."`;
}

// The text of a note as a comparison sees it: case, spacing and punctuation do not make two notes different.
function comparableContent(text) {
  return String(text || '').normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
}

/** Live notes of `notes` whose words overlap `content` (Jaccard of tokenize(), at least 2 shared words), best first. */
function similarNotes(notes, content) {
  const words = new Set(tokenize(content));
  if (words.size < 2) return [];
  const rows = [];
  for (const note of notes) {
    const theirs = new Set(tokenize(`${note.title} ${note.content}`));
    let shared = 0;
    for (const w of words) if (theirs.has(w)) shared += 1;
    const overlap = shared / (words.size + theirs.size - shared);
    if (shared >= 2 && overlap >= SIMILAR_NOTE_OVERLAP) rows.push({ note, overlap });
  }
  rows.sort((a, b) => b.overlap - a.overlap);
  return rows.slice(0, SIMILAR_NOTES_SHOWN).map(({ note }) => ({
    id: note.id,
    title: note.title,
    excerpt: excerptOf(note.content),
    writtenBy: note.writtenBy,
  }));
}

const SIMILAR_EXCERPT_CHARS = 160;

function excerptOf(content) {
  const flat = String(content || '').replace(/\s+/g, ' ').trim();
  return flat.length > SIMILAR_EXCERPT_CHARS ? `${flat.slice(0, SIMILAR_EXCERPT_CHARS - 1).trimEnd()}…` : flat;
}

function titleFrom(content) {
  const first = String(content || '').split('\n').find((line) => line.trim()) || '';
  const flat = first.replace(/^#+\s*/, '').trim();
  return cleanTitle(flat.length > 80 ? `${flat.slice(0, 79).trimEnd()}…` : flat);
}

function isoOr(raw, fallback) {
  return typeof raw === 'string' && Number.isFinite(Date.parse(raw)) ? raw : fallback;
}

/** The profile of a note from new or legacy fields: `profile`, `profiles`, `projects`, `project`, `scope`. */
function profileFrom(raw) {
  if (typeof raw?.profile === 'string') return normalizeProfileTag(raw.profile) === 'all' ? '' : normalizeProfileTag(raw.profile);
  const lists = [raw?.profiles, raw?.projects].filter(Array.isArray);
  for (const list of lists) {
    const named = list.map(normalizeProfileTag).filter((p) => p && p !== 'all');
    if (named.length) return named[0];
  }
  // A list decides when the row has one. An old row with `profiles: ['all']` and a free `project` label was a
  // global note with a label (an agent that could not make Projects saved it so): it stays global. The label
  // must not move it into the Profile with that id, where a Guest of a Share of that Profile reads it.
  if (lists.length) return '';
  if (typeof raw?.project === 'string' && raw.project.trim()) return normalizeProfileTag(raw.project);
  return '';
}

/**
 * True for an old global note that the Profiles did not read. In the old format (a row with no `profile` text)
 * that is a note with no Profile at all (`profiles: []`: its Project was deleted, and only the view of the whole
 * workspace showed it), and a global note with a scope other than `preference` ("Read your general preferences"
 * gave a Profile only that scope). "Also read global notes" of a Profile does not give such a note; the owner
 * shares it with a save as Global in the dashboard. Without this mark the upgrade gives each private old note
 * to every agent of each Profile that has the switch on.
 */
export function unsharedFrom(raw, profile) {
  if (profile) return false;
  if (typeof raw?.profile === 'string') return raw?.unshared === true;
  if ([raw?.profiles, raw?.projects].some((list) => Array.isArray(list) && list.length === 0)) return true;
  return raw?.scope !== 'preference';
}

function dayEndMs(raw) {
  return typeof raw === 'string' ? Date.parse(raw.length === 10 ? `${raw}T23:59:59.999Z` : raw) : NaN;
}

/** True for an old note with a start date (`validFrom`) that is still in the future: no reader gets it yet. */
export function notYetValid(note, nowMs = Date.now()) {
  if (typeof note?.validFrom !== 'string') return false;
  const from = Date.parse(note.validFrom.length === 10 ? `${note.validFrom}T00:00:00.000Z` : note.validFrom);
  return Number.isFinite(from) && from > nowMs;
}

function extraProfilesFrom(raw, profile) {
  const list = [raw?.alsoIn, raw?.profiles, raw?.projects].find(Array.isArray) || [];
  const named = [...new Set(list.map(normalizeProfileTag).filter((p) => p && p !== 'all' && p !== profile))];
  return named.slice(0, 20);
}

/** A note from a stored row (any version). Returns null for a row without content. */
export function normalizeNote(raw, now = new Date().toISOString()) {
  const content = cleanContent(raw?.content);
  if (!content) return null;
  const id = typeof raw?.id === 'string' && MEMORY_ID_RE.test(raw.id) ? raw.id : `mem_${randomBytes(6).toString('hex')}`;
  const title = cleanTitle(raw?.title) || titleFrom(content) || id;
  const key = slugifyKey(raw?.key) || slugifyKey(title) || id;
  const profile = profileFrom(raw);
  const alsoIn = extraProfilesFrom(raw, profile);
  const writtenBy = String(raw?.writtenBy || 'Owner').trim().slice(0, 80) || 'Owner';
  const writerId = typeof raw?.writerId === 'string' ? raw.writerId.trim().slice(0, 80) : '';
  // An agent that changed a note of the owner, with the owner's yes: the note stays the owner's (writtenBy), and
  // this names the agent whose text it now holds.
  const editedBy = typeof raw?.editedBy === 'string' ? raw.editedBy.trim().slice(0, 80) : '';
  const pinned = Boolean(raw?.pinned);
  const until = dayEndMs(raw?.validUntil);
  const expired = Number.isFinite(until) && until < Date.now();
  const archived = Boolean(raw?.archived || raw?.supersededBy || expired);
  const unshared = unsharedFrom(raw, profile);
  const startsLater = notYetValid(raw);
  const kind = normalizeKind(raw?.kind);
  const tags = normalizeTags(raw?.tags);
  const history = normalizeHistory(raw?.history);
  // The memory service that this note waits for: it was saved while that service was signed out or did not
  // answer, or before its place changed, and the owner moves it there later (POST /api/memory/move-waiting). A note
  // that the owner wants always in mind stays in Loop. `moving`: Loop sent it there, and knows no answer yet.
  const pinnedBy = pinned ? memoryPinnedBy({ pinned, pinnedBy: raw?.pinnedBy, writtenBy }) : '';
  const waitingFor = typeof raw?.waitingFor === 'string' && pinnedBy !== 'owner' ? raw.waitingFor.trim().replace(/[^a-zA-Z0-9_-]+/g, '').slice(0, 64) : '';
  return {
    id,
    key,
    title,
    content,
    profile,
    pinned,
    ...(pinned ? { pinnedBy } : {}),
    createdAt: isoOr(raw?.createdAt, now),
    updatedAt: isoOr(raw?.updatedAt, now),
    writtenBy,
    ...(writerId ? { writerId } : {}),
    ...(editedBy ? { editedBy } : {}),
    ...(kind ? { kind } : {}),
    ...(tags.length ? { tags } : {}),
    ...(history.length ? { history } : {}),
    ...(waitingFor ? { waitingFor, ...(raw.moving === true ? { moving: true } : {}) } : {}),
    ...(alsoIn.length ? { alsoIn } : {}),
    ...(typeof raw?.source === 'string' && raw.source.trim() && raw.source !== 'Manual' ? { source: raw.source.trim().slice(0, 60) } : {}),
    ...(unshared ? { unshared: true } : {}),
    // The end date stays in the file until it comes: each load then archives the note (a write must not drop it).
    ...(Number.isFinite(until) && !expired ? { validUntil: raw.validUntil } : {}),
    ...(startsLater ? { validFrom: raw.validFrom } : {}),
    ...(archived ? { archived: true } : {}),
  };
}

/** True when an owner wrote the note (agents cannot change or remove such a note unless they manage Loop). */
export function ownerWritten(note) {
  return /^Owner\b/.test(String(note?.writtenBy || 'Owner'));
}

/**
 * True when a note shows in a profile. 'all' (the owner's whole workspace) shows every note. A named profile
 * shows its own notes, and global notes when `includeGlobal`. With `sharedOnly` (a Profile that reads the global
 * notes through its switch, not the owner at work in the Profile) an `unshared` old note stays out.
 */
export function noteInProfile(note, profile = 'all', { includeGlobal = true, sharedOnly = false } = {}) {
  if (!note) return false;
  const p = profile ? normalizeProfileTag(profile) : 'all';
  if (!p || p === 'all') return true;
  if (note.profile === p || (Array.isArray(note.alsoIn) && note.alsoIn.includes(p))) return true;
  return includeGlobal && !note.profile && !(sharedOnly && note.unshared === true);
}

/**
 * True when the title of a note can go into the startup instructions of the caller `reader` (the id of its
 * agent, or '' for a caller with no agent). Only text that the owner wrote in the dashboard, and text that the
 * caller wrote, goes there. A title is the first line of the content, so the title of a note of another agent
 * (the agent of a Guest, or a bot that reads messages from outside) is text that this agent chose: it must not
 * come to each other agent at startup. Such a note is still found with `loop__search`, and the owner can pin it.
 */
export function titleAtStartup(note, reader = '') {
  if (String(note?.writtenBy || 'Owner') === 'Owner') return true;
  return Boolean(reader) && typeof note?.writerId === 'string' && note.writerId === reader;
}

/* ---------------- Search ---------------- */

const STOPWORDS = new Set([
  'a', 'an', 'the', 'to', 'of', 'in', 'on', 'for', 'with', 'from', 'by', 'at', 'as', 'is', 'are', 'was', 'were',
  'be', 'it', 'its', 'and', 'or', 'my', 'me', 'i', 'we', 'our', 'you', 'your', 'this', 'that', 'do', 'does',
  'what', 'how', 'about', 'any', 'all',
]);

// Words are stemmed by the one stemmer of Loop search (lib/search-terms.mjs).
export function tokenize(text) {
  const out = [];
  for (const raw of withoutPossessives(text).toLowerCase().match(/[\p{L}\p{N}]+/gu) || []) {
    if (raw.length < 2 || STOPWORDS.has(raw)) continue;
    out.push(stemToken(raw));
  }
  return [...new Set(out)];
}

/**
 * True when a note shares enough words with a query to come with an answer that did not ask for Memory: every
 * word of a query of one or two words, else half of them (at least two). A prefix or a lone common word is no
 * reason to put a note in front of an agent.
 */
export function sharesQueryTerms(note, query) {
  const words = tokenize(query);
  if (words.length === 0) return false;
  const needed = words.length <= 2 ? words.length : Math.max(2, Math.ceil(words.length / 2));
  const have = new Set(tokenize(`${note?.title || ''} ${note?.key || ''} ${Array.isArray(note?.tags) ? note.tags.join(' ') : ''} ${note?.content || ''}`));
  return words.filter((w) => have.has(w)).length >= needed;
}

function byPinnedThenNewest(a, b) {
  return Number(Boolean(b.pinned)) - Number(Boolean(a.pinned)) || String(b.updatedAt).localeCompare(String(a.updatedAt));
}

function tokenizeWithFreq(text) {
  const counts = new Map();
  let length = 0;
  for (const raw of withoutPossessives(text).toLowerCase().match(/[\p{L}\p{N}]+/gu) || []) {
    if (raw.length < 2 || STOPWORDS.has(raw)) continue;
    const tok = stemToken(raw);
    counts.set(tok, (counts.get(tok) || 0) + 1);
    length += 1;
  }
  return { counts, length };
}

function recencyBoost(updatedAt, nowMs) {
  const ts = Date.parse(updatedAt || '');
  if (!Number.isFinite(ts)) return 0;
  const ageDays = Math.max(0, (nowMs - ts) / 86_400_000);
  // Light boost (up to +6 points) that decays smoothly over 90 days.
  return 6 / (1 + ageDays / 30);
}

// Per-note pre-tokenized BM25 doc cache keyed by note object reference so repeated queries
// do not re-tokenize unchanged notes.
const NOTE_TOKEN_CACHE = new WeakMap();

function tokenizedNoteDoc(note) {
  const tags = Array.isArray(note.tags) ? note.tags.join(' ') : '';
  const sig = `${note.updatedAt || ''}\0${note.title || ''}\0${note.key || ''}\0${note.kind || ''}\0${tags}\0${note.content || ''}`;
  const cached = NOTE_TOKEN_CACHE.get(note);
  if (cached && cached.sig === sig) return cached.doc;
  const headerText = `${note.title || ''} ${note.key || ''} ${note.kind || ''} ${tags}`;
  const header = tokenizeWithFreq(headerText);
  const body = tokenizeWithFreq(note.content || '');
  const allTokens = new Set([...header.counts.keys(), ...body.counts.keys()]);
  const doc = { note, header, body, allTokens };
  NOTE_TOKEN_CACHE.set(note, { sig, doc });
  return doc;
}

/**
 * Notes that match a query, best first: exact id/key/title; then BM25 + prefix match + light recency boost
 * across title, key, tags, kind, and content. An empty query gives every note (pinned first, then newest).
 */
export function searchNotes(notes, query, { limit = 0, nowMs = Date.now(), preferProfile = '' } = {}) {
  const list = Array.isArray(notes) ? notes : [];
  const q = String(query || '').trim();
  const cap = (rows) => (limit > 0 ? rows.slice(0, limit) : rows);
  if (!q) return cap([...list].sort(byPinnedThenNewest));
  const lower = q.toLowerCase();
  const words = tokenize(q);

  // Build corpus document frequencies for BM25 scoring using cached per-note token maps.
  const N = list.length;
  const docs = list.map((note) => tokenizedNoteDoc(note));

  const df = new Map();
  let totalHeaderLen = 0;
  let totalBodyLen = 0;
  for (const d of docs) {
    totalHeaderLen += d.header.length;
    totalBodyLen += d.body.length;
    for (const tok of d.allTokens) df.set(tok, (df.get(tok) || 0) + 1);
  }
  const avgHeaderLen = Math.max(1, totalHeaderLen / Math.max(1, N));
  const avgBodyLen = Math.max(1, totalBodyLen / Math.max(1, N));
  const k1 = 1.2;
  const b = 0.75;

  const bm25Term = (tf, docLen, avgLen, idf) => {
    if (!tf) return 0;
    return idf * ((tf * (k1 + 1)) / (tf + k1 * (1 - b + b * (docLen / avgLen))));
  };

  const scored = [];
  for (const { note, header, body, allTokens } of docs) {
    let score = 0;
    if (note.id === q || note.key === lower || note.key === slugifyKey(q)) score += 1000;
    if (note.title.toLowerCase() === lower) score += 500;
    if (note.title.toLowerCase().includes(lower)) score += 200;
    else if (note.content.toLowerCase().includes(lower)) score += 100;
    if (Array.isArray(note.tags) && note.tags.includes(lower)) score += 150;
    if (note.kind && note.kind === lower) score += 80;

    if (words.length) {
      let exactHits = 0;
      let anyHits = 0;
      for (const w of words) {
        const freq = df.get(w) || 0;
        const idf = Math.log(1 + (N - freq + 0.5) / (freq + 0.5));
        const hTf = header.counts.get(w) || 0;
        const bTf = body.counts.get(w) || 0;
        if (hTf || bTf) {
          exactHits += 1;
          anyHits += 1;
          score += 25 * bm25Term(hTf, header.length, avgHeaderLen, idf)
            + 10 * bm25Term(bTf, body.length, avgBodyLen, idf);
        } else if (aliasesOf(w).some((a) => allTokens.has(a))) {
          // A word of the same meaning (lib/search-terms.mjs): "food allergies" finds "allergic to peanuts".
          let aliasScore = 0;
          for (const a of aliasesOf(w)) {
            const freq = df.get(a) || 0;
            const idf = Math.log(1 + (N - freq + 0.5) / (freq + 0.5));
            aliasScore = Math.max(aliasScore, 25 * bm25Term(header.counts.get(a) || 0, header.length, avgHeaderLen, idf)
              + 10 * bm25Term(body.counts.get(a) || 0, body.length, avgBodyLen, idf));
          }
          anyHits += 1;
          score += 0.6 * aliasScore;
        } else if (w.length >= 3) {
          // Prefix match fallback so partial words (for example "depl" -> "deployment") still match.
          let prefixHeader = false;
          let prefixBody = false;
          for (const tok of allTokens) {
            if (tok.startsWith(w)) {
              if (header.counts.has(tok)) prefixHeader = true;
              if (body.counts.has(tok)) prefixBody = true;
              if (prefixHeader && prefixBody) break;
            }
          }
          if (prefixHeader || prefixBody) {
            anyHits += 1;
            score += (prefixHeader ? 12 : 0) + (prefixBody ? 5 : 0);
          }
        }
      }
      if (exactHits === words.length) score += 50;
      else if (anyHits === words.length) score += 20;
    }

    if (score > 0) {
      score += recencyBoost(note.updatedAt, nowMs);
      // In a Profile, its own note comes before a General note with a near score.
      if (preferProfile && note.profile === preferProfile) score += 25;
      scored.push({ note, score });
    }
  }
  scored.sort((a, b) => b.score - a.score || byPinnedThenNewest(a.note, b.note));
  return cap(scored.map((row) => row.note));
}

/* ---------------- MEMORY.md index ---------------- */

function oneLine(text, max) {
  return contextLabel(String(text || '').replace(/\s+/g, ' '), max);
}

/**
 * The compact `MEMORY.md`-style index of the notes in a profile (its own notes and the global notes; every
 * note for 'all'). Owner pins come first with their content, then one line for each other note. The text stays
 * under `maxLines` lines and `maxBytes` bytes, and ends with a pointer to search when notes are left out.
 */
export function buildMemoryIndex(memories, { profile = 'all', includeGlobal = true, sharedOnly = false, reader, maxLines = INDEX_MAX_LINES, maxBytes = INDEX_MAX_BYTES } = {}) {
  const notes = (Array.isArray(memories) ? memories : [])
    .filter((n) => n && !n.archived && !notYetValid(n) && noteInProfile(n, profile, { includeGlobal, sharedOnly }))
    .sort((a, b) => String(b.updatedAt).localeCompare(String(a.updatedAt)));
  if (!notes.length) return '';
  const pinned = notes.filter((n) => n.pinned && memoryPinnedBy(n) === 'owner');
  // With `reader` (the startup instructions of one caller) only the titles that titleAtStartup allows are named;
  // the last line counts the other notes. Without it (the dashboard, a search that asked for the list) each
  // note has its line.
  const others = notes.filter((n) => !pinned.includes(n) && (reader === undefined || titleAtStartup(n, reader)));
  // A note that the owner did not write names its writer: to every other reader it is a claim, not the owner's word.
  const by = (n) => (ownerWritten(n) ? '' : ` (by ${oneLine(n.writtenBy, 40)})`);
  const lines = ['# Memory'];
  // A pinned note comes in full while all the pins fit the pin budget (scaled to maxBytes so tight
  // agent budgets like 800B never starve the rest of the index); else each line gets an equal part
  // and ends with "…" (the id reads the rest). Its title is left out when it is only the start of the content.
  const pinBudget = Math.min(PINNED_TOTAL_MAX, Math.max(200, Math.floor(maxBytes * 0.65)));
  const lineMax = Math.floor(pinBudget / Math.max(1, pinned.length));
  const pinnedLine = (n) => {
    const tail = `${by(n)} (id: ${n.id})`;
    const fullTitle = oneLine(n.title, 100);
    const sameStart = !fullTitle || oneLine(n.content, 100) === fullTitle;
    const head = sameStart ? '- ' : `- **${oneLine(n.title, Math.max(20, Math.min(100, Math.floor(lineMax / 3))))}** — `;
    const room = Math.max(PINNED_BODY_MIN, lineMax - head.length - tail.length);
    return `${head}${oneLine(n.content, Math.min(PINNED_LINE_MAX, room))}${tail}`;
  };
  if (pinned.length) lines.push('## Pinned', ...pinned.map(pinnedLine));
  if (others.length) lines.push('## Notes', ...others.map((n) => `- ${oneLine(n.title, 100)}${by(n)} (id: ${n.id})`));
  const total = notes.length;
  const out = [];
  let bytes = 0;
  let shown = 0;
  for (const line of lines) {
    const size = Buffer.byteLength(line, 'utf8') + 1;
    // Room stays for the last line that names what was left out.
    if (out.length + 2 > maxLines || bytes + size + 80 > maxBytes) break;
    out.push(line);
    bytes += size;
    if (line.startsWith('- ')) shown += 1;
  }
  if (shown === 0 && total > 0) {
    const fromOtherAgents = reader !== undefined && pinned.length === 0 && others.length === 0;
    const noteWord = total === 1 ? 'note' : 'notes';
    out.push(
      fromOtherAgents
        ? `- ${total} saved ${noteWord} from other agents: loop__search({ type: "memory" })`
        : `- ${total} saved ${noteWord}: loop__search({ type: "memory" })`,
    );
  } else if (shown < total) {
    out.push(`- … ${total - shown} more: loop__search({ type: "memory", query })`);
  }
  const text = out.join('\n');
  return out.length > 1 ? text : '';
}

/* ---------------- External memory (a Connection) ---------------- */

function queryParamName(tool) {
  const props = tool?.inputSchema?.properties;
  if (!props || typeof props !== 'object') return 'query';
  const keys = Object.keys(props);
  for (const preferred of ['query', 'q', 'search', 'text', 'prompt', 'input', 'keyword', 'topic']) {
    if (keys.includes(preferred)) return preferred;
  }
  const req = Array.isArray(tool?.inputSchema?.required) ? tool.inputSchema.required : [];
  return req.find((k) => props[k]?.type === 'string') || keys.find((k) => props[k]?.type === 'string') || 'query';
}

// The argument of a save tool that takes the text of the note.
function contentParamName(tool) {
  const props = tool?.inputSchema?.properties;
  if (!props || typeof props !== 'object') return 'content';
  const keys = Object.keys(props);
  for (const preferred of ['content', 'text', 'memory', 'note', 'fact', 'message', 'thingToRemember', 'data', 'input']) {
    if (keys.includes(preferred)) return preferred;
  }
  const req = Array.isArray(tool?.inputSchema?.required) ? tool.inputSchema.required : [];
  return req.find((k) => props[k]?.type === 'string') || keys.find((k) => props[k]?.type === 'string') || 'content';
}

// The argument of a save tool that takes the title of the note, when it has one.
function titleParamName(tool) {
  const props = tool?.inputSchema?.properties;
  if (!props || typeof props !== 'object') return '';
  const key = ['title', 'name', 'subject'].find((k) => props[k]?.type === 'string' && k !== contentParamName(tool));
  return key || '';
}

// True when the save tool needs nothing but the text and a title (Loop can then move a waiting note there by itself).
function simpleContent(tool) {
  const req = Array.isArray(tool?.inputSchema?.required) ? tool.inputSchema.required : [];
  const allowed = new Set([contentParamName(tool), titleParamName(tool)].filter(Boolean));
  return req.every((k) => allowed.has(k));
}

function requiredOf(tool) {
  return Array.isArray(tool?.inputSchema?.required) ? tool.inputSchema.required : [];
}

/** The search, list and save tools of an external memory Connection (Mem0, Supermemory, server-memory, ...). */
export function pickExternalMemoryTools(conn) {
  const disabled = new Set(Array.isArray(conn?.disabledTools) ? conn.disabledTools : []);
  const tools = (Array.isArray(conn?.tools) ? conn.tools : []).filter((t) => t && t.name && !disabled.has(t.name));
  const findBest = (patterns) => {
    for (const rx of patterns) {
      const hit = tools.find((t) => rx.test(t.name));
      if (hit) return hit;
    }
    return null;
  };
  const searchTool = findBest([
    /^(search_memor|memory_search|recall_memor|retrieve_memor|query_memor|search_nodes|search_facts)/i,
    /(search|recall|retrieve|query).*(memor|node|fact|knowledge|graph|context)/i,
    /^recall$/i,
    /^search$/i,
  ]);
  const listTool = findBest([
    /^(read_graph|list_memor|get_all_memor|get_memor|fetch_memor|dump_graph|open_nodes)/i,
    /(list|get|read|fetch).*(memor|graph|entities)/i,
  ]);
  const saveTool = findBest([
    /^(add_memor|save_memor|store_memor|create_memor|remember|memory_add|create_entities|add_observations|retain$)/i,
    /(add|save|store|create|write|remember|retain).*(memor|entit|observation|fact|knowledge)/i,
    // The Hindsight tool for coding agents saves with hindsight_ingest_document (title and content).
    /^(?:[a-z0-9]+_)?ingest_(document|note|memor|knowledge)/i,
  ]);
  const reflectTool = findBest([
    /^reflect$/i,
    /^(reflect_memor|memory_reflect|synthesize_memor)/i,
  ]);
  const simpleQuery = (tool) => {
    const req = requiredOf(tool);
    return req.length === 0 || (req.length === 1 && (!tool.inputSchema.properties?.[req[0]] || tool.inputSchema.properties[req[0]].type === 'string'));
  };
  return {
    searchTool: searchTool ? { name: searchTool.name, queryParam: queryParamName(searchTool), simpleQuery: simpleQuery(searchTool) } : null,
    listTool: listTool ? { name: listTool.name, noArgs: requiredOf(listTool).length === 0 } : null,
    saveTool: saveTool
      ? {
        name: saveTool.name,
        contentParam: contentParamName(saveTool),
        ...(titleParamName(saveTool) ? { titleParam: titleParamName(saveTool) } : {}),
        simpleContent: simpleContent(saveTool),
      }
      : null,
    reflectTool: reflectTool ? { name: reflectTool.name } : null,
  };
}

export function isExternalMemoryWriteTool(conn, toolName) {
  const name = String(toolName || '').trim();
  if (!name) return false;
  if (pickExternalMemoryTools(conn).saveTool?.name === name) return true;
  if (/^retain$/i.test(name)) return true;
  return /^(add|save|store|create|update|write|remember|upsert|append|ingest|retain).*(memor|entit|observation|fact|relation|knowledge)/i.test(name);
}

// The first word of the name of a tool that only reads, and the words that say "this changes the memory".
const MEMORY_READ_WORDS = new Set([
  'get', 'list', 'search', 'read', 'fetch', 'find', 'retrieve', 'recall', 'query', 'open', 'show', 'describe',
  'count', 'view', 'lookup', 'check', 'status', 'stats', 'health', 'ping', 'whoami',
]);
const MEMORY_WRITE_WORDS = new Set([
  'add', 'save', 'store', 'create', 'update', 'write', 'remember', 'upsert', 'append', 'ingest', 'retain', 'insert',
  'replace', 'delete', 'remove', 'forget', 'edit', 'patch', 'put', 'set', 'import', 'upload', 'merge', 'clear', 'reset',
  'rename', 'move',
]);

/**
 * What a tool of the External memory Connection does, for the two guards of the gateway
 * (lib/mcp/execution-gateway.mjs). The test by a pattern of memory words (isExternalMemoryWriteTool) missed the
 * write tools of real memory services: retain (Hindsight), core_memory_append (Letta), create_note (Obsidian).
 *   'write'  it is the save tool, or its name has a write word: needs the Memory write right, and no secret
 *   'read'   its manifest says read-only, it is the search or list tool, or its name has a read word and no
 *            write word
 *   'other'  nothing says (reflect): the secret guard applies; the write right does not, so that an agent
 *            that reads Memory keeps the tools that only read under a name that Loop does not know
 */
export function externalMemoryToolKind(conn, toolName, annotations) {
  const name = String(toolName || '').trim();
  if (!name) return 'other';
  if (isExternalMemoryWriteTool(conn, name)) return 'write';
  if (annotations && typeof annotations === 'object' && annotations.readOnlyHint === true && annotations.destructiveHint !== true) return 'read';
  const picked = pickExternalMemoryTools(conn);
  if (picked.searchTool?.name === name || picked.listTool?.name === name) return 'read';
  const words = name.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  if (MEMORY_READ_WORDS.has(words[0])) return 'read';
  if (words.some((word) => MEMORY_WRITE_WORDS.has(word))) return 'write';
  // A read word in another place and no write word (archival_memory_search).
  return words.some((word) => MEMORY_READ_WORDS.has(word)) ? 'read' : 'other';
}

const MEMORY_CONNECTION_RE = /\b(hindsight|mem0|openmemory|supermemory|zep|letta|memgpt|obsidian|server-memory|memory|memories|knowledge[-_ ]?graph)\b/i;

/** The Connections that look like a memory service, for the memory settings. */
export function detectExternalMemoryConnections(connections) {
  const out = [];
  for (const c of Array.isArray(connections) ? connections : []) {
    if (!c || c.enabled === false) continue;
    const hay = `${c.id || ''} ${c.name || ''} ${c.description || ''} ${c.url || ''}`;
    const toolMatch = Array.isArray(c.tools) && c.tools.some((t) => /\b(memory|memories|remember|recall|retain|knowledge_graph|add_observations|read_graph)\b/i.test(`${t.name || ''} ${t.description || ''}`));
    if (!MEMORY_CONNECTION_RE.test(hay) && !toolMatch) continue;
    const picked = pickExternalMemoryTools(c);
    out.push({
      id: c.id,
      name: c.name || c.id,
      description: c.description || '',
      ready: !c.authRequired && Array.isArray(c.tools) && c.tools.length > 0,
      searchTool: picked.searchTool?.name || '',
      saveTool: picked.saveTool?.name || '',
      listTool: picked.listTool?.name || '',
      ...(picked.reflectTool?.name ? { reflectTool: picked.reflectTool.name } : {}),
    });
  }
  return out;
}

function normalizeProfileConnectionMap(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const out = {};
  for (const [k, v] of Object.entries(raw)) {
    const profileId = normalizeProfileTag(k);
    const connId = String(v || '').trim().replace(/[^a-zA-Z0-9_-]+/g, '').slice(0, 64);
    if (!profileId || profileId === 'all' || !connId) continue;
    out[profileId] = connId;
  }
  return out;
}

function normalizeConfig(raw) {
  const src = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const rawMode = String(src.mode || 'local').trim().toLowerCase();
  const mode = rawMode === 'hybrid' || rawMode === 'passthrough' ? 'external' : MEMORY_MODES.includes(rawMode) ? rawMode : 'local';
  const externalConnectionId = String(src.externalConnectionId || '').trim().replace(/[^a-zA-Z0-9_-]+/g, '').slice(0, 64);
  const externalProfileConnections = normalizeProfileConnectionMap(src.externalProfileConnections);
  return {
    mode,
    externalConnectionId,
    ...(Object.keys(externalProfileConnections).length ? { externalProfileConnections } : {}),
  };
}

/**
 * Resolves the external memory connection id for a given profile.
 * If the profile has a dedicated bank/connection mapped in `externalProfileConnections`, that wins and
 * `profileScoped` is true (safe for profile-locked agents). Otherwise falls back to workspace `externalConnectionId`
 * only when `allowGlobalFallback` is true.
 */
export function resolveExternalMemoryConnectionId(config, profile = 'all', { allowGlobalFallback = true } = {}) {
  if (!config || config.mode !== 'external') return { connectionId: '', profileScoped: false };
  const p = profile ? normalizeProfileTag(profile) : 'all';
  if (p && p !== 'all' && config.externalProfileConnections?.[p]) {
    return { connectionId: config.externalProfileConnections[p], profileScoped: true };
  }
  if (allowGlobalFallback && config.externalConnectionId) {
    return { connectionId: config.externalConnectionId, profileScoped: false };
  }
  return { connectionId: '', profileScoped: false };
}

/**
 * The external memory connection of one caller: its Profile's own service, else (only for General and the owner's
 * focus on a Profile) the General service. '' = the caller uses Loop Memory. `profile` overrides the Profile of the
 * caller (a search that names a Profile the caller may read).
 */
export function externalMemoryTargetFor(config, access, profile = '') {
  return resolveExternalMemoryConnectionId(config, profile || access?.profile || 'all', {
    allowGlobalFallback: (access?.profile || 'all') === 'all' || Boolean(access?.ownerProjectFocus),
  });
}

/** True when `connId` is configured as either the workspace external memory or any profile's external memory. */
export function isConfiguredExternalMemoryConnection(config, connId) {
  if (!config || config.mode !== 'external' || !connId) return false;
  if (config.externalConnectionId === connId) return true;
  const map = config.externalProfileConnections;
  return Boolean(map && Object.values(map).includes(connId));
}

/* ---------------- MemoryStore ---------------- */

// The profiles of a note when one of them is deleted.
function placesWithout(note, profileId) {
  const alsoIn = (note.alsoIn || []).filter((p) => p !== profileId);
  return { profile: note.profile === profileId && alsoIn.length ? alsoIn.shift() : note.profile, alsoIn };
}

function placeNote(note, { profile, alsoIn }) {
  note.profile = profile;
  if (alsoIn?.length) note.alsoIn = [...alsoIn];
  else delete note.alsoIn;
}

export class MemoryStore {
  constructor(dir = defaultDataDir()) {
    this.dir = dir;
    this.file = path.join(dir, 'memory.json');
    this._lock = Promise.resolve();
    this._subscribers = new Set();
  }

  // The memory services that did not answer (frame M7): connection id -> { error, at }. Kept in memory only: the
  // next failure after a restart notes it again, and the next good call clears it.
  noteProblem(connectionId, error) {
    const id = String(connectionId || '').trim();
    if (!id) return;
    if (!this._problems) this._problems = new Map();
    const had = this._problems.has(id);
    if (error) {
      this._problems.set(id, { error: String(error).replace(/\s+/g, ' ').trim().slice(0, 200) || 'It did not answer.', at: new Date().toISOString() });
      if (!had) this._notify({ action: 'problem' });
    } else if (had) {
      this._problems.delete(id);
      this._notify({ action: 'problem' });
    }
  }

  problems() {
    return [...(this._problems || new Map()).entries()].map(([connectionId, p]) => ({ connectionId, ...p }));
  }

  subscribe(fn) {
    if (typeof fn !== 'function') return () => {};
    this._subscribers.add(fn);
    return () => this._subscribers.delete(fn);
  }

  _notify(event) {
    for (const fn of this._subscribers) {
      try {
        fn(event);
      } catch {
        // A listener never breaks a write.
      }
    }
  }

  _withLock(fn) {
    const next = this._lock.then(fn, fn);
    this._lock = next.then(() => {}, () => {});
    return next;
  }

  async _fileStatKey() {
    try {
      const info = await stat(this.file);
      return `${info.ino}:${info.mtimeMs}:${info.size}`;
    } catch (err) {
      if (err?.code === 'ENOENT') return '';
      throw err;
    }
  }

  async _read({ mutable = false } = {}) {
    const statKey = await this._fileStatKey();
    if (!statKey) {
      this._memCache = { key: '', notes: [], config: normalizeConfig(DEFAULT_MEMORY_CONFIG) };
      this._ledgerSyncedKey = '';
      return { notes: [], config: normalizeConfig(DEFAULT_MEMORY_CONFIG) };
    }
    if (this._memCache && this._memCache.key === statKey) {
      return mutable
        ? { notes: structuredClone(this._memCache.notes), config: structuredClone(this._memCache.config) }
        : { notes: this._memCache.notes, config: this._memCache.config };
    }
    const text = await readFile(this.file, 'utf8');
    const raw = JSON.parse(text);
    if (!raw || typeof raw !== 'object' || Array.isArray(raw) || !Array.isArray(raw.memories)) {
      throw new Error(`Invalid memory file "${this.file}": expected an object with a "memories" array.`);
    }
    const now = new Date().toISOString();
    const seen = new Set();
    const notes = [];
    for (const row of raw.memories) {
      const note = normalizeNote(row, now);
      if (!note || seen.has(note.id)) continue;
      seen.add(note.id);
      notes.push(note);
    }
    const config = normalizeConfig(raw.config);
    this._memCache = { key: statKey, notes, config };
    this._configSeen = { key: statKey, config };
    try {
      syncMemoryLedger(this.dir, notes, config);
      this._ledgerSyncedKey = statKey;
    } catch {
      this._ledgerSyncedKey = null;
    }
    return mutable
      ? { notes: structuredClone(notes), config: structuredClone(config) }
      : { notes, config };
  }

  async _write(notes, config, { upsertNote = null, deleteNoteId = null, configOnly = false } = {}) {
    const cleanConfig = normalizeConfig(config);
    const payload = JSON.stringify({ version: 2, config: cleanConfig, memories: notes }, null, 2) + '\n';
    await atomicWriteFile(this.file, payload, 0o600);
    const statKey = await this._fileStatKey().catch(() => null);
    try {
      if (this._ledgerSyncedKey !== null && this._ledgerSyncedKey !== undefined) {
        if (configOnly) updateMemoryConfigInLedger(this.dir, cleanConfig);
        else if (upsertNote) upsertMemoryNoteInLedger(this.dir, upsertNote, cleanConfig);
        else if (deleteNoteId) deleteMemoryNoteInLedger(this.dir, deleteNoteId);
        else syncMemoryLedger(this.dir, notes, cleanConfig);
        if (statKey) this._ledgerSyncedKey = statKey;
      } else {
        syncMemoryLedger(this.dir, notes, cleanConfig);
        if (statKey) this._ledgerSyncedKey = statKey;
      }
    } catch {
      this._ledgerSyncedKey = null;
    }
    if (statKey) {
      this._memCache = { key: statKey, notes: structuredClone(notes), config: structuredClone(cleanConfig) };
      this._configSeen = { key: statKey, config: structuredClone(cleanConfig) };
    } else {
      this._memCache = null;
      this._configSeen = null;
    }
  }

  async getConfig() {
    // The gateway asks for the settings at each tool call (the guards of the External memory), so the file is
    // read again only when it changed. Each write replaces the file (atomicWriteFile): its inode changes.
    let seen;
    try {
      const info = await stat(this.file);
      seen = `${info.ino}:${info.mtimeMs}:${info.size}`;
    } catch (err) {
      if (err?.code === 'ENOENT') return normalizeConfig(DEFAULT_MEMORY_CONFIG);
      throw err;
    }
    if (this._configSeen?.key === seen) return { ...this._configSeen.config };
    const config = (await this._read()).config;
    this._configSeen = { key: seen, config };
    return { ...config };
  }

  /** `{ mode: 'local' | 'external' | 'off', externalConnectionId }`. External mode needs a connection id. */
  async updateConfig(patch = {}) {
    if (!patch || typeof patch !== 'object' || Array.isArray(patch)) throw memoryError('Memory config patch must be an object.');
    return this._withLock(async () => {
      const { notes, config } = await this._read({ mutable: true });
      const next = { ...config };
      if (patch.mode !== undefined) {
        const mode = String(patch.mode || '').trim().toLowerCase();
        const clean = mode === 'hybrid' || mode === 'passthrough' ? 'external' : mode;
        if (!MEMORY_MODES.includes(clean)) throw memoryError('Memory mode must be "local", "external", or "off".');
        next.mode = clean;
      }
      if (patch.externalConnectionId !== undefined) {
        const id = String(patch.externalConnectionId || '').trim();
        if (id && !/^[a-z0-9][a-z0-9_-]{0,63}$/i.test(id)) throw memoryError('Invalid external memory connection id.');
        next.externalConnectionId = id;
      }
      if (patch.externalProfileConnections !== undefined) {
        if (!patch.externalProfileConnections || typeof patch.externalProfileConnections !== 'object' || Array.isArray(patch.externalProfileConnections)) {
          throw memoryError('externalProfileConnections must be an object mapping profile ids to connection ids.');
        }
        const merged = { ...(next.externalProfileConnections || {}) };
        for (const [rawProfile, rawConn] of Object.entries(patch.externalProfileConnections)) {
          const p = normalizeProfileTag(rawProfile);
          if (!p || p === 'all') continue;
          const cid = String(rawConn || '').trim();
          if (!cid) {
            delete merged[p];
          } else {
            if (!/^[a-z0-9][a-z0-9_-]{0,63}$/i.test(cid)) throw memoryError(`Invalid external memory connection id for profile "${p}".`);
            merged[p] = cid;
          }
        }
        next.externalProfileConnections = merged;
      }
      const hasAnyExternal = Boolean(next.externalConnectionId) || Object.keys(next.externalProfileConnections || {}).length > 0;
      if (next.mode === 'external' && !hasAnyExternal) {
        throw memoryError('Choose a connected external memory service for External Connection mode.');
      }
      await this._write(notes, next, { configOnly: true });
      this._notify({ action: 'config' });
      return normalizeConfig(next);
    });
  }

  /** Notes in a profile (see noteInProfile), best match first for a query, else pinned first and newest. */
  // `includeWaiting`: with pinnedOnly, also the notes that wait for a memory service (they are in no service yet).
  async list({ profile = 'all', includeGlobal = true, sharedOnly = false, pinnedOnly = false, includeWaiting = false, kind = '', tag = '', query = '', limit = 0, includeArchived = false } = {}) {
    const { notes } = await this._read();
    const wantKind = normalizeKind(kind);
    const wantTag = tag ? normalizeTags([tag])[0] || '' : '';
    const scoped = notes.filter((n) => (includeArchived || (!n.archived && !notYetValid(n)))
      && (!pinnedOnly || n.pinned || (includeWaiting && n.waitingFor))
      && (!wantKind || n.kind === wantKind)
      && (!wantTag || (Array.isArray(n.tags) && n.tags.includes(wantTag)))
      && noteInProfile(n, profile, { includeGlobal, sharedOnly }));
    return searchNotes(scoped, query, { limit, preferProfile: profile && profile !== 'all' ? normalizeProfileTag(profile) : '' }).map((n) => structuredClone(n));
  }

  async get(idOrKey, { profile = 'all', includeGlobal = true, sharedOnly = false } = {}) {
    const target = String(idOrKey || '').trim();
    if (!target) return null;
    const { notes } = await this._read();
    if (this._ledgerSyncedKey) {
      try {
        const candidates = findMemoryNotesByIdOrKeyInLedger(this.dir, target, slugifyKey(target))
          .filter((n) => !n.archived && !notYetValid(n) && noteInProfile(n, profile, { includeGlobal, sharedOnly }));
        const direct = candidates.find((n) => n.id === target)
          || candidates.find((n) => n.key === target)
          || candidates.find((n) => n.key === slugifyKey(target));
        if (direct) return direct;
      } catch {
        // Fall through to in-memory cached notes below.
      }
    }
    const live = notes.filter((n) => !n.archived && !notYetValid(n) && noteInProfile(n, profile, { includeGlobal, sharedOnly }));
    const direct = live.find((n) => n.id === target) || live.find((n) => n.key === target) || live.find((n) => n.key === slugifyKey(target));
    if (direct) return structuredClone(direct);
    const lower = target.toLowerCase();
    const byTitle = live.filter((n) => typeof n.title === 'string' && n.title.trim().toLowerCase() === lower);
    return byTitle.length === 1 ? structuredClone(byTitle[0]) : null;
  }

  /**
   * The live note that `save` updates for this input when the input has no id: the note with this `key` in
   * exactly this profile. A caller that must refuse some writes tests this note, not the first note with the key.
   */
  async noteForKey(input = {}) {
    const key = slugifyKey(input.key);
    if (!key) return null;
    const profile = profileFrom(input);
    const { notes } = await this._read();
    if (this._ledgerSyncedKey) {
      try {
        return findMemoryNoteForKeyInLedger(this.dir, key, profile);
      } catch {
        // Fall through to cached notes.
      }
    }
    const found = notes.find((n) => !n.archived && n.key === key && n.profile === profile) || null;
    return found ? structuredClone(found) : null;
  }

  /**
   * Saves a note: it updates the note with this `id` (or, without an id, the note with this `key` in the same
   * profile), else it adds one. Returns `{ memory, created }`.
   *
   * `mayUpdate(note)` gets the note that this save changes, inside the lock, and returns a reason to refuse
   * ('' = go on). The rule of a caller then applies to the note that really changes: a test before the save can
   * see another note with the same key, or the note of a moment before.
   *
   * `requireFact` (a note that a model writes) refuses new or changed text too short to state a fact (NOTE_TOO_SHORT).
   *
   * `refuseSimilar`: a new note close to a note of the same place is not saved; the answer is
   * `{ memory: null, created: false, notSaved: true, similar }`, so the caller changes that note or sends again.
   *
   * `input.editedBy` (an agent that changes a note with the owner's yes): the note keeps its writer (`writtenBy`,
   * `writerId`) and records `editedBy`. A save with a writer and no `editedBy` clears it.
   */
  async save(input = {}, { mayUpdate, requireFact = false, refuseSimilar = false } = {}) {
    const content = cleanContent(input.content);
    if (!content) throw memoryError('Memory content is required.');
    const title = cleanTitle(input.title);
    const key = slugifyKey(input.key);
    const rawTags = Array.isArray(input.tags) ? input.tags : typeof input.tags === 'string' ? input.tags.split(',') : [];
    // The values as sent: a key becomes small letters with hyphens (a token is then no longer seen), and the
    // source is kept as text that each reader of the note gets.
    if ([content, title, key, input.title, input.key, input.source, ...rawTags].some((v) => typeof v === 'string' && looksLikeSecret(v))) {
      throw memoryError('That looks like a secret. Capture it in the Vault with loop__handoff({ action: "capture_secret", ... }) (or loop__write for non-secret items), not in Memory.', 400, 'SECRET_IN_MEMORY');
    }
    const hasKind = input.kind !== undefined;
    const hasTags = input.tags !== undefined;
    const kind = hasKind ? normalizeKind(input.kind) : undefined;
    const tags = hasTags ? normalizeTags(input.tags) : undefined;
    const appendMode = input.append === true;
    const editedBy = typeof input.editedBy === 'string' ? input.editedBy.trim().slice(0, 80) : '';
    return this._withLock(async () => {
      const { notes, config } = await this._read({ mutable: true });
      const now = new Date().toISOString();
      const profile = profileFrom(input);
      const id = typeof input.id === 'string' ? input.id.trim() : '';
      const index = id
        ? notes.findIndex((n) => n.id === id)
        : key ? notes.findIndex((n) => !n.archived && n.key === key && n.profile === profile) : -1;
      if (id && index < 0) throw memoryError(`Memory "${id}" was not found.`, 404);
      if (index >= 0) {
        const old = notes[index];
        const refused = typeof mayUpdate === 'function' ? mayUpdate(old) : '';
        if (refused) throw memoryError(String(refused), 403, 'WRITE_REFUSED');
        const shortRefusal = requireFact && (appendMode || content !== old.content) ? tooShortForNote(content) : '';
        if (shortRefusal) throw memoryError(shortRefusal, 400, 'NOTE_TOO_SHORT');
        let nextContent = content;
        if (appendMode) {
          const combined = `${old.content}\n\n---\n[${now.slice(0, 10)}] ${content}`;
          if (combined.length > MAX_CONTENT_LEN) {
            throw memoryError(`Appending exceeds the ${MAX_CONTENT_LEN}-character limit (${combined.length} characters). Consolidate or edit the note instead.`, 400, 'CONTENT_TOO_LONG');
          }
          nextContent = cleanContent(combined);
        }
        const nextHistory = old.content !== nextContent
          ? [...(Array.isArray(old.history) ? old.history : []), { content: old.content, updatedAt: old.updatedAt, writtenBy: old.editedBy || old.writtenBy }].slice(-MAX_HISTORY)
          : old.history;
        // A title that came from the old content follows the new content.
        const derived = old.title === titleFrom(old.content);
        const next = normalizeNote({
          ...old,
          content: nextContent,
          ...(title ? { title } : derived ? { title: '' } : {}),
          // A key names one note. A change to the key of another note gets a number, as a new note does: two
          // notes with one key let a save by key change a note that the caller did not test.
          ...(key && key !== old.key ? { key: this._uniqueKey(notes.filter((n) => n !== old), key) } : {}),
          ...(input.profile !== undefined || input.profiles !== undefined || input.project !== undefined ? { profile, alsoIn: [] } : {}),
          ...(hasKind ? { kind } : {}),
          ...(hasTags ? { tags } : {}),
          ...(Array.isArray(nextHistory) && nextHistory.length ? { history: nextHistory } : {}),
          // Only the owner shares an old private note (`unshared: false` from the dashboard). The save of an
          // agent that names "global" does not.
          ...(typeof input.unshared === 'boolean' ? { unshared: input.unshared } : {}),
          ...(input.pinned !== undefined ? { pinned: Boolean(input.pinned), pinnedBy: input.pinnedBy } : {}),
          ...(editedBy
            ? { writtenBy: old.writtenBy, writerId: old.writerId, editedBy }
            : {
                writtenBy: String(input.writtenBy || old.writtenBy),
                // The id follows the label: a new writer with no id (the owner in the dashboard) clears it.
                writerId: input.writtenBy ? String(input.writerId || '') : old.writerId,
                editedBy: input.writtenBy ? '' : old.editedBy,
              }),
          archived: false,
          updatedAt: now,
        }, now);
        this._checkPinLimit(notes, next, index);
        notes[index] = next;
        await this._write(notes, config, { upsertNote: next });
        this._notify({ action: 'update', id: next.id, was: old, now: next });
        return { memory: next, created: false };
      }
      const shortRefusal = requireFact ? tooShortForNote(content) : '';
      if (shortRefusal) throw memoryError(shortRefusal, 400, 'NOTE_TOO_SHORT');
      // Many agents share one Memory. The same fact saved again is the note that holds it already; a near copy
      // is saved only when the caller does not refuse it (refuseSimilar), and the answer names the notes it is close to.
      const samePlace = notes.filter((n) => !n.archived && n.profile === profile);
      const wanted = comparableContent(content);
      const same = samePlace.find((n) => comparableContent(n.content) === wanted);
      if (same) {
        return {
          memory: same,
          created: false,
          deduplicated: true,
          hint: `This note exists already (id: ${same.id}), so nothing new was saved. To change it, update it by id.`,
        };
      }
      const similar = similarNotes(samePlace, content);
      if (refuseSimilar && similar.length > 0) return { memory: null, created: false, notSaved: true, similar };
      if (notes.filter((n) => !n.archived).length >= MAX_MEMORIES) {
        throw memoryError(`Memory is full (${MAX_MEMORIES} notes). Delete old notes first.`, 409, 'MEMORY_FULL');
      }
      const note = normalizeNote({
        key: key ? this._uniqueKey(notes, key) : '',
        title,
        content,
        profile,
        ...(hasKind ? { kind } : {}),
        ...(hasTags ? { tags } : {}),
        pinned: Boolean(input.pinned),
        pinnedBy: input.pinnedBy,
        writtenBy: input.writtenBy,
        writerId: input.writerId,
        source: input.source,
        ...(input.unshared === true ? { unshared: true } : {}),
        ...(typeof input.validUntil === 'string' ? { validUntil: input.validUntil } : {}),
        ...(typeof input.validFrom === 'string' ? { validFrom: input.validFrom } : {}),
        ...(typeof input.waitingFor === 'string' && input.waitingFor ? { waitingFor: input.waitingFor } : {}),
        createdAt: now,
        updatedAt: now,
      }, now);
      if (!key) note.key = this._uniqueKey(notes, note.key);
      this._checkPinLimit(notes, note, -1);
      notes.push(note);
      await this._write(notes, config, { upsertNote: note });
      this._notify({ action: 'create', id: note.id, now: note });
      return {
        memory: note,
        created: true,
        ...(similar.length > 0
          ? {
              similar,
              hint: `Saved. ${similar.length === 1 ? 'A similar note exists' : 'Similar notes exist'}: to keep one note per fact, update one by id, or add to it with data.append: true, and delete this one.`,
            }
          : {}),
      };
    });
  }

  _uniqueKey(notes, base) {
    let key = base;
    for (let n = 2; notes.some((m) => m.key === key); n += 1) key = `${base.slice(0, 60)}-${n}`;
    return key;
  }

  // Only a pin of the owner gives a note in full at startup (buildMemoryIndex), so only those take a place.
  // A pin that an agent asked for takes none: it must not use up the places of the owner.
  _checkPinLimit(notes, note, index) {
    if (!note.pinned || memoryPinnedBy(note) !== 'owner') return;
    const pinnedCount = notes.filter((n, i) => i !== index && n.pinned && !n.archived && memoryPinnedBy(n) === 'owner').length;
    if (pinnedCount >= MAX_PINNED_MEMORIES) {
      throw memoryError(`At most ${MAX_PINNED_MEMORIES} notes can be pinned. Unpin one first.`, 409, 'PIN_LIMIT');
    }
  }

  /** Changes the title, content, key, profile or pin of a note. `expectedUpdatedAt` refuses a stale edit. */
  async update(idOrKey, patch = {}, { expectedUpdatedAt } = {}) {
    const current = await this.get(idOrKey);
    if (!current) return null;
    if (expectedUpdatedAt && expectedUpdatedAt !== current.updatedAt) {
      throw memoryError('This note changed since you opened it. Reload and try again.', 409, 'STALE_MEMORY');
    }
    const p = patch && typeof patch === 'object' ? patch : {};
    const { memory } = await this.save({
      id: current.id,
      content: p.content !== undefined ? p.content : current.content,
      ...(p.title !== undefined ? { title: p.title } : {}),
      ...(p.key !== undefined ? { key: p.key } : {}),
      ...(p.kind !== undefined ? { kind: p.kind } : {}),
      ...(p.tags !== undefined ? { tags: p.tags } : {}),
      ...(p.append === true ? { append: true } : {}),
      ...(p.profile !== undefined || p.profiles !== undefined || p.project !== undefined ? { profile: profileFrom(p) } : {}),
      ...(p.pinned !== undefined ? { pinned: p.pinned, pinnedBy: p.pinnedBy } : {}),
      ...(typeof p.unshared === 'boolean' ? { unshared: p.unshared } : {}),
      ...(p.writtenBy ? { writtenBy: p.writtenBy, writerId: typeof p.writerId === 'string' ? p.writerId : '' } : {}),
    });
    return memory;
  }

  // `expectedUpdatedAt`: the pin is for the text that the caller saw. A note that changed after that is refused.
  async setPinned(idOrKey, pinned, { pinnedBy = 'owner', expectedUpdatedAt } = {}) {
    return this.update(idOrKey, { pinned: Boolean(pinned), pinnedBy }, { expectedUpdatedAt });
  }

  /** With `updatedAt`, a note that changed after that stays. */
  async remove(idOrKey, { updatedAt } = {}) {
    const target = String(idOrKey || '').trim();
    if (!target) return false;
    return this._withLock(async () => {
      const { notes, config } = await this._read({ mutable: true });
      const index = notes.findIndex((n) => (n.id === target || n.key === target) && (!updatedAt || n.updatedAt === updatedAt));
      if (index < 0) return false;
      const [gone] = notes.splice(index, 1);
      await this._write(notes, config, { deleteNoteId: gone.id });
      this._notify({ action: 'delete', id: gone.id, was: gone });
      return true;
    });
  }

  /**
   * Which notes wait to move to a memory service. change(note) gives the id of the service, '' for none, or undefined
   * for no change. Gives how many notes wait now.
   */
  async setWaiting(change) {
    return this._withLock(async () => {
      const { notes, config } = await this._read({ mutable: true });
      let waiting = 0;
      let changed = false;
      for (const [i, note] of notes.entries()) {
        const to = note.archived ? undefined : change(note);
        if (to !== undefined && to !== (note.waitingFor || '')) {
          notes[i] = normalizeNote({ ...note, waitingFor: to, moving: false });
          changed = true;
        }
        if (to && notes[i].waitingFor) waiting += 1;
      }
      if (changed) {
        await this._write(notes, config);
        this._notify({ action: 'update' });
      }
      return waiting;
    });
  }

  /** Loop sends a note that waits to its memory service, or (false) the service said no. */
  async setMoving(id, moving) {
    return this._withLock(async () => {
      const { notes, config } = await this._read({ mutable: true });
      const at = notes.findIndex((n) => n.id === id && n.waitingFor);
      if (at < 0) return;
      notes[at] = normalizeNote({ ...notes[at], moving });
      await this._write(notes, config);
    });
  }

  /** Brings a removed note back (lib/undo.mjs). Its key gets a number when another note has it now. */
  async putBack(removed) {
    return this._withLock(async () => {
      const { notes, config } = await this._read({ mutable: true });
      const note = normalizeNote(removed);
      if (!note) throw memoryError('Loop cannot read that note any more.', 409);
      if (notes.some((n) => n.id === note.id)) throw memoryError('That note is in Loop already.', 409, 'NOTE_EXISTS');
      if (!note.archived && notes.filter((n) => !n.archived).length >= MAX_MEMORIES) {
        throw memoryError(`Memory is full (${MAX_MEMORIES} notes). Remove old notes first.`, 409, 'MEMORY_FULL');
      }
      note.key = this._uniqueKey(notes, note.key);
      try {
        this._checkPinLimit(notes, note, -1);
      } catch {
        // All places for pinned notes are taken: it comes back without its pin.
        note.pinned = false;
        delete note.pinnedBy;
      }
      notes.push(note);
      await this._write(notes, config, { upsertNote: note });
      this._notify({ action: 'create', id: note.id, now: note });
      return note;
    });
  }

  /** A deleted profile came back (lib/undo.mjs): the notes that stripProfile took out of it, as they were. */
  async rejoinProfile(profileId, places) {
    return this._withLock(async () => {
      const { notes, config } = await this._read({ mutable: true });
      let updated = 0;
      for (const was of places) {
        const note = notes.find((n) => n.id === was.id);
        const left = placesWithout(was, profileId);
        // A note that the person moved since then stays where it is.
        if (!note || note.profile !== left.profile || String(note.alsoIn || []) !== String(left.alsoIn)) continue;
        placeNote(note, was);
        updated += 1;
      }
      if (updated) {
        await this._write(notes, config);
        this._notify({ action: 'update' });
      }
      return { updated };
    });
  }

  /**
   * A profile was deleted. Notes of only that profile keep its id, so they show only in the owner's whole
   * workspace view (never in another profile, never widened to global). Legacy notes in several profiles drop it.
   */
  async stripProfile(profileId) {
    const id = normalizeProfileTag(profileId);
    if (!id || id === 'all') return { updated: 0 };
    return this._withLock(async () => {
      const { notes, config } = await this._read({ mutable: true });
      let updated = 0;
      for (const note of notes) {
        const left = placesWithout(note, id);
        if (left.profile === note.profile && left.alsoIn.length === (note.alsoIn?.length || 0)) continue;
        placeNote(note, left);
        updated += 1;
      }
      if (updated) await this._write(notes, config);
      return { updated };
    });
  }
}
