// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The skills and the notes that agent apps keep on this computer, for the person to bring into Loop. Loop only reads
// these files: a request names an id of the list and never a path, and Loop follows no link out of a folder.
//
// `here` is { dir, skillStore, memoryStore, home?, env? }: the data folder and the stores of the workspace, and the home
// folder and the environment of the person.

import { createHash } from 'node:crypto';
import { lstat, readdir, readFile, realpath } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { resolveAgentConfigDir } from './agents/manifest.mjs';
import { atomicWriteFile, createWriteQueue } from './json-file-store.mjs';
import { MAX_CONTENT_LEN, MAX_MEMORIES, looksLikeSecret, normalizeNote } from './memory.mjs';
import { discoverSkillSources, parseFrontmatter } from './skills.mjs';

const MAX_FILE_BYTES = 64 * 1024;
const MAX_FOLDERS = 300;
// The notes that came in: { <key of the note>: { note: <its id in Loop>, text: <hash> } }. A note that the person
// changed or removed in Loop is then not offered again, and a file that changed changes its note.
const RECORD = 'on-this-mac.json';

const oneByOne = createWriteQueue(); // two clicks bring nothing in twice
const hash = (text) => createHash('sha256').update(text).digest('hex').slice(0, 16);

/** What Loop does not have yet: { skills: [{ id, name, description, agent }], notes: [{ id, title, agent, count }] }. */
export async function listOnThisMac(here) {
  const { skills, groups } = await find(here);
  return {
    skills: skills.map((s) => ({ id: s.key, name: s.name.slice(0, 120), description: s.description.slice(0, 500), agent: s.sourceLabel.replace(/ \(.*\)$/, '') })),
    // `secrets`: the notes that stay out, because they look like a secret.
    notes: groups.map(({ id, title, agent, notes, secrets }) => ({ id, title, agent, count: notes.length, ...(secrets ? { secrets } : {}) })),
  };
}

/** Brings skills and groups of notes in, by their ids: { skills: [the saved skills], notes: <how many>, problem }. */
export function addFromThisMac(here, wanted) {
  return oneByOne(() => add(here, wanted));
}

async function add(here, wanted) {
  const { dir, skillStore, memoryStore } = here;
  const { skills, groups, record } = await find(here);
  const added = { skills: [], notes: 0, problem: null };
  const failed = (err) => { added.problem ||= err; };

  for (const s of skills.filter((one) => wanted.skills.includes(one.key))) {
    await skillStore.saveFromDir(s.id, s.resolvedPath, { source: s.sourceLabel }).then((skill) => added.skills.push(skill), failed);
  }
  for (const group of groups.filter((one) => wanted.notes.includes(one.id))) {
    for (const note of group.notes) {
      if (added.problem?.code === 'MEMORY_FULL') break;
      await saveNote(memoryStore, note, record[note.key], group.agent).then((id) => {
        record[note.key] = { note: id, text: hash(note.content) };
        added.notes += 1;
      }, failed);
    }
  }
  if (added.notes) await atomicWriteFile(path.join(dir, RECORD), JSON.stringify({ notes: record }));
  return added;
}

async function saveNote(memoryStore, { title, content }, before, agent) {
  if (before) {
    try {
      // The words of the file are new. Its note gets them, but not when somebody changed that note in Loop.
      const same = (note) => (!note.archived && hash(note.content) === before.text ? '' : 'It changed in Loop.');
      return (await memoryStore.save({ id: before.note, content, writtenBy: 'Owner' }, { mayUpdate: same })).memory.id;
    } catch (err) {
      if (![403, 404].includes(err.status)) throw err;
    }
  }
  return (await memoryStore.save({ title, content, source: agent, writtenBy: 'Owner' })).memory.id;
}

async function find(here) {
  const { dir, skillStore, memoryStore, home = os.homedir(), env = process.env } = here;
  const [found, groups, inLoop, record] = await Promise.all([
    discoverSkillSources(skillStore, { home, env }),
    noteGroups({ home, env }),
    memoryStore.list({ includeArchived: true }),
    readFile(path.join(dir, RECORD), 'utf8').then((text) => JSON.parse(text).notes || {}).catch(() => ({})),
  ]);
  const has = new Set(inLoop.flatMap((n) => [n.content, ...(n.history || []).map((h) => h.content)]));
  let left = MAX_MEMORIES;
  for (const group of groups) {
    group.secrets = 0;
    group.notes = group.notes.flatMap((raw) => {
      const note = normalizeNote(raw); // as Loop keeps it
      if (!note || has.has(note.content) || record[raw.key]?.text === hash(note.content)) return [];
      has.add(note.content);
      if (looksLikeSecret(note.title) || looksLikeSecret(note.content)) {
        group.secrets += 1;
        return [];
      }
      left -= 1;
      return left < 0 ? [] : [{ key: raw.key, title: note.title, content: note.content }];
    });
  }
  return {
    // The files that Loop itself puts there (lib/skill-stubs.mjs) are no skills of the person.
    skills: found.sources.flatMap((s) => s.skills).filter((s) => s.status === 'new' && !s.resolvedPath.split(path.sep).join('/').includes('/.loop/agent-files/')),
    groups: groups.filter((g) => g.notes.length),
    record,
  };
}

/* ---------------- The notes of each agent app ---------------- */

async function noteGroups(at) {
  const all = await Promise.all([claudeCode(at), codex(at), gemini(at), hermes(at)].map((one) => one.catch(() => [])));
  return all.flat();
}

// Claude Code: a folder for each project, with one file for each note. MEMORY.md is the list of them, with titles.
async function claudeCode(at) {
  const base = resolveAgentConfigDir('claude-code', at);
  if (!base) return [];
  const [realBase, root] = await Promise.all([
    realpath(base),
    realpath(path.join(base, 'projects')),
  ]);
  if (!isStrictlyWithin(root, realBase)) return [];
  const groups = [];
  let files = 0;
  for (const project of (await entries(root)).filter((e) => e.isDirectory()).slice(0, MAX_FOLDERS)) {
    const projectDir = path.join(root, project.name);
    const dir = path.join(projectDir, 'memory');
    const titles = new Map([...(await textOf(path.join(dir, 'MEMORY.md'), projectDir)).matchAll(/\[([^[\]\n]+)\]\(([^()\s]+\.md)\)/g)].map(([, title, file]) => [file, title]));
    const notes = [];
    for (const { name } of (await entries(dir)).filter((e) => e.isFile() && e.name.endsWith('.md') && e.name !== 'MEMORY.md')) {
      if ((files += 1) > MAX_MEMORIES) break;
      const text = await textOf(path.join(dir, name), projectDir);
      const head = parseFrontmatter(text);
      const body = text.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n?/, '').trim();
      notes.push(...inParts(`claude-code/${project.name}/${name}`, titles.get(name) || inWords(head.name || name), body || head.description));
    }
    groups.push({ id: `claude-code-${hash(project.name)}`, agent: 'Claude Code', title: folderTitle(project.name, at.home), notes });
  }
  return groups;
}

// Codex: what it learned about the person, in the first parts of its summary. The rest of it is about its own work.
async function codex(at) {
  const base = resolveAgentConfigDir('codex', at);
  if (!base) return [];
  const text = await textOf(path.join(base, 'memories', 'memory_summary.md'), base);
  const notes = text.split(/^## /m).slice(1).flatMap((part) => {
    const [title, ...lines] = part.split('\n');
    return /^(user profile|user preferences|general tips)$/i.test(title.trim()) ? inParts(`codex/${title.trim()}`, title.trim(), lines.join('\n').trim()) : [];
  });
  return [{ id: 'codex', agent: 'Codex', title: 'What Codex knows about you', notes }];
}

// Gemini CLI: one line for each thing that it was told to remember, at the end of its GEMINI.md.
async function gemini(at) {
  const base = resolveAgentConfigDir('gemini', at);
  if (!base) return [];
  const text = (await textOf(path.join(base, 'GEMINI.md'), base)).replace(/\r\n/g, '\n');
  const [, after = ''] = text.split(/^## Gemini Added Memories[ \t]*$/m);
  const lines = [];
  for (const line of after.split(/^#{1,2} /m)[0].split('\n')) {
    const [, item] = /^[-*]\s+(.*)$/.exec(line) || [];
    if (item) lines.push(item);
    else if (lines.length && /^\s+\S/.test(line)) lines[lines.length - 1] += `\n${line.trim()}`;
  }
  return [{ id: 'gemini', agent: 'Gemini CLI', title: 'What you told Gemini CLI to remember', notes: lines.flatMap((line) => inParts(`gemini/${hash(line)}`, '', line)) }];
}

// Hermes: two files, with a line "§" between two notes.
async function hermes(at) {
  const base = resolveAgentConfigDir('hermes', at);
  if (!base) return [];
  const dir = path.join(base, 'memories');
  const texts = await Promise.all(['USER.md', 'MEMORY.md'].map((file) => textOf(path.join(dir, file), base)));
  const notes = texts.flatMap((text) => text.split(/^[ \t]*§[ \t]*\r?$/m)).map((one) => one.trim()).filter(Boolean);
  return [{ id: 'hermes', agent: 'Hermes', title: 'What Hermes remembers', notes: notes.flatMap((one) => inParts(`hermes/${hash(one)}`, '', one)) }];
}

/* ---------------- Files and texts ---------------- */

function isStrictlyWithin(child, parent) {
  const rel = path.relative(parent, child);
  return Boolean(rel) && !rel.startsWith('..') && !path.isAbsolute(rel);
}

/** What is in a folder. Nothing for a link to a folder. */
async function entries(dir) {
  if (!(await lstat(dir).catch(() => null))?.isDirectory()) return [];
  const all = await readdir(dir, { withFileTypes: true });
  return all.sort((a, b) => a.name.localeCompare(b.name));
}

/** The text of a file inside `baseDir`. '' for a link, an escaped parent, a large file, and for one that is not text. */
async function textOf(file, baseDir) {
  const info = await lstat(file).catch(() => null);
  if (!info?.isFile() || info.size > MAX_FILE_BYTES) return '';
  if (!baseDir) return '';
  const [realBase, realFile] = await Promise.all([
    realpath(baseDir).catch(() => null),
    realpath(file).catch(() => null),
  ]);
  if (!realBase || !realFile || !isStrictlyWithin(realFile, realBase)) return '';
  const text = await readFile(realFile, 'utf8').catch(() => '');
  return text.includes('\0') ? '' : text;
}

/** The text as notes: more than one when it is too long for one, cut between two paragraphs. */
function inParts(key, title, text) {
  const parts = [];
  let rest = text.trim();
  while (rest) {
    let end = rest.length;
    if (end > MAX_CONTENT_LEN) {
      const head = rest.slice(0, MAX_CONTENT_LEN);
      end = [head.lastIndexOf('\n\n'), head.lastIndexOf('\n')].find((at) => at > MAX_CONTENT_LEN / 2) || MAX_CONTENT_LEN;
    }
    parts.push(rest.slice(0, end));
    rest = rest.slice(end).trim();
  }
  return parts.map((content, i) => ({ key: hash(`${key}#${i}`), title: title && i ? `${title} (${i + 1})` : title, content }));
}

/** "my-first-note.md" → "My first note". A name with spaces is words already. */
function inWords(name) {
  const text = /\s/.test(name) ? name : name.replace(/\.md$/i, '').replace(/[-_]+/g, ' ').trim();
  return text.charAt(0).toUpperCase() + text.slice(1);
}

const USUAL_FOLDERS = /^(?:(?:documents|desktop|downloads|developer|dev|code|projects|repos|src|github|sites|work)-+(?=.))+/i;

/** "-Users-sam-Documents-Dev-shop" → "From the folder shop". Claude Code writes "-" for each "/" of the path. */
function folderTitle(name, home = os.homedir()) {
  const mine = home.replace(/[^a-z0-9]/gi, '-');
  if (name === mine) return 'From your home folder';
  const folder = (name.startsWith(`${mine}-`) ? name.slice(mine.length) : name).replace(/^-+/, '').replace(USUAL_FOLDERS, '');
  return `From the folder ${folder.slice(0, 60)}`;
}
