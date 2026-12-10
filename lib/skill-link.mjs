// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// A skill from a link: a folder or a file on GitHub, a SKILL.md on another site, or a site that has one.
//
// Loop reads its text, the person reads it on the page, and only then it is kept (POST /api/skills). Nothing of it
// runs. The text is of a stranger: it goes through scanBundleText, as the text of a shared link does.

import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createGunzip } from 'node:zlib';
import { parsePublicHttpsUrl } from './outbound-policy.mjs';
import { scanBundleText } from './profile-import.mjs';
import { parseFrontmatter } from './skills.mjs';

const MAX_TEXT = 200 * 1024; // of a skill, with the files of its folder
const MAX_FILES = 20; // of its folder, beside SKILL.md
const MAX_FILE = 64 * 1024;
const MAX_ARCHIVE = 40 * 1024 * 1024; // of a repository, as GitHub sends it
const MAX_UNPACKED = 64 * 1024 * 1024;
const MAX_ENTRIES = 8192; // files and folders of a repository: an archive of 1 MB can hold a million empty files
const MAX_HELD = 4 * 1024 * 1024; // what Loop keeps in memory while it looks through a repository
const MAX_PATH_BYTES = 2 * 1024 * 1024; // the bytes of all paths in an archive (a path can be long)
const MAX_CHOICES = 60; // skills of one repository
const MAX_HOPS = 4;
const TIMEOUT_MS = 25_000;
const MAX_READS = 30; // of one workspace in ten minutes

const fail = (status, code, message) => Object.assign(new Error(message), { status, code });
const noSkill = () => fail(404, 'NO_SKILL', 'There is no skill at this link. Loop looked for a SKILL.md file.');
const tooLarge = () => fail(413, 'SKILL_TOO_LARGE', 'This skill is too large. Loop reads up to 200 KB of text.');
const notPublic = () => fail(400, 'LINK_NOT_PUBLIC', 'Loop reads only public links.');
const noAnswer = () => fail(502, 'LINK_DOWN', 'This site does not answer. Try again in a minute.');

const reads = new Map(); // workspace → when it read a link
/** False when this workspace read too many links just now. */
export function mayReadLink(workspace, now = Date.now()) {
  const times = (reads.get(workspace) || []).filter((at) => now - at < 600_000);
  if (times.length >= MAX_READS) return false;
  if (reads.size > 5000) reads.clear();
  reads.set(workspace, [...times, now]);
  return true;
}

/** Where a kept skill says that it is from (POST /api/skills): { source, provenance }, or {} for no public link. */
export function placeOfLink(link) {
  let url = null;
  try { url = parsePublicHttpsUrl(String(link ?? '')); } catch { return {}; }
  const site = url.hostname.replace(/^www\./, '');
  return { source: `From ${site}`, provenance: { kind: 'link', source: site, sourceUrl: `${url.origin}${url.pathname}` } }; // what comes after the ? can be a key
}

/**
 * Reads the skill of a link: { skill: { called, content, files: [{ path, text }], left, flags, url } }, or the skills
 * of a place that has several: { skills: [{ name, description, url }] }.
 *   left: how many files of its folder Loop leaves out (null = it could not look)   flags: as in scanBundleText
 * `policy` is the outbound policy of this Loop (createOutboundPolicy). Throws an error with a status and a code.
 */
export async function readSkillLink(link, { policy, signal = AbortSignal.timeout(TIMEOUT_MS) }) {
  const given = String(link ?? '').trim().replace(/#.*$/, '');
  let url;
  try {
    url = parsePublicHttpsUrl(/^https?:\/\//i.test(given) ? given.replace(/^http:/i, 'https:') : `https://${given}`);
  } catch {
    throw notPublic();
  }
  const get = getter(policy, signal);
  const place = gitHubPlace(url);
  return place ? fromGitHub(place, get) : fromSite(url, get);
}

/* ---------- the network ---------- */

async function dropBody(res) {
  try { await res?.body?.cancel?.(); } catch { /* already closed */ }
}

// get(url, max): the answer of a public address, of at most `max` bytes. Each hop of a redirect is checked again.
function getter(policy, signal) {
  return async (url, max) => {
    let at = String(url);
    try {
      for (let hop = 0; hop < MAX_HOPS; hop += 1) {
        const ask = policy.createFetchForUrl(at, { requirePublic: true, returnRedirect: true, maxResponseBytes: max });
        const res = await ask(at, { signal, headers: { accept: 'text/markdown, text/plain, */*;q=0.5' } });
        if (res.status < 300 || res.status >= 400) return res;
        const location = res.headers.get('location') || '';
        await dropBody(res);
        at = new URL(location, at).href;
      }
    } catch (err) {
      throw whyNot(err);
    }
    throw noAnswer();
  };
}
const whyNot = (err) => {
  const text = String(err?.message || '');
  if (err?.status) return err;
  if (/maximum allowed size/.test(text)) return tooLarge();
  return /public|itself|approved|origin/i.test(text) ? notPublic() : noAnswer();
};

// The text of an answer, or null: not there, or not a text.
async function textOf(res) {
  if (res.status !== 200) {
    await dropBody(res);
    return null;
  }
  try { return asText(Buffer.from(await res.arrayBuffer())); } catch (err) { throw whyNot(err); }
}
function asText(buffer) {
  if (buffer.includes(0)) return null;
  try { return new TextDecoder('utf-8', { fatal: true }).decode(buffer); } catch { return null; }
}

/* ---------- a site ---------- */

const hasHead = (text) => { const { name, description } = parseFrontmatter(text); return Boolean(name || description); };
const isPage = (text) => /^\s*(?:<|[{[])/.test(text); // HTML or JSON

async function fromSite(url, get) {
  const file = url.pathname.split('/').at(-1);
  const isFile = /\.[a-z0-9]{1,8}$/i.test(file);
  const isMarkdown = /\.(?:md|markdown)$/i.test(file);
  const own = url.hostname === 'gist.github.com' ? `${url.origin}${url.pathname.replace(/\/$/, '')}/raw` : url.href;
  const skill = (content, at) => ({ skill: skillOf({ content, called: calledIn(new URL(at)), url: at, hosts: [url.hostname] }) });

  let problem = null;
  const read = async (at) => textOf(await get(at, MAX_TEXT + 1));
  try {
    const text = await read(own);
    if (text?.trim() && !isPage(text) && (hasHead(text) || isMarkdown || /^\s*# /.test(text))) return skill(text, url.href);
  } catch (err) {
    if (isMarkdown || err.status !== 413) throw err;
    problem = err; // a large web page is not a skill, but the site can have one
  }
  const folder = isFile ? null : `${url.origin}${url.pathname.replace(/\/$/, '')}/SKILL.md`;
  for (const at of new Set([folder, `${url.origin}/SKILL.md`, `${url.origin}/skill.md`].filter(Boolean))) {
    const text = await read(at).catch(() => null);
    if (text && hasHead(text)) return skill(text, at); // some sites answer every address with the same page
  }
  if (problem && !isFile) problem = null;
  throw problem || noSkill();
}

/** The name of a file or of its folder: "/skills/pdf/SKILL.md" → "pdf". */
function calledIn(url) {
  const parts = url.pathname.split('/').filter(Boolean).map((part) => { try { return decodeURIComponent(part); } catch { return part; } });
  const last = (parts.at(-1) || '').replace(/\.[^.]+$/, '');
  return (/^(?:skill|raw)$/i.test(last) ? parts.at(-2) : last) || url.hostname.replace(/^www\./, '').split('.')[0];
}

/* ---------- GitHub ---------- */

const NAME = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$/;

/** { owner, repo, ref, path: [], file, named } for a link to a place on GitHub, or null. */
function gitHubPlace(url) {
  let parts;
  try { parts = url.pathname.split('/').filter(Boolean).map(decodeURIComponent); } catch { return null; }
  const [owner = '', repository = '', ...rest] = parts;
  const repo = repository.replace(/\.git$/, '');
  if (!NAME.test(owner) || !NAME.test(repo) || parts.some((part) => /[/\\\0]/.test(part) || part === '..')) return null;
  const at = (words, more) => { // "main/skills/pdf", "refs/heads/main/skills/pdf"
    const ref = words[0] === 'refs' && words.length > 2 ? 2 : 0;
    return { owner, repo, ref: words[ref], path: words.slice(ref + 1), file: false, named: '', ...more };
  };
  switch (url.hostname.replace(/^www\./, '')) {
    case 'github.com':
      if (!rest.length) return at(['HEAD']);
      return ['tree', 'blob', 'raw'].includes(rest[0]) && rest[1] ? at(rest.slice(1), { file: rest[0] !== 'tree' && rest.length > 2 }) : null;
    case 'raw.githubusercontent.com': return rest.length > 1 ? at(rest, { file: true }) : null;
    case 'skills.sh': return rest.length < 2 ? at(['HEAD'], { named: rest[0] || '' }) : null; // a list of skills that are on GitHub
    default: return null;
  }
}

async function fromGitHub({ owner, repo, ref, path, file, named }, get) {
  const rawUrl = (parts) => `https://raw.githubusercontent.com/${[owner, repo, ref, ...parts].map(encodeURIComponent).join('/')}`;
  const pageUrl = (dir) => `https://github.com/${[owner, repo, 'tree', ref, ...dir.split('/').filter(Boolean)].map(encodeURIComponent).join('/')}`;
  const made = (given) => ({ skill: skillOf({ hosts: ['github.com', 'raw.githubusercontent.com'], ...given }) });

  if (file && !isSkillFile(path.at(-1))) {
    const content = /\.(?:md|markdown|txt)$/i.test(path.at(-1)) ? await textOf(await get(rawUrl(path), MAX_TEXT + 1)) : null;
    if (!content?.trim()) throw noSkill();
    return made({ content, called: path.at(-1).replace(/\.[^.]+$/, ''), url: rawUrl(path) });
  }

  const folder = (file ? path.slice(0, -1) : path).join('/');
  let tree = null;
  try {
    const res = await get(`https://codeload.github.com/${owner}/${repo}/tar.gz/${encodeURIComponent(ref)}`, MAX_ARCHIVE);
    if (res.status === 200) tree = await unpack(res.body, folder);
    else await dropBody(res);
  } catch { /* the repository is too large, or GitHub is slow: SKILL.md alone */ }
  if (!tree) {
    const at = file ? path : [...path, 'SKILL.md'];
    const content = await textOf(await get(rawUrl(at), MAX_TEXT + 1));
    if (!content?.trim()) throw noSkill();
    return made({ content, called: folder.split('/').at(-1) || repo, left: null, url: pageUrl(folder) });
  }

  const skills = tree.skills.map(({ dir, content }) => ({ dir, content, ...parseFrontmatter(content) }));
  const calledSo = (s) => s.dir.split('/').at(-1) === named || s.name === named;
  const one = skills.find((s) => s.dir === folder && !named) || (skills.length === 1 ? skills[0] : skills.find((s) => named && calledSo(s)));
  if (one) return made({ ...folderOf(one, tree, skills), content: one.content, called: one.dir.split('/').at(-1) || repo, url: pageUrl(one.dir) });
  if (!skills.length) throw noSkill();
  return {
    skills: skills.slice(0, MAX_CHOICES).map(({ dir, name, description }) => ({
      name: String(name || dir.split('/').at(-1) || repo).slice(0, 80), description: String(description || '').slice(0, 300), url: pageUrl(dir),
    })),
  };
}

const isSkillFile = (name) => /^skill\.md$/i.test(name);
const isHidden = (path) => path.split('/').some((part) => part.startsWith('.') || part === 'node_modules' || part === '__pycache__');
const HAS_FILES = /^(?:scripts|references|reference|assets|templates|examples|resources)\//;

/** The files of the folder of a skill that come with it, the ones that its text names first: { files, left }. */
function folderOf({ dir, content }, tree, skills) {
  const top = dir ? `${dir}/` : '';
  const others = skills.filter((s) => s.dir !== dir && s.dir.startsWith(top)).map((s) => `${s.dir}/`);
  const named = (path) => content.includes(path);
  const all = [...tree.files.keys(), ...tree.skipped]
    .filter((path) => path.startsWith(top) && !others.some((other) => path.startsWith(other)))
    .map((path) => ({ path: path.slice(top.length), buffer: tree.files.get(path) }))
    .filter(({ path }) => !isSkillFile(path) && !isHidden(path) && (dir || named(path) || HAS_FILES.test(path))) // the folder of a whole repository holds more than its skill
    .sort((a, b) => named(b.path) - named(a.path) || a.path.localeCompare(b.path));
  const files = [];
  let room = MAX_TEXT - Buffer.byteLength(content);
  for (const { path, buffer } of all) {
    const text = buffer && buffer.length <= room && files.length < MAX_FILES ? asText(buffer) : null;
    if (text === null) continue;
    room -= buffer.length;
    files.push({ path, text });
  }
  return { files, left: all.length - files.length };
}

/**
 * Looks through a .tar.gz of GitHub: { skills: [{ dir, content }], files: Map of path → its bytes, skipped: Set }, in `folder`.
 * A file that Loop does not keep is recorded in `skipped`: its path alone says later that the folder of a skill has
 * more files (`left`). The entries and path bytes have limits (MAX_ENTRIES, MAX_PATH_BYTES); over them, the repository
 * is too large, and the caller reads SKILL.md alone.
 */
async function unpack(body, folder) {
  const top = folder ? `${folder}/` : '';
  const skills = [];
  const files = new Map();
  const skipped = new Set(); // paths only, bounded by MAX_ENTRIES and MAX_PATH_BYTES
  let held = 0;
  // The first part of each path is the name of the repository.
  const inside = (path) => path.slice(path.indexOf('/') + 1);
  await eachFile(body, {
    wants: (path, size) => inside(path).startsWith(top) && size <= (isSkillFile(path.split('/').at(-1)) ? MAX_TEXT : MAX_FILE) && held + size <= MAX_HELD,
    saw: (path) => { if (inside(path).startsWith(top) && !files.has(inside(path))) skipped.add(inside(path)); },
    take: (full, buffer) => {
      const path = inside(full);
      held += buffer.length;
      skipped.delete(path);
      files.set(path, buffer);
      if (!isSkillFile(path.split('/').at(-1)) || /(?:^|\/)(?:\.git|node_modules)\//.test(path)) return;
      const content = asText(buffer);
      if (content?.trim()) skills.push({ dir: path.split('/').slice(0, -1).join('/'), content });
    },
  });
  skills.sort((a, b) => a.dir.localeCompare(b.dir));
  return { skills, files, skipped };
}

/**
 * Reads a .tar.gz from start to end: take(path, bytes) for a file that wants(path, size), saw(path) for another one.
 * It stops with tooLarge() after MAX_UNPACKED bytes, MAX_ENTRIES files and folders, or MAX_PATH_BYTES of path text.
 */
async function eachFile(body, { wants, take, saw }) {
  let total = 0;
  let entries = 0;
  let pathBytes = 0;
  let long = ''; // a name that is too long for the head of its file comes before it
  await pipeline(Readable.fromWeb(body), createGunzip(), async (bytes) => {
    const chunks = bytes[Symbol.asyncIterator]();
    let chunk = Buffer.alloc(0);
    // Consume each byte once, copying only headers and file bodies we intend to retain.
    async function read(size, target) {
      let offset = 0;
      while (offset < size) {
        if (!chunk.length) {
          const next = await chunks.next();
          if (next.done) {
            if (!offset) return false;
            throw noSkill();
          }
          chunk = next.value;
          total += chunk.length;
          if (total > MAX_UNPACKED) throw tooLarge();
        }
        const n = Math.min(chunk.length, size - offset);
        if (target) chunk.copy(target, offset, 0, n);
        chunk = chunk.subarray(n);
        offset += n;
      }
      return true;
    }
    const header = Buffer.alloc(512);
    const word = (from, size) => header.toString('utf8', from, from + size).replace(/\0[\s\S]*$/, '');
    while (await read(512, header)) {
      if (!header[0]) continue; // the end
      const size = parseInt(word(124, 12), 8) || 0;
      const kind = String.fromCharCode(header[156] || 48);
      const path = long || [word(345, 155), word(0, 100)].filter(Boolean).join('/');
      pathBytes += Buffer.byteLength(path);
      if (++entries > MAX_ENTRIES || pathBytes > MAX_PATH_BYTES || size < 0 || size > MAX_UNPACKED - 512) throw tooLarge();
      const names = (kind === 'x' || kind === 'L') && size < 16384;
      const data = names || (kind === '0' && wants(path, size)) ? Buffer.alloc(size) : null;
      if (!await read(size, data) || !await read((512 - size % 512) % 512)) throw noSkill();
      if (names) {
        if (kind === 'x') long = /(?:^|\n)\d+ path=([^\n]*)\n/.exec(data.toString('utf8'))?.[1] || long;
        else long = data.toString('utf8').replace(/\0[\s\S]*$/, '');
      } else {
        if (kind === '0') {
          if (data) take(path, data);
          else saw(path);
        }
        if (kind !== 'g') long = '';
      }
    }
  });
}

/* ---------- the skill ---------- */

function skillOf({ content, called, files = [], left = 0, url, hosts }) {
  if (Buffer.byteLength(content) > MAX_TEXT) throw tooLarge();
  const flags = new Map();
  const scan = (input) => {
    const { text, flags: found } = scanBundleText(input, hosts, { paths: false });
    for (const flag of found) {
      const was = flags.get(flag.code);
      flags.set(flag.code, {
        ...was, ...flag,
        ...(flag.count ? { count: flag.count + (was?.count || 0) } : {}),
        ...(flag.hosts ? { hosts: [...new Set([...(was?.hosts || []), ...flag.hosts])].slice(0, 10) } : {}),
      });
    }
    return text;
  };
  return { called, content: scan(content), files: files.map(({ path, text }) => ({ path, text: scan(text) })), left, flags: [...flags.values()], url };
}
