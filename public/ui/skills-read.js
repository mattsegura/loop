// Finds the skills in what a person drops or chooses: a SKILL.md, another text, a folder or a .zip. The small text
// files of a folder come with its skill; the others stay out. Nothing in these files runs, and nothing leaves this page.

const MAX_TEXT = 256 * 1024; // what Loop takes for one skill
const MAX_ZIP = 60 * 1024 * 1024;
const MAX_FILES = 3000;
// The files that come with a skill: as many as with the skill of a link (lib/skill-link.mjs).
const WITH = { files: 20, file: 64 * 1024, all: 200 * 1024 };
const HIDDEN = /(^|\/)(\.[^/]*|__MACOSX|node_modules)(\/|$)/;

class TooLarge extends Error {}

const ofFile = (path, get) => ({
  path,
  get,
  async read() {
    const file = await get();
    if (file.size > MAX_TEXT) throw new TooLarge();
    return file.text();
  },
});

/** The files that a person chose in a dialog. */
export const chosen = (files) => [...files].map((file) => ofFile(file.webkitRelativePath || file.name, async () => file));

/** The files of a drop, with all that is in its folders. Call it in the drop event itself. */
export function dropped(transfer) {
  const entries = [...(transfer.items || [])].map((item) => item.webkitGetAsEntry?.()).filter(Boolean);
  const files = chosen(transfer.files);
  return entries.some((entry) => entry.isDirectory) ? open(entries, [], 0) : Promise.resolve(files);
}
async function open(entries, out, depth) {
  for (const entry of entries) {
    const path = entry.fullPath.replace(/^\//, '');
    if (out.length >= MAX_FILES || HIDDEN.test(path)) continue;
    if (entry.isFile) out.push(ofFile(path, () => new Promise((ok, no) => { entry.file(ok, no); })));
    else if (depth < 10) {
      const reader = entry.createReader();
      for (;;) { // a folder gives 100 things at a time
        const part = await new Promise((ok, no) => { reader.readEntries(ok, no); });
        if (!part.length) break;
        await open(part, out, depth + 1);
      }
    }
  }
  return out;
}

async function textOf(stream) {
  const reader = stream.getReader();
  const parts = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_TEXT) { reader.cancel().catch(() => {}); throw new TooLarge(); }
    parts.push(value);
  }
  return new Blob(parts).text();
}
/** The files in a .zip, from the list at its end. */
async function unzip(file) {
  if (file.size > MAX_ZIP) throw new TooLarge();
  const view = new DataView(await file.arrayBuffer());
  const u16 = (at) => view.getUint16(at, true);
  const u32 = (at) => view.getUint32(at, true);
  let end = view.byteLength - 22;
  while (end >= 0 && u32(end) !== 0x06054b50) end -= 1;
  if (end < 0) throw new Error('This is not a zip file.');
  const out = [];
  let at = u32(end + 16);
  for (let left = u16(end + 10); left > 0 && u32(at) === 0x02014b50; left -= 1) {
    const [method, packed, name, start] = [u16(at + 10), u32(at + 20), u16(at + 28), u32(at + 42)];
    const path = new TextDecoder().decode(new Uint8Array(view.buffer, at + 46, name));
    at += 46 + name + u16(at + 30) + u16(at + 32);
    if (path.endsWith('/') || HIDDEN.test(path)) continue;
    out.push({
      path,
      read: () => {
        const from = start + 30 + u16(start + 26) + u16(start + 28);
        const stream = file.slice(from, from + packed).stream();
        return textOf(method === 8 ? stream.pipeThrough(new DecompressionStream('deflate-raw')) : stream);
      },
    });
  }
  return out;
}

/** The text files of a folder that come with its skill, the ones that its text names first. */
async function filesWith(content, all) {
  const files = [];
  let room = WITH.all - new Blob([content]).size;
  const named = (f) => content.includes(f.path);
  for (const f of all.sort((a, b) => named(b) - named(a) || a.path.localeCompare(b.path))) {
    if (files.length >= WITH.files) break;
    const text = await f.read().catch(() => '');
    const size = new Blob([text]).size;
    if (!text || /[\0\uFFFD]/.test(text) || size > Math.min(WITH.file, room)) continue; // not a text, or too large
    room -= size;
    files.push({ path: f.path, text });
  }
  return files;
}

/**
 * The skills in these files: { skills: [{ called, content, files, others }], problem }
 *   called: the name of its folder or file   files: [{ path, text }] of its folder, if it has one
 *   others: how many files stay out   problem: '' | 'none' | 'large' | 'broken'
 */
export async function skillsIn(files) {
  let problem = '';
  const all = [];
  for (const file of files) {
    if (!file.get || !/\.(zip|skill)$/i.test(file.path)) { all.push(file); continue; }
    try {
      const inIt = await unzip(await file.get());
      const bare = inIt.some((f) => /^skill\.md$/i.test(f.path)); // the skill has no folder in there: the zip is its folder
      all.push(...inIt.map((f) => (bare ? { ...f, path: `${file.path.split('/').at(-1).replace(/\.[^.]+$/, '')}/${f.path}` } : f)));
    } catch (err) { problem = err instanceof TooLarge ? 'large' : 'broken'; }
  }
  const named = all.filter((f) => /(^|\/)skill\.md$/i.test(f.path));
  const texts = named.length ? named : all.filter((f) => !f.path.includes('/') && /\.(md|markdown|txt)$/i.test(f.path));
  const skills = [];
  for (const file of texts) {
    const folder = file.path.includes('/') ? file.path.slice(0, file.path.lastIndexOf('/') + 1) : '';
    try {
      const content = await file.read();
      if (!content.trim() || content.includes('\0')) continue;
      const inside = named.filter((f) => f !== file).map((f) => f.path.slice(0, f.path.lastIndexOf('/') + 1)).filter((dir) => dir.length > folder.length);
      const own = !folder ? [] : all.filter((f) => f.path.startsWith(folder) && !named.includes(f) && !inside.some((dir) => f.path.startsWith(dir)));
      const files = await filesWith(content, own.map((f) => ({ path: f.path.slice(folder.length), read: () => f.read() })));
      skills.push({
        called: folder ? folder.split('/').at(-2) : file.path.replace(/\.[^.]+$/, '').replace(/^skill$/i, ''),
        content,
        ...(folder ? { files } : {}),
        others: own.length - files.length,
      });
    } catch (err) { problem = err instanceof TooLarge ? 'large' : 'broken'; }
  }
  return { skills, problem: skills.length ? '' : problem || 'none' };
}
