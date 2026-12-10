// Bring in notes (from another program on this Mac, or a file), or download them. It opens in place on the page of the notes.
import { profileName, profilesOf } from './facts.js';
import { PRIVATE, acts, btn, busy, face, h, icon, paint, plural, row, tile } from './kit.js';
import { MAX_LETTERS, MEMORY, isSecret, noteProblem, oneLine } from './memory-text.js';
import { capital, inWords } from './skills-text.js';

const LOOK_MAX = 5; // notes of a file that show before they come in
const FILE_MAX = 4 * 1024 * 1024;

/**
 * ioPanel(ui, host, { mac, notes, facts, changed }) → { draw }
 *   mac()      the notes of other programs on this Mac ([{ id, title, agent, count }])
 *   notes()    the notes in Loop
 *   changed()  new notes are in Loop
 */
export function ioPanel(ui, host, { mac, notes, facts, changed }) {
  let file = null; // { name, notes, twice, long }: what a file has
  let problem = '';
  let done = -1; // notes of the file that are in Loop now; -1 = not started

  const inNow = (n) => `${n === 1 ? 'One note is' : `${plural(n, 'note')} are`} in Loop now`;
  const same = (text) => text.toLowerCase().replace(/\s+/g, ' ').trim();

  function fileView() {
    const n = file.notes.length;
    const also = [
      !file.twice ? '' : n ? `${inWords(file.twice)} more ${file.twice === 1 ? 'is' : 'are'} in Loop already` : file.twice === 1 ? 'It is in Loop already' : `All ${file.twice.toLocaleString('en-US')} are in Loop already`,
      file.long ? `${inWords(file.long)} ${file.long === 1 ? 'is' : 'are'} too long for a note` : '',
    ].filter(Boolean).join(', ');
    return h`<div class="me-file" data-key="file">
      <p class="K">${n ? `${plural(n, 'note')} in ${file.name}` : `No new notes in ${file.name}`}${also ? `. ${capital(also)}.` : ''}</p>
      ${n ? h`<ul class="${PRIVATE}">${file.notes.slice(0, LOOK_MAX).map((x) => h`<li>${icon('note')}<span>${oneLine(x.content)}</span>${x.profile ? h`<span class="CH">${profileName(x.profile, facts().overview)}</span>` : ''}</li>`)}${n > LOOK_MAX ? h`<li class="me-more">${(n - LOOK_MAX).toLocaleString('en-US')} more</li>` : ''}</ul>` : ''}
      <div class="BS">${n ? btn(done >= 0 ? `${done.toLocaleString('en-US')} of ${n.toLocaleString('en-US')}` : n === 1 ? 'Bring it in' : 'Bring them in', { act: 'bring', size: 'sm', disabled: done >= 0 }) : ''}${done >= 0 ? '' : btn(n ? 'No' : 'Choose another', { act: n ? 'drop' : 'pick', kind: n ? 'g' : 'o', size: 'sm' })}</div>
    </div>`;
  }
  const view = () => h`<div class="OP skl-op">
    ${mac().map((m) => row({ lead: face({ name: m.agent }, 'skl-f34'), title: `${m.agent} has ${plural(Number(m.count) || 1, 'note')}`, sub: [m.title, m.secrets ? `${capital(inWords(m.secrets))} ${m.secrets === 1 ? 'looks like a secret, and stays' : 'look like secrets, and stay'} out` : ''].filter(Boolean).join('. '), data: { key: `mac:${m.id}` }, end: btn('Bring them in', { act: 'mac', size: 'sm', data: { id: m.id } }) }))}
    ${row({ lead: tile('ul'), title: 'Choose a file', sub: problem ? h`<span class="n">${problem}</span>` : 'A text with one note on each line', act: 'pick', chev: true, data: { key: 'pick' } })}
    <input type="file" accept=".md,.markdown,.txt,.json" hidden>
    ${file ? fileView() : ''}
    ${notes().length ? row({ lead: tile('dl'), title: 'Download your notes', sub: `${notes().length === 1 ? 'One note' : plural(notes().length, 'note')}, as a text`, act: 'download', chev: true, data: { key: 'download' } }) : ''}
  </div>`;
  const draw = () => { if (host.isConnected) paint(host, view()); };

  host.addEventListener('change', async (e) => {
    const [f] = e.target.files || [];
    if (!f) return;
    e.target.value = '';
    problem = '';
    file = null;
    try {
      if (f.size > FILE_MAX) throw new Error('large');
      const text = await f.text();
      const got = text.includes('\0') ? [] : notesIn(text, profilesOf(facts().overview)); // a picture is not a text
      const have = new Set(notes().map((n) => same(n.content)));
      const fresh = [];
      let twice = 0;
      for (const n of got) {
        if (have.has(same(n.content))) { twice += 1; continue; }
        have.add(same(n.content));
        fresh.push(n);
      }
      if (!got.length) throw new Error('none');
      const fits = fresh.filter((n) => n.content.length <= MAX_LETTERS);
      file = { name: f.name, notes: fits, twice, long: fresh.length - fits.length };
    } catch (err) {
      problem = err.message === 'large' ? 'This file is too large' : 'Loop found no notes in this file';
    }
    draw();
  });

  /** One save for each note. It stops when Loop is full. */
  async function bring(hit) {
    let secrets = 0;
    let failed = '';
    let saved = 0;
    await busy(hit, async () => {
      for (const n of file.notes) {
        try {
          await ui.send('POST', MEMORY, { content: n.content, profile: n.profile || '' });
          saved += 1;
        } catch (err) {
          if (isSecret(err)) secrets += 1;
          else { failed = noteProblem(err); if (err.data?.code === 'MEMORY_FULL' || !err.status || err.status >= 500) break; }
        }
        done = saved;
        draw();
      }
    });
    done = -1;
    file = null;
    if (saved) ui.toast(`${inNow(saved)}${secrets ? `. ${secrets === 1 ? 'One looks' : `${capital(inWords(secrets))} look`} like a secret: keep it in the Vault.` : ''}`);
    else if (secrets) ui.toast('These look like secrets. Keep them in the Vault.', { kind: 'err' });
    if (failed) ui.toast(failed, { kind: 'err' });
    await changed();
    draw();
  }

  acts(host, {
    pick: () => host.querySelector('input[type=file]').click(),
    drop: () => { file = null; draw(); },
    bring,
    mac: (hit) => busy(hit, async () => {
      try {
        const got = await ui.send('POST', '/api/on-this-mac/add', { notes: [hit.dataset.id] });
        ui.toast(inNow(Number(got.added?.notes) || 0));
        if (got.problem) ui.toast(got.problem, { kind: 'err' });
        await changed();
      } catch (err) { ui.toast(noteProblem(err), { kind: 'err' }); }
    }),
    download: () => download(notes(), facts()),
  });
  return { draw };
}

/**
 * The notes in a text: a list in JSON (strings, or { content }), a list in Markdown (a heading can name a profile), or
 * one note on each line. → [{ content, profile }]
 */
function notesIn(text, profiles = []) {
  const t = String(text).replace(/^﻿/, '').replace(/\r\n?/g, '\n').trim();
  if (/^[[{]/.test(t)) {
    try {
      const got = JSON.parse(t);
      const rows = Array.isArray(got) ? got : got.notes || got.memories || got.results || got.items || [];
      return rows.map((r) => (typeof r === 'string' ? { content: r } : { content: r?.content || r?.memory || r?.text || '', profile: profiles.some((p) => p.id === r?.profile) ? r.profile : '' }))
        .filter((n) => typeof n.content === 'string' && n.content.trim()).map((n) => ({ ...n, content: n.content.trim() }));
    } catch { /* not JSON after all */ }
  }
  const body = t.replace(/^---\n[\s\S]*?\n---\n/, ''); // the head of a Markdown file
  const lines = body.split('\n');
  const markdown = lines.some((l) => /^\s*([-*+]|#{1,6}|\d+[.)])\s/.test(l));
  const out = [];
  let profile = '';
  let level = 0; // of the heading that named the profile
  let open = false; // the next line goes on with the last note
  for (const line of lines) {
    const head = /^(#{1,6})\s+(.*)$/.exec(line);
    const item = /^(\s*)(?:[-*+]|\d+[.)])\s+(.*)$/.exec(line);
    if (!line.trim()) { if (!/^\s/.test(line)) open = open === 'item' ? 'item' : false; continue; }
    if (head) {
      const named = profiles.find((p) => p.name.toLowerCase() === head[2].trim().toLowerCase());
      if (named) [profile, level] = [named.id, head[1].length];
      else if (head[1].length <= level) profile = '';
      open = false;
    } else if (item && (item[1].length < 2 || open !== 'item')) {
      out.push({ content: item[2].trim(), profile });
      open = 'item';
    } else if (open === 'item' && /^\s{2,}/.test(line)) out.at(-1).content += `\n${line.replace(/^\s{2}/, '')}`;
    else if (markdown && open === 'text') out.at(-1).content += ` ${line.trim()}`;
    else { out.push({ content: line.trim(), profile }); open = markdown ? 'text' : false; }
  }
  return out.filter((n) => n.content);
}

/** A text file with the notes, one list for each profile. notesIn() reads it again. */
function download(notes, { overview }) {
  const groups = new Map();
  for (const n of notes) groups.set(n.profile || '', [...(groups.get(n.profile || '') || []), n.content]);
  const part = (id) => `## ${profileName(id, overview)}\n\n${groups.get(id).map((c) => `- ${c.trim().replace(/\n/g, '\n  ')}`).join('\n')}\n`;
  const text = `# Notes from Loop\n\n${[...groups.keys()].sort((a, b) => (a !== '') - (b !== '') || a.localeCompare(b)).map(part).join('\n')}`;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type: 'text/markdown' }));
  a.download = 'loop-notes.md';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
