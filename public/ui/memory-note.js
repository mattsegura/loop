// One note, open in place: its text, who reads it, and what it was before.
import { GENERAL, profilesOf } from './facts.js';
import { acts, btn, busy, choices, h, icon, lk, need, paint, row, tile, toggle, when } from './kit.js';
import { MAX_LETTERS, byLine, inMind, isSecret, noteApi, noteProblem, readerNames, whoReads, writerOf, wroteLine } from './memory-text.js';
import { startNew } from './skills-edit.js';
import { remove } from './undo.js';

// What the person typed and did not save: note id → { text, was (the text of the note when they began) }. It stays when
// the note closes, and when the person goes to another page.
const drafts = new Map();
export const hasDraft = (id) => drafts.has(id);

/**
 * notePanel(ui, host, { note, facts, changed, reload, box }) → { draw, focus }
 *   note()         the note now, or null
 *   facts()        for who reads it (memory-text.js)
 *   changed(note)  it is saved; changed(null) = it is deleted
 *   reload()       asks the server for the notes again
 */
export function notePanel(ui, host, { note, facts, changed, reload, box = 'OP' }) {
  const id = note().id;
  let open = ''; // 'who', 'older'
  let secret = false; // the server found a secret in the text
  let wait = false; // a save runs
  const pending = {}; // what a control shows until the server answers: { profile, pinned }
  const field = () => host.querySelector('[data-text]');

  const saved = () => note().content.trim();
  const typed = () => drafts.get(id)?.text ?? note().content;
  const isNew = () => drafts.has(id) && typed().trim() !== '' && typed().trim() !== saved();
  /** Somebody saved other words while the person typed. (A new profile or pin is no reason to ask.) */
  const clashes = () => isNew() && drafts.get(id).was !== note().content;

  /* ---------- the panel ---------- */

  const part = (what, label, value, end = 'chev') => h`<div class="KV me-kv" data-key="${what}"><button type="button" class="hit" data-act="open" data-what="${what}" aria-expanded="${String(open === what)}" aria-label="${label}, ${value}"></button><s>${label}</s><b>${value}</b>${icon(end)}</div>`;

  function notices(n) {
    const writer = writerOf(n);
    if (clashes()) {
      return need({
        lead: tile('edit'), title: `${writer} changed this note, too`, sub: h`${when(n.updatedAt).replace('Now', 'A moment ago')}. Which one stays?<span class="me-q">“${n.content}”</span>`,
        end: h`<span class="BS">${btn('Mine', { act: 'mine', size: 'sm' })}${btn(writer === 'You' ? 'The new one' : `From ${writer}`, { act: 'theirs', kind: 'o', size: 'sm' })}</span>`,
      });
    }
    if (typed().trim().length > MAX_LETTERS) {
      return need({ lead: tile('file'), title: 'This note is too long', sub: 'A long one works better as a skill.', end: h`<span class="BS">${btn('Make it a skill', { act: 'skill', size: 'sm' })}${btn('Cut it', { act: 'cut', kind: 'g', size: 'sm' })}</span>` });
    }
    if (secret) return need({ lead: tile('lock'), title: 'This looks like a secret', sub: 'Keep it in the Vault. There, an agent can use it and never sees it.', end: h`<span class="BS">${btn('Open the Vault', { href: '#vault/add', size: 'sm' })}</span>` });
    return '';
  }

  function whoView(n) {
    const option = (profile, name) => [profile, name, readerNames({ ...n, profile: profile === GENERAL ? '' : profile, alsoIn: [], unshared: n.lost === true }, facts())];
    const now = pending.profile ?? (n.profile || GENERAL);
    return h`<div class="me-in" data-key="who-in">${choices([option(GENERAL, 'General'), ...profilesOf(facts().overview).map((p) => option(p.id, p.name))], n.unshared && !n.lost ? '' : now, 'reader')}</div>`;
  }
  const olderView = (older) => h`<div class="me-in" data-key="older-in">${older.map((v) => row({ title: v.content, sub: byLine(v), cls: 'sm', strong: false, wrap: true, end: btn('Put it back', { act: 'put-back', kind: 'o', size: 'sm', data: { at: v.updatedAt } }) }))}</div>`;

  function view() {
    const n = note();
    if (!n) return h``;
    const older = [...(n.history || [])].reverse();
    const profiles = profilesOf(facts().overview);
    const clash = notices(n);
    const mind = pending.pinned ?? inMind(n);
    const mine = { ...n, profile: pending.profile === undefined ? n.profile : pending.profile === GENERAL ? '' : pending.profile };
    return h`<div class="${box} me-op">
      <div class="IN ta me-ta"><textarea data-text rows="2" aria-label="The note">${typed()}</textarea></div>
      ${clash ? h`<div data-key="notice">${clash}</div>` : ''}
      <div class="me-kvs">${profiles.length || (n.unshared && !n.lost) ? h`${part('who', 'Who reads it', whoReads(mine, facts()), 'down')}${open === 'who' ? whoView(n) : ''}` : ''}
      <div class="KV" data-key="mind"><s>Always in mind</s>${toggle(mind, 'pin', { label: 'Always in mind' })}</div>
      ${older.length ? h`${part('older', 'Older versions', String(older.length))}${open === 'older' ? olderView(older) : ''}` : ''}
      <div class="KV me-ft" data-key="foot">${lk('Delete', 'delete', { kind: 'rd' })}<span class="z Q">${wroteLine(n)}</span>${isNew() && !clash ? btn('Save', { act: 'save', size: 'sm' }) : ''}</div></div>
    </div>`;
  }
  /** The field is as high as its text. */
  function grow() {
    const ta = field();
    if (!ta?.offsetParent) return;
    ta.style.height = 'auto';
    ta.style.height = `${ta.scrollHeight}px`;
  }
  function draw() {
    if (!note() || !host.isConnected) return;
    paint(host, view());
    grow();
  }

  /* ---------- saving ---------- */

  /** PATCH of the note, when its words are still the ones that this page shows. true = it is saved. */
  async function patch(change, { again = true } = {}) {
    const { content, updatedAt } = note();
    try {
      changed((await ui.send('PATCH', noteApi(id), { ...change, expectedUpdatedAt: updatedAt })).memory);
      return true;
    } catch (err) {
      if (err.data?.code === 'STALE_MEMORY') {
        await reload();
        if (again && note()?.content === content) return patch(change, { again: false });
        if (!note() || !clashes()) ui.toast(`${writerOf(note() || {})} changed this note at the same time. Try again.`, { kind: 'err' });
      } else if (isSecret(err)) secret = true;
      else ui.toast(noteProblem(err), { kind: 'err' });
      return false;
    }
  }
  async function save(hit, { over = false } = {}) {
    if (wait || !isNew() || (clashes() && !over)) return;
    wait = true;
    const text = typed().trim();
    await busy(hit, async () => {
      if (await patch({ content: text })) {
        drafts.delete(id);
        ui.toast('Saved');
      }
    });
    wait = false;
    draw();
  }
  /** A control that saves at once: it shows the new state, and the old one again when the server says no. */
  async function set(shown, send) {
    Object.assign(pending, shown);
    draw();
    await send();
    for (const key of Object.keys(shown)) delete pending[key];
    draw();
  }

  host.addEventListener('input', (e) => {
    if (!e.target.matches('[data-text]')) return;
    const n = note();
    secret = false;
    if (e.target.value === n.content) drafts.delete(id);
    else drafts.set(id, { was: n.content, ...drafts.get(id), text: e.target.value });
    draw();
  });
  host.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey) && e.target.matches('[data-text]')) { e.preventDefault(); save(host.querySelector('[data-act=save]')); }
  });
  acts(host, {
    open: (hit) => { open = open === hit.dataset.what ? '' : hit.dataset.what; draw(); },
    save,
    mine: (hit) => save(hit, { over: true }),
    theirs: () => { drafts.delete(id); field().value = note().content; draw(); },
    skill: () => startNew(ui, { content: typed().trim() }),
    cut: () => { const was = drafts.get(id); drafts.set(id, { ...was, text: typed().trim().slice(0, MAX_LETTERS) }); field().value = typed(); draw(); },
    reader: (hit) => {
      const to = hit.dataset.value;
      if (to === (note().profile || GENERAL) && !note().unshared) return;
      set({ profile: to }, () => patch({ profile: to === GENERAL ? '' : to, ...(to === GENERAL ? { unshared: false } : {}) }));
    },
    pin: () => {
      const on = !inMind(note());
      set({ pinned: on }, async () => {
        try {
          changed((await ui.send('POST', `${noteApi(id)}/pin`, { pinned: on, expectedUpdatedAt: note().updatedAt })).memory);
        } catch (err) {
          if (err.data?.code === 'STALE_MEMORY') await reload();
          ui.toast(err.data?.code === 'STALE_MEMORY' ? 'This note changed. Read it again first.' : noteProblem(err), { kind: 'err' });
        }
      });
    },
    'put-back': (hit) => busy(hit, async () => {
      const now = note().content;
      const back = (text) => patch({ content: text });
      if (!await back((note().history || []).find((v) => v.updatedAt === hit.dataset.at)?.content)) return;
      drafts.delete(id);
      open = '';
      field().value = note().content;
      ui.toast('The old one is back', { undo: () => back(now).then(draw) });
      draw();
    }),
    delete: (hit) => busy(hit, async () => {
      try {
        await remove(ui, noteApi(id), { text: 'The note is gone', after: ({ undone }) => (undone ? reload() : changed(null)) });
        drafts.delete(id);
      } catch (err) { ui.toast(noteProblem(err), { kind: 'err' }); }
    }),
  });

  return {
    draw,
    /** The cursor goes to the end of the text. (On a phone, that would open the keyboard.) */
    focus() {
      grow();
      if (globalThis.matchMedia?.('(pointer: coarse)').matches) return;
      const ta = field();
      ta?.focus({ preventScroll: true });
      ta?.setSelectionRange(ta.value.length, ta.value.length);
    },
  };
}
