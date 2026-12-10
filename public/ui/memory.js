// Notes (#memory): what the agents remember. First the ones that are always in mind, then the others.
//   #memory/<id>   that note, open in place        #memory/add    a new note
//   #memory/place  where notes live (a module of its own: memory-place.js)
import { GENERAL, isGeneral, profileName, profilesOf } from './facts.js';
import { acts, attrs, btn, busy, chip, empty, face, h, icon, list, names, need, note as quiet, openRow, openTile, paint, plural, row, sec, sheet, tile, toggle } from './kit.js';
import { ioPanel } from './memory-io.js';
import { hasDraft, notePanel } from './memory-note.js';
import { notesState } from './memory-state.js';
import { MAX_LETTERS, MEMORY, allReadGeneral, asksPin, byLine, inMind, isNew, isSecret, keeperName, keeperOf, keepersOf, newReads, noteApi, noteHref, noteProblem, oneLine, profileReads, whoReads } from './memory-text.js';
import { hasWords, makeAsk, wordsOf } from './skills-ask.js';
import { startNew } from './skills-edit.js';
import { likeAdd, sayNext, sayNow } from './skills-text.js';

const FIRST = 5; // rows of "Other notes" at the start
const STEP = 30; // and more with each click
const FOUND_MAX = 6;
const ASKS_MAX = 3;
// Words that say nothing about what a note is about.
const LITTLE = new Set('the and our are for with you your that this from not never always use have has was were will can all any its but when then than who what how why out into about only they them their his her she him is it in on at to of or an as be by do if my no so up us we me'.split(' '));
const MAC = '/api/on-this-mac';
const MAC_NO = 'loop.notes.mac.no'; // the notes of other programs that the person does not want

export default async function page(root, ui, route) {
  if (route.path[0] === 'place') return (await import('./memory-place.js')).default(root, ui, route);
  return notesPage(root, ui, route);
}

async function notesPage(root, ui, route) {
  const adding = route.path[0] === 'add';
  if (adding) ui.back(null);
  const at = notesState(ui, () => draw());
  let mac = []; // the notes of other programs on this Mac
  let filter = ''; // a profile; '' = all
  let limit = FIRST;
  let opened = null; // { id, pinned, order }: the note that is open, and where it stood when it opened
  let panel = null;
  let io = null; // the panel "Bring in notes, or download them"
  let choosing = false; // "Save it for one profile": the profiles show
  let secret = false; // the text in the field looks like a secret
  let lost = false; // the address has a note that is not here

  const facts = () => at;
  const ask = makeAsk(root, { placeholder: 'Add a note, or find one', draw: () => { secret = false; draw(); }, q: route.params.get('q') || '' });
  const profiles = () => profilesOf(at.overview);
  const nameOf = (profile) => profileName(profile, at.overview);
  const find = (id) => at.list().find((n) => n.id === id) || null;

  /* ---------- the field ---------- */

  const bigWords = (text) => new Set((String(text).toLowerCase().match(/[\p{L}\p{N}]+/gu) || []).filter((w) => w.length > 1 && !LITTLE.has(w)));
  /** Notes with each word of the text, the best first; and notes that say nearly the same. */
  function look(text) {
    const words = wordsOf(text);
    const phrase = words.join(' ');
    const mine = bigWords(text);
    const hits = [];
    const twins = [];
    for (const n of at.list()) {
      const low = n.content.toLowerCase();
      if (hasWords(words, `${low} ${n.title} ${n.writtenBy} ${n.profile ? nameOf(n.profile) : ''}`)) hits.push([low.startsWith(phrase) ? 0 : low.includes(phrase) ? 1 : 2, n]);
      else if (mine.size > 1) {
        const theirs = bigWords(n.content.slice(0, 600));
        const same = [...mine].filter((w) => theirs.has(w)).length;
        if (same > 1 && same / Math.min(mine.size, theirs.size) >= 0.5) twins.push([-same, n]);
      }
    }
    const best = (rows) => rows.sort((a, b) => a[0] - b[0]).map(([, n]) => n);
    return { hits: best(hits), twins: best(twins) };
  }
  function found() {
    const text = ask.q.trim();
    const { hits, twins } = look(text);
    const finds = !adding && hits.length > 0 && wordsOf(text).length < 4; // two or three words: the person looks for a note
    const line = (n) => ({ lead: tile('note'), title: oneLine(n.content), sub: byLine(n), act: 'go', data: { id: n.id, key: n.id }, end: h`${n.profile ? chip(nameOf(n.profile)) : ''}${btn('Edit it', { act: 'go', kind: 'o', size: 'sm', data: { id: n.id } })}` });
    const save = text.length > MAX_LETTERS ? [
      { lead: tile('file'), title: 'This note is too long', sub: 'A long one works better as a skill.', wrap: true, end: h`<span class="BS">${btn('Make it a skill', { act: 'skill', size: 'sm' })}${btn('Cut it', { act: 'cut', kind: 'g', size: 'sm' })}</span>` },
    ] : secret ? [
      { lead: tile('lock', 'wb'), title: 'This looks like a secret', sub: 'Keep it in the Vault. There, an agent can use it and never sees it.', wrap: true, end: btn('Open the Vault', { href: '#vault/add', size: 'sm' }) },
    ] : [
      { lead: tile('note'), title: 'Save it as a note', sub: newReads(GENERAL, at), wrap: true, act: 'save', data: { key: 'save' }, end: h`<button type="button" class="B sm" data-act="save" tabindex="-1">Save${finds ? '' : icon('enter')}</button>` },
      ...(profiles().length ? [{ lead: tile('layers'), title: 'Save it for one profile', sub: profileReads(at), wrap: true, act: 'choose', expanded: choosing, data: { key: 'choose' }, end: h`<span class="E">Choose${icon('down')}</span>` }] : []),
      ...(choosing ? profiles().map((p) => ({ lead: h`<span class="me-in1"></span>`, title: p.name, sub: newReads(p.id, at), act: 'save', data: { key: `save:${p.id}`, profile: p.id } })) : []),
    ];
    const has = [...hits, ...twins];
    const rows = [...has.slice(0, FOUND_MAX).map(line), hits.length > FOUND_MAX ? h`<div class="K">${plural(hits.length - FOUND_MAX, 'more note')}. Type more words.</div>` : ''];
    return finds ? [...rows, ...save] : [...save, has.length ? h`<div class="K">${has.length === 1 ? 'You have this one already' : 'You have these already'}</div>` : '', ...rows];
  }

  /* ---------- the page ---------- */

  function notices() {
    const out = at.lines();
    if (lost) out.unshift(need({ lead: tile('note'), title: 'This note is not here', sub: 'It is deleted, or the link is old.', end: btn('All notes', { act: 'found-none', kind: 'o', size: 'sm' }), data: { key: 'lost' } }));
    for (const n of at.list().filter(asksPin).slice(0, ASKS_MAX)) {
      const agent = (at.overview?.agentKeys || []).find((a) => a.id === n.writerId || a.name === n.writtenBy) || { name: n.writtenBy };
      out.push(need({ lead: face(agent, 'skl-f34'), title: `${agent.name} wants this always in mind`, sub: h`<span class="me-q">“${n.content}”</span>`, end: h`<span class="BS">${btn('Yes', { act: 'pin', size: 'sm', data: { id: n.id, on: '1' } })}${btn('No', { act: 'pin', kind: 'g', size: 'sm', data: { id: n.id } })}</span>`, data: { key: `pin:${n.id}` } }));
    }
    const more = mac.filter((m) => !macNo().includes(m.id));
    if (more.length) {
      const all = more.reduce((n, m) => n + (Number(m.count) || 1), 0);
      const one = new Set(more.map((m) => m.agent)).size === 1;
      out.push(list([row({ lead: one ? face({ name: more[0].agent }, 'skl-f34') : tile('dl'), title: one ? `${more[0].agent} has ${plural(all, 'note')}` : `Your agents have ${plural(all, 'more note')}`, sub: `Bring ${all === 1 ? 'it' : 'them'} in, and ${allReadGeneral(at) ? 'all your agents' : 'your agents in General'} can read ${all === 1 ? 'it' : 'them'}.`, wrap: true, cls: 'skl-two', data: { key: 'mac' }, end: h`<span class="BS">${btn('Look at them', { act: 'mac-look', size: 'sm' })}${btn('No', { act: 'mac-no', kind: 'g', size: 'sm' })}</span>` })]));
    }
    return out.length ? h`<div class="me-top" data-key="top">${out}</div>` : '';
  }
  const macNo = () => { try { return JSON.parse(localStorage.getItem(MAC_NO)) || []; } catch { return []; } };

  /** Open, a note stays where it is until it closes. */
  const stands = (n) => (opened?.id === n.id ? opened.pinned : inMind(n));
  const inFilter = (n) => !filter || n.id === opened?.id || (filter === GENERAL ? !n.profile : n.profile === filter || n.alsoIn?.includes(filter));
  function inOrder(rows) {
    if (!opened) return rows;
    const place = (n) => opened.order.indexOf(n.id);
    return [...rows].sort((a, b) => place(a) - place(b));
  }
  const card = (n) => h`<button type="button" class="me-nt" data-act="note" data-id="${n.id}" data-key="${n.id}" aria-expanded="false"><span class="me-nt-t">${n.content}</span><span class="me-nt-w">${whoReads(n, at)}${isNew(n, at.seenAt) ? chip('New') : ''}</span></button>`;
  const noteRow = (n) => row({ lead: tile('note'), title: oneLine(n.content), sub: byLine(n), act: 'note', data: { id: n.id, key: n.id }, expanded: false, strong: false, end: h`${n.waitingFor ? chip('Waits to move', 'w') : hasDraft(n.id) && opened?.id !== n.id ? chip('Not saved', 'w') : isNew(n, at.seenAt) ? chip('New') : ''}${n.profile ? chip(nameOf(n.profile)) : ''}` });
  function pickProfile() {
    const named = profiles();
    if (!named.length) return '';
    const all = [['', 'All profiles'], [GENERAL, 'General'], ...named.map((p) => [p.id, p.name])];
    return h`<label class="me-pick"><span>${all.find(([v]) => v === filter)?.[1]}</span>${icon('down')}<select data-pick aria-label="Profile">${all.map(([v, text]) => h`<option value="${v}"${attrs({ selected: v === filter })}>${text}</option>`)}</select></label>`;
  }

  function view() {
    if (!isGeneral(filter) && !profiles().some((p) => p.id === filter)) filter = ''; // its profile was deleted
    if (adding) {
      const tip = 'An agent saves a note too, when you tell it to remember something.';
      return sheet({ title: 'What do you need?', body: ask.q.trim() ? ask.box(found(), tip) : h`${ask.box()}<p class="Q c me-none">${tip}</p>` });
    }
    const mind = inOrder(at.list().filter(stands));
    const others = inOrder(at.list().filter((n) => !stands(n) && inFilter(n)));
    let shown = others.slice(0, others.length <= limit + 1 ? others.length : limit);
    const open = opened && !opened.pinned ? others.find((n) => n.id === opened.id) : null;
    if (open && !shown.includes(open)) shown = [open, ...shown];
    const left = others.length - shown.length;
    const off = at.config.mode === 'off';
    const keepers = keepersOf(at.config, at.overview);
    const places = [...new Set([GENERAL, ...profiles().map((p) => p.id)].map((p) => keeperOf(at.config, p)))].map((id) => (id ? keeperName(id, at.overview) : 'Loop'));
    const total = at.list().length;
    const things = total === 1 ? 'one thing' : `${total.toLocaleString('en-US')} things`;
    const part = (key, html) => h`<div class="skl-pt" data-key="${key}">${html}</div>`;
    const rest = h`${notices()}
      ${mind.length ? part('mind', h`${sec('Always in mind', { note: 'They read these first' })}<div class="GR c2 m1">${mind.map(card)}</div>`) : ''}
      ${total > mind.length ? part('others', h`${sec('Other notes', { note: others.length, action: pickProfile() })}${others.length ? list([...shown.map(noteRow), left ? row({ lead: tile('more'), title: h`<span class="skl-mut">Show ${Math.min(left, STEP)} more</span>`, act: 'more', data: { key: 'more' }, cls: 'sm', strong: false }) : '']) : h`<p class="Q c me-none">No notes here.</p>`}${others.length ? keptElsewhere(keepers) : ''}`) : ''}
      ${total ? '' : empty({ icon: 'note', title: 'No notes yet', text: 'Your agents write them as they work.', action: btn('Write the first one', { href: '#memory/add' }) })}
      ${part('memory', h`${sec('Memory')}${list([
    row({ title: 'Your agents read and save notes', end: toggle(!off, 'power', { label: 'Your agents read and save notes' }), cls: 'sm', strong: false, data: { key: 'power' } }),
    row({ title: 'Notes live in', end: quiet(names(places)), href: '#memory/place', chev: true, cls: 'sm', strong: false }),
    row({ title: total ? 'Bring in notes, or download them' : 'Bring in notes', act: 'io', expanded: false, chev: true, cls: 'sm', strong: false, data: { key: 'io' } }),
  ], 'in')}`)}`;
    return sheet({
      title: off ? `You have ${total === 1 ? 'one note' : plural(total, 'note')}` : total ? `Your agents remember ${things}` : 'Your agents remember nothing yet',
      body: h`${ask.box(ask.q.trim() ? found() : [])}${ask.q.trim() ? '' : rest}`,
    });
  }
  /** Agents whose notes live in an app read only what is always in mind here. */
  function keptElsewhere(keepers) {
    if (!keepers.size) return '';
    const who = [...keepers.values()].flat().map(nameOf);
    return h`<p class="Q c me-none">The agents in ${names(who, 3)} keep their notes in ${names([...keepers.keys()].map((id) => keeperName(id, at.overview)))}. They do not read these.</p>`;
  }
  function draw() {
    if (!at.notes || !at.overview) return;
    paint(root, view());
    panel?.draw();
    io?.draw();
    if (!adding) at.look();
  }

  /* ---------- a note, open in place ---------- */

  function openNote(hit) {
    const n = find(hit.dataset.id);
    if (!n) return;
    const mine = { id: n.id, pinned: stands(n), order: opened?.id === n.id ? opened.order : at.list().map((x) => x.id) };
    const inGrid = Boolean(hit.closest('.GR'));
    (inGrid ? openTile : openRow)(hit, (host) => {
      opened = mine;
      panel = notePanel(ui, host, { note: () => find(n.id), facts, changed: (now) => changed(n.id, now), reload: at.loadNotes, box: inGrid ? 'P ar' : 'OP' });
      panel.draw();
      panel.focus();
    }, { onClose: () => {
      if (opened !== mine) return;
      opened = null;
      panel = null;
      setTimeout(() => { // the note goes to its place when it is closed, and the focus goes with it
        if (!ui.isCurrent()) return;
        const focus = document.activeElement === hit;
        draw();
        if (focus && !hit.isConnected) rowOf(n.id)?.focus();
      }, 240);
    } });
  }
  const rowOf = (id) => root.querySelector(`[data-act="note"][data-id="${CSS.escape(id)}"]`);
  /** The note of an address: it opens where it stands. */
  function openById(id) {
    const n = find(id);
    lost = !n;
    if (!n) { draw(); scrollTo({ top: 0 }); return; }
    if (opened?.id === n.id) { panel?.focus(); return; }
    filter = '';
    if (ask.q) ask.set('');
    opened = { id: n.id, pinned: inMind(n), order: at.list().map((x) => x.id) };
    draw();
    const hit = rowOf(n.id);
    if (hit) openNote(hit);
  }
  /** The note is saved, or it is gone (null). The list shows it at once; the server sends the whole list a moment later. */
  function changed(id, now) {
    at.notes = now ? at.notes.map((n) => (n.id === id ? now : n)) : at.notes.filter((n) => n.id !== id);
    if (!now) { opened = null; panel = null; }
    draw();
  }

  /* ---------- clicks ---------- */

  const showMac = (got) => { mac = got.notes || []; draw(); };
  const loadMac = () => { if (ui.onThisMac()) ui.load(MAC, showMac).catch(() => {}); }; // a Loop on another computer cannot see this Mac
  async function saveNew(hit, profile = '') {
    const text = ask.q.trim();
    if (!text) return;
    await busy(hit, async () => {
      try {
        await ui.send('POST', MEMORY, { content: text, profile, ...(keeperOf(at.config, profile || GENERAL) ? { pinned: true } : {}) });
        choosing = false;
        if (adding) { sayNext(() => ui.toast('The note is saved')); ui.go('#memory'); return; }
        await at.loadNotes();
        ask.set('');
        ui.toast('The note is saved');
      } catch (err) {
        if (isSecret(err)) { secret = true; draw(); } else ui.toast(noteProblem(err), { kind: 'err' });
      }
    });
  }
  function openIo(hit) {
    openRow(hit, (host) => {
      io = ioPanel(ui, host, { mac: () => mac, notes: () => at.list(), facts, changed: () => Promise.all([at.loadNotes(), mac.length ? ui.fresh(MAC).then(showMac, () => {}) : null]) });
      io.draw();
    }, { onClose: () => { io = null; } });
  }

  acts(root, {
    ...at.acts,
    note: openNote,
    go: (hit) => (adding ? ui.go(noteHref(hit.dataset.id)) : openById(hit.dataset.id)),
    more: () => { limit += STEP; draw(); },
    save: (hit) => saveNew(hit, hit.dataset.profile),
    choose: () => { choosing = !choosing; draw(); },
    skill: () => startNew(ui, { content: ask.q.trim() }),
    cut: () => ask.set(ask.q.trim().slice(0, MAX_LETTERS)),
    'found-none': () => { lost = false; history.replaceState(null, '', '#memory'); draw(); },
    power: () => at.setOn(at.config.mode === 'off'),
    pin: async (hit) => {
      const n = find(hit.dataset.id);
      await busy(hit, async () => {
        try {
          changed(n.id, (await ui.send('POST', `${noteApi(n.id)}/pin`, { pinned: hit.dataset.on === '1', expectedUpdatedAt: n.updatedAt })).memory);
        } catch (err) {
          if (err.data?.code === 'STALE_MEMORY') await at.loadNotes();
          ui.toast(err.data?.code === 'STALE_MEMORY' ? 'This note changed. Read it again first.' : noteProblem(err), { kind: 'err' });
        }
      });
    },
    io: openIo,
    'mac-look': () => { const hit = root.querySelector('[data-act="io"]'); if (hit.getAttribute('aria-expanded') !== 'true') openIo(hit); hit.scrollIntoView({ block: 'center', behavior: 'smooth' }); },
    'mac-no': () => { try { localStorage.setItem(MAC_NO, JSON.stringify(mac.map((m) => m.id).slice(0, 200))); } catch { /* private window */ } draw(); },
  });
  root.addEventListener('change', (e) => {
    if (!e.target.matches('[data-pick]')) return;
    filter = e.target.value;
    limit = filter ? STEP : FIRST;
    draw();
  });

  const scope = route.params.get('scope') || '';
  await at.start();
  if (!adding) loadMac();
  if (scope && (isGeneral(scope) || profiles().some((p) => p.id === scope))) { filter = scope; limit = STEP; draw(); }
  const wanted = adding ? '' : route.path[0] || route.params.get('focus') || '';
  if (wanted) openById(wanted);

  return {
    refresh(kinds) {
      at.refresh(kinds);
      if (kinds.has('all') || (kinds.has('memory') && mac.length)) loadMac();
    },
    /** #memory/<id> opens that note here. */
    route(next) {
      if (adding || ['add', 'place'].includes(next.path[0])) return false;
      const id = next.path[0] || next.params.get('focus') || '';
      if (!id) return false;
      openById(id);
      return true;
    },
    busy: () => ask.q.trim() !== '' || Boolean(opened && hasDraft(opened.id)),
    shown() {
      if (adding) { likeAdd(ui, '#memory'); root.querySelector('[data-ask]').focus(); }
      sayNow();
      if (!panel) return;
      panel.focus();
      root.querySelector('.opn')?.scrollIntoView({ block: 'center' });
    },
  };
}
