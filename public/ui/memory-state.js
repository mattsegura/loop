// What the two pages of the notes know (memory.js, memory-place.js), and the lines for what stops the notes: Memory is
// off, a memory app does not answer, notes that wait to move to it.
import { GENERAL } from './facts.js';
import { btn, busy, h, need, plural, tile } from './kit.js';
import { CONFIG, MEMORY, PROFILES, keeperName, keepersOf, settled } from './memory-text.js';
import { OVERVIEW, capital, inWords } from './skills-text.js';

const AT_A_TIME = 5; // notes of one step of a move
let lookedAt = ''; // the last look at the notes in this window, as Loop keeps it
let moving = null; // the notes that go to a memory app now: { id, done, total, stop }. It goes on when the person leaves the page
let redraw = () => {};

/**
 * const at = notesState(ui, draw)
 *   at.notes (as Loop has them), at.list() (as the page shows them), at.config, at.apps (accounts that could keep
 *   notes), at.overview, at.sharing (see readersOf)
 *   at.start(), at.loadNotes(), at.refresh(kinds)
 *   at.seenAt (what agents wrote after it is new), at.look() (the person looks at the notes now)
 *   at.setPlace(profile, accountId) ('' = Loop) → the number of notes in Loop that wait to go there, or null: Loop said no
 *   at.setOn(on), at.test(accountId)
 *   at.lines() and at.acts: what stops the notes, and the clicks in it
 * draw() runs after each change.
 */
export function notesState(ui, draw) {
  const at = { notes: null, config: null, apps: [], overview: ui.peek(OVERVIEW) || null, sharing: new Set(), problems: [], waiting: [], seenAt: lookedAt };
  const name = (id) => keeperName(id, at.overview);
  redraw = () => { if (ui.isCurrent()) draw(); };
  let list = []; // [the notes, the overview, the notes as the page shows them]
  at.list = () => {
    if (list[0] !== at.notes || list[1] !== at.overview) list = [at.notes, at.overview, at.notes.map((n) => settled(n, at.overview))];
    return list[2];
  };

  const take = (got) => {
    at.notes = (got.notes || []).filter((n) => !n.archived);
    at.config = got.config || { mode: 'local' };
    at.apps = got.selectableConnections || [];
    if (got.seenAt !== lookedAt && got.seenAt > at.seenAt) at.seenAt = got.seenAt; // a look on another device
  };
  at.look = () => {
    if (document.hidden) return;
    const newest = at.notes.reduce((last, n) => (n.updatedAt > last ? n.updatedAt : last), at.notes.length ? '' : new Date().toISOString());
    if (newest <= lookedAt || newest <= at.seenAt) return;
    lookedAt = newest;
    ui.send('PATCH', '/api/settings', { notesSeenAt: newest }).catch(() => {}); // they stay new until the next look
  };
  at.loadNotes = async () => { take(await ui.fresh(MEMORY)); if (ui.isCurrent()) draw(); };
  const showTrouble = (got) => { at.problems = got.problems || []; at.waiting = got.waiting || []; draw(); };
  const loadTrouble = () => ui.load(CONFIG, showTrouble).catch(() => {});
  const loadOverview = () => ui.load(OVERVIEW, (got) => { at.overview = got; draw(); }).catch(() => { at.overview ||= {}; draw(); });
  const loadProfiles = () => ui.load(PROFILES, (got) => { at.sharing = new Set((got.profiles || []).filter((p) => p.sharePreferences).map((p) => p.id)); draw(); }).catch(() => {});

  at.start = () => Promise.all([ui.load(MEMORY, (got) => { take(got); draw(); }), loadOverview(), loadProfiles(), loadTrouble()]);
  at.refresh = (kinds) => {
    const all = kinds.has('all');
    if (all || kinds.has('memory')) { at.loadNotes().catch(() => {}); loadTrouble(); }
    if (all || kinds.has('agents') || kinds.has('apps') || kinds.has('profiles')) { loadOverview(); loadProfiles(); }
  };

  /** The new state shows at once; the old one again when the server says no. → the answer, or null */
  async function change(next, send, problem = (err) => err.message) {
    const was = at.config;
    at.config = { ...was, ...next };
    draw();
    try {
      const got = await send();
      at.config = got.config;
      loadTrouble();
      return got;
    } catch (err) {
      at.config = was;
      ui.toast(problem(err), { kind: 'err' });
      return null;
    } finally { draw(); }
  }
  at.setOn = (on) => {
    const { externalConnectionId, externalProfileConnections } = at.config;
    const mode = !on ? 'off' : externalConnectionId || Object.keys(externalProfileConnections || {}).length ? 'external' : 'local';
    return change({ mode }, () => ui.send('PATCH', CONFIG, { mode }));
  };
  at.setPlace = async (profile, id) => {
    const places = { ...(at.config.externalProfileConnections || {}) };
    if (profile !== GENERAL) places[profile] = id;
    const next = { externalConnectionId: profile === GENERAL ? id : at.config.externalConnectionId || '', externalProfileConnections: places };
    const some = Boolean(next.externalConnectionId) || Object.values(places).some(Boolean);
    const got = await change({ ...next, mode: some ? 'external' : 'local' }, () => ui.send('POST', `${MEMORY}/provider`, { scope: profile, connectionId: id }), (err) => placeProblem(err, name(id)));
    if (got?.waiting) await ui.fresh(CONFIG).then(showTrouble, () => {});
    return got && (got.waiting || 0);
  };
  /** One search in the memory app, as its agents do it: { ok, ms }. It saves nothing. */
  at.test = async (id) => {
    const [scope = GENERAL] = keepersOf(at.config, at.overview).get(id) || [];
    const got = await ui.send('POST', `${MEMORY}/test`, { scope }).catch(() => ({ ok: false }));
    at.problems = at.problems.filter((p) => p.connectionId !== id);
    if (!got.ok) at.problems.push({ connectionId: id });
    return got;
  };

  const both = (...buttons) => h`<span class="BS">${buttons}</span>`;
  at.lines = () => {
    if (at.config.mode === 'off') return [need({ lead: tile('brain'), title: 'Memory is off', sub: 'Your agents cannot read or save notes.', end: btn('Turn it on', { act: 'memory-on', size: 'sm' }), data: { key: 'off' } })];
    const used = keepersOf(at.config, at.overview);
    const bad = at.problems.filter((p) => used.has(p.connectionId));
    return [
      ...bad.map(({ connectionId: id }) => need({ bad: true, lead: tile('alert', 'nb'), title: `${name(id)} does not answer`, sub: 'New notes wait in Loop until it does.', end: both(btn('Test it', { act: 'memory-test', size: 'sm', data: { id } }), btn('Use Loop', { act: 'memory-loop', kind: 'o', size: 'sm', data: { id } })), data: { key: `bad:${id}` } })),
      ...at.waiting.filter((w) => used.has(w.connectionId) && !bad.some((p) => p.connectionId === w.connectionId)).map(({ connectionId: id, count }) => (moving?.id === id
        ? need({ lead: tile('clock'), title: 'Your notes are moving', sub: `${moving.done} of ${moving.total} are in ${name(id)}`, end: btn('Stop', { act: 'memory-stop', kind: 'o', size: 'sm', disabled: moving.stop }), data: { key: `wait:${id}` } })
        : need({ lead: tile('note'), title: count === 1 ? 'One note waits to move' : `${capital(inWords(count))} notes wait to move`, sub: `${count === 1 ? 'It is' : 'They are'} still in Loop. New ones go to ${name(id)}.`, end: both(btn(count === 1 ? 'Move it' : 'Move them', { act: 'memory-move', size: 'sm', data: { id } }), btn(count === 1 ? 'Keep it here' : 'Keep them here', { act: 'memory-keep', kind: 'g', size: 'sm', data: { id } })), data: { key: `wait:${id}` } }))),
    ];
  };
  at.acts = {
    'memory-on': () => at.setOn(true),
    'memory-test': (hit) => busy(hit, async () => {
      const got = await at.test(hit.dataset.id);
      ui.toast(got.ok ? `${name(hit.dataset.id)} works again` : `${name(hit.dataset.id)} still does not answer`, got.ok ? {} : { kind: 'err' });
      draw();
    }),
    'memory-loop': (hit) => busy(hit, async () => {
      for (const profile of keepersOf(at.config, at.overview).get(hit.dataset.id) || []) if (await at.setPlace(profile, '') === null) return;
      ui.toast('New notes live in Loop now');
    }),
    'memory-move': (hit) => {
      const { id } = hit.dataset;
      if (!moving) moveWaiting(ui, id, name(id), at.waiting.find((w) => w.connectionId === id)?.count || 0);
    },
    'memory-stop': () => { moving.stop = true; draw(); },
    'memory-keep': (hit) => busy(hit, async () => {
      try {
        await ui.send('POST', `${MEMORY}/move-waiting`, { connectionId: hit.dataset.id, keep: true });
        at.waiting = at.waiting.filter((w) => w.connectionId !== hit.dataset.id);
        await at.loadNotes();
      } catch (err) { ui.toast(err.message, { kind: 'err' }); }
    }),
  };
  return at;
}

/** What the server says when an app cannot keep the notes. */
function placeProblem(err, app) {
  const { code, missing = [] } = err.data || {};
  if (code === 'MEMORY_OFF') return 'Memory is off. Turn it on first.';
  if (code === 'NOT_READY') return `${app} is signed out. Sign in first.`;
  if (code === 'NO_MEMORY_TOOLS') return `${app} cannot keep notes. Loop found no way to ${missing.length === 2 ? 'find or save' : missing[0] === 'search' ? 'find' : 'save'} one there.`;
  return err.status === 404 ? `${app} is not in Loop now.` : err.message;
}

/** Moves the notes that wait for a memory app to it, a few at a time, until all are there, or the person stops it. */
async function moveWaiting(ui, connectionId, app, total) {
  moving = { id: connectionId, done: 0, total, stop: false };
  const failed = []; // the ids of the notes that the app did not take
  redraw();
  try {
    for (let left = total; left > failed.length && !moving.stop;) {
      const got = await ui.send('POST', `${MEMORY}/move-waiting`, { connectionId, limit: AT_A_TIME, skip: failed });
      moving.done += got.moved;
      left = got.left;
      failed.push(...got.failed.map((one) => one.id));
      redraw();
      if (!got.moved && got.failed.length) break; // it takes none
    }
    const n = failed.length;
    if (n) ui.toast(`${app} did not take ${n === 1 ? 'one note' : plural(n, 'note')}. Loop keeps ${n === 1 ? 'it' : 'them'}.`, { kind: 'err' });
    else if (moving.done) ui.toast(moving.done === 1 ? `The note is in ${app} now` : `${plural(moving.done, 'note')} are in ${app} now`);
  } catch (err) {
    const code = err.data?.code;
    ui.toast(code === 'NO_MEMORY_TOOLS' || code === 'SAVE_TOOL_NEEDS_MORE' ? `Loop cannot move notes to ${app}. Ask an agent to do it.`
      : code === 'CREDENTIAL_NOT_YOURS' ? `Only an agent can use the key of ${app}. Ask it to move them.` : err.message, { kind: 'err' });
  }
  moving = null;
  redraw();
}
