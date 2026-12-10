// Add a skill (#skills/add): from a link, a file, a folder or This Mac; or the person or an agent writes it.
import { PRIVATE, acts, btn, busy, closeOpen, face, h, list, lk, names, need, note, openRow, paint, plural, row, sec, secAct, sheet, tile } from './kit.js';
import { looksLikeLink, makeAsk, wordsOf } from './skills-ask.js';
import { startNew } from './skills-edit.js';
import { changesIn, compare, fileView, hasHead, headOf, isScript, plainOf, setHead, skillText } from './skills-file.js';
import { chosen, dropped, skillsIn } from './skills-read.js';
import { SKILLS, capital, hrefOf, idFor, inWords, isCore, likeAdd, niceName, saveProblem, sayNext, sayNow, titleOf } from './skills-text.js';

const SAY = 'Save this as a skill in Loop.'; // what a person tells an agent that did a job well
const MAC = '/api/on-this-mac';
const MAC_MAX = 3;
const FILES_MAX = 3;
const TOUCH = matchMedia('(pointer: coarse)').matches; // nobody drops a file on a phone
const PROBLEMS = {
  none: ['file', 'There is no skill in this file', 'Loop looks for a SKILL.md file.', 'Choose another', 'pick'],
  large: ['file', 'This file is too large', 'Keep the text. Remove the large pictures.', 'Choose another', 'pick'],
  broken: ['file', 'Loop cannot read this file', 'Choose the SKILL.md file itself.', 'Choose another', 'pick'],
  link: ['link', 'There is no skill at this link', 'Loop looked for a SKILL.md file.', 'Try another link', 'again'],
  off: ['link', 'This link is off', 'The person who made it stopped it.', 'Try another link', 'again'],
  other: ['link', 'This link is of another Loop', 'Open it in your browser, and add the skill there.', 'Try another link', 'again'],
  big: ['file', 'This skill is too large', 'Loop reads up to 200 KB of text.', 'Try another link', 'again'],
  closed: ['link', 'Loop cannot open this link', 'It reads public links only.', 'Try another link', 'again'],
  down: ['nowifi', 'This site does not answer', 'Try again in a minute.', 'Try again', 'retry'],
};
const NO_LINK = { NO_SKILL: 'link', SKILL_TOO_LARGE: 'big', LINK_NOT_PUBLIC: 'closed', LINK_DOWN: 'down' };
// What Loop finds in the text of a stranger (scanBundleText in lib/profile-import.mjs), the worst first.
const FOUND = {
  command_pipe: ['It runs a script on your computer', 'An agent that uses it can do that. Read it with care.'],
  injection_phrase: ['It tells the agent to ignore rules', 'An honest one does not need that.'],
  hidden_text: ['It has hidden text', 'Loop shows you that text, too.'],
  vault_ref: ['It wanted one of your secrets', 'Loop took that out.'],
  secret_shape: ['It had a key in it', 'Loop took that out.'],
  foreign_url: ['It sends the agent to other sites', ''],
  path: ['It named a folder on a computer', 'Loop took that out.'],
};

export default async function page(root, ui, route) {
  if (route.path[1] === 'write') return (await import('./skills-edit.js')).default(root, ui, route);
  ui.back('Skills', '#skills');
  ui.title('Add a skill');
  let skills = ui.peek(SKILLS)?.skills || [];
  let found = []; // what a file or a link has: { key, name, description, content, files, by, link, others }
  let several = []; // the skills of a link that has more than one: { name, description, url, f (when it was open) }
  let lastLink = '';
  let problem = '';
  let giver = ''; // who made a link that ended
  let mac = [];
  let macAll = false;
  let over = false; // a file is over the page
  let reading = false;

  const ask = makeAsk(root, { placeholder: 'Paste a link, or say what it should do', draw: () => draw(), q: route.params.get('q') || '' });

  /* ---------- the page ---------- */

  /** What "Copy" gives. (What the person typed is in no attribute of the page: a recording would keep it.) */
  function forAgent() {
    const text = ask.q.trim();
    if (!text) return SAY;
    return looksLikeLink(text) ? `Read the skill at ${text} and save it in Loop as a skill.` : `Write a skill for this, and save it in Loop: ${text}`;
  }
  function rows() {
    const text = ask.q.trim();
    if (looksLikeLink(text)) {
      return [
        { lead: tile('link'), title: reading ? 'Loop reads it' : 'Add the skill at this link', sub: text, act: 'link', chev: true, cls: PRIVATE },
        tokenOf(text) ? null : { lead: tile('spark'), title: 'Let an agent read it', sub: 'When only you can open the link', wrap: true, end: btn('Copy', { act: 'copy', kind: 'o', size: 'sm' }) },
      ];
    }
    return [
      { lead: tile('edit'), title: 'Write it', sub: 'You say the steps', act: 'write', chev: true },
      { lead: tile('spark'), title: 'Let an agent write it', sub: 'Copy this, and paste it to an agent', wrap: true, end: btn('Copy', { act: 'copy', kind: 'o', size: 'sm' }) },
    ];
  }
  /** The token of a link that a Loop made: https://useloop.sh/s/lead-8f2k */
  const tokenOf = (link) => /^(?:https?:\/\/)?[^/\s]+\/s\/([A-Za-z0-9_-]+)\/?(?:[?#].*)?$/.exec(link)?.[1] || '';

  /** The skill with this name that the person has already. */
  const twinOf = (f) => skills.find((s) => !isCore(s) && (titleOf(s).toLowerCase() === f.name.toLowerCase() || s.id === slug(f.name) || s.id === slug(headOf(f.content).name)));
  const slug = (name) => String(name || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64).replace(/-+$/, '');
  const hostOf = (link) => { try { return new URL(link).hostname.replace(/^www\./, ''); } catch { return ''; } };

  function card(f) {
    const places = f.twin ? changesIn(compare(plainOf(f.twin), plainOf(f))).places : 0;
    const differs = places || (f.files || []).some((file) => !f.twin?.files?.includes(file.path));
    const from = f.by || (f.link ? hostOf(f.link) : '');
    const others = f.others === null ? 'Its other files stay out' : f.others ? `${capital(inWords(f.others))} other ${f.others === 1 ? 'file' : 'files'} of its folder ${f.others === 1 ? 'stays' : 'stay'} out` : '';
    const how = [from ? `From ${from}` : '', f.needs?.length ? `It works with ${names(f.needs, 3)}` : '', others].filter(Boolean).join('. ');
    const scripts = f.flags?.some((x) => x.code === 'command_pipe') ? [] : (f.files || []).filter((file) => isScript(file.path)); // one line about scripts is enough
    const same = f.twin && !differs; // the person read this one before
    const lines = [
      ...(same ? [] : Object.keys(FOUND)).map((code) => [code, f.flags?.find((x) => x.code === code)]).filter(([, flag]) => flag).map(([code, flag]) => need({ lead: tile('alert', 'wb'), title: FOUND[code][0], sub: flag.hosts ? names(flag.hosts, 5) : FOUND[code][1] })),
      scripts.length && !same ? need({ lead: tile('alert', 'wb'), title: scripts.length === 1 ? 'It has a script' : `It has ${inWords(scripts.length)} scripts`, sub: `Read ${scripts.length === 1 ? 'it' : 'them'} before you keep it.`, end: btn('Read it', { act: 'read-file', size: 'sm', data: { key: f.key, path: scripts[0].path } }) }) : '',
      f.secret ? need({ lead: tile('key', 'wb'), title: 'There is a key in it', sub: 'Each agent could read it.', end: btn('Put it in the Vault', { act: 'to-vault', size: 'sm', data: { key: f.key } }) }) : '',
      f.twin ? need({ lead: tile('layers'), title: 'You have this one already', sub: places ? `The new one is different in ${inWords(places)} ${places === 1 ? 'place' : 'places'}.` : differs ? 'The new one has more files.' : 'The words are the same.', end: differs ? h`<span class="BS">${btn('Use the new one', { act: 'use', size: 'sm', data: { key: f.key } })}${btn('Keep both', { act: 'both', kind: 'o', size: 'sm', data: { key: f.key } })}</span>` : '' }) : '',
    ].filter(Boolean);
    return h`<div class="P" data-key="${f.key}">
      <div class="PH">${tile('file')}<div class="T wr"><b>${f.name}</b><s>${f.description || 'It does not say when to use it'}</s></div></div>
      <div class="skl-scroll ${PRIVATE}"><div class="skl-md">${skillText(f.content, { title: f.name })}</div></div>
      ${filesView(f)}
      ${lines.length ? h`<div class="skl-in">${lines}</div>` : ''}
      <div class="PF skl-ft">${how ? h`<span>${how}</span>` : ''}${same ? '' : lk('Edit it first', 'edit', { kind: 'm', data: { key: f.key } })}${btn('No', { act: 'no', kind: 'g z', data: { key: f.key } })}${f.twin ? '' : btn(f.link ? 'Keep it' : 'Add it', { act: 'use', data: { key: f.key } })}</div>
    </div>`;
  }
  /** The files that come with a skill: each opens in place. */
  function filesView(f) {
    const all = f.files || [];
    const shown = f.allFiles || all.length <= FILES_MAX + 1 ? all : all.slice(0, FILES_MAX);
    return all.length ? h`<div class="skl-fl">${shown.map((file) => row({ lead: tile(isScript(file.path) ? 'code' : 'file'), title: file.path, act: 'file', data: { key: `${f.key}:${file.path}`, f: f.key, path: file.path }, expanded: false, chev: true, cls: 'sm', strong: false }))}${shown.length < all.length ? row({ lead: tile('more'), title: h`<span class="skl-mut">Show ${all.length - shown.length} more files</span>`, act: 'all-files', data: { key: `${f.key}:more`, f: f.key }, cls: 'sm', strong: false }) : ''}</div>` : '';
  }
  /** A skill of several: open under its row, it is not a part of what draw() paints. */
  const show = (f) => (f.host?.isConnected ? paint(f.host, card(f)) : draw());
  const line = (f) => row({ lead: tile('file'), title: f.name, sub: f.description, data: { key: f.key }, end: f.twin ? h`<span class="E q">You have it</span>${btn('Use the new one', { act: 'use', kind: 'o', size: 'sm', data: { key: f.key } })}` : btn('Add', { act: 'use', size: 'sm', data: { key: f.key } }) });

  function view() {
    const [ic, title, text, again, act] = PROBLEMS[problem] || [];
    const shown = macAll || mac.length <= MAC_MAX + 1 ? mac : mac.slice(0, MAC_MAX);
    const fresh = found.filter((f) => !f.twin);
    const rest = h`
      ${problem ? h`<div class="skl-ns">${need({ lead: tile(ic, 'nb'), title, sub: problem === 'off' && giver ? `Ask ${giver} for a new one.` : text, bad: true, end: btn(again, { act, size: 'sm' }) })}</div>` : ''}
      ${found.length === 1 ? h`<div class="skl-found">${card(found[0])}</div>` : found.length ? h`${sec(`${capital(inWords(found.length))} skills`, { note: 'In the files that you dropped', action: fresh.length > 1 ? secAct(`Add all ${fresh.length}`, 'use-all') : '' })}${list(found.map(line))}` : ''}
      ${several.length ? h`${sec(`${capital(inWords(several.length))} skills`, { note: 'At this link' })}${list(several.map((s) => row({ lead: tile('file'), title: niceName(s.name), sub: s.description, act: 'one', data: { key: `one:${s.url}`, url: s.url }, expanded: false, end: note(s.kept ? 'You have it' : ''), chev: true })))}` : ''}
      <input type="file" multiple accept=".md,.markdown,.txt,.zip,.skill" hidden>
      ${sec('Another way')}${list([
    row({ lead: tile('edit'), title: 'Write it', sub: 'Start with an empty page', act: 'write', chev: true }),
    row({ lead: tile('ul'), title: reading ? 'Loop reads it' : TOUCH ? 'Choose a file' : 'Drop a file here', sub: TOUCH ? 'A SKILL.md file, or a zip that has one' : 'A SKILL.md file, or a folder that has one', act: 'pick', chev: true, cls: over ? 'on' : '' }),
    row({ lead: tile('spark'), title: 'Let an agent write it', sub: 'When it did a job well, say: Save this as a skill', wrap: true, end: btn('Copy', { act: 'copy', kind: 'o', size: 'sm' }) }),
  ])}
      ${mac.length ? h`${sec(/Mac/.test(navigator.platform) ? 'On This Mac' : 'On this computer', { note: 'Only one agent has these now', action: mac.length > 1 ? secAct(`Add all ${mac.length}`, 'mac-all') : '' })}${list([
    ...shown.map((s) => row({ lead: face({ name: s.agent }, 'skl-f34'), title: niceName(s.name), sub: s.description || '', data: { key: `mac:${s.id}` }, end: btn('Add', { act: 'mac', size: 'sm', data: { id: s.id } }) })),
    shown.length < mac.length ? row({ lead: tile('more'), title: h`<span class="skl-mut">Show ${mac.length - shown.length} more</span>`, act: 'mac-more', cls: 'sm', strong: false }) : '',
  ])}` : ''}`;
    return sheet({ title: 'Add a skill', body: h`${ask.box(ask.q.trim() ? rows() : [])}${ask.q.trim() ? '' : rest}` });
  }
  const draw = () => paint(root, view());

  /* ---------- files and links ---------- */

  /** What the person needs to know of each skill, before it is on the page. */
  async function prepare(list) {
    for (const f of list) {
      const head = headOf(f.content);
      f.key = `f${Math.random().toString(36).slice(2)}`;
      f.name = niceName(f.name || head.name || f.called) || 'New skill';
      f.description = f.description || head.description;
      f.twin = twinOf(f);
    }
    // The text of a skill that the person has already, to say what is different.
    await Promise.all(list.filter((f) => f.twin).map(async (f) => { f.twin = (await ui.api(`${SKILLS}/${encodeURIComponent(f.twin.id)}`).catch(() => null))?.skill || f.twin; }));
    return list;
  }
  async function take(list) {
    problem = '';
    found = await prepare(list);
    ask.set('');
    root.querySelector('.skl-found, .skl-ns, .S')?.scrollIntoView({ block: 'nearest' });
  }
  async function read(files) {
    reading = true;
    draw();
    const got = await skillsIn(await files).catch(() => ({ skills: [], problem: 'broken' }));
    reading = false;
    if (!ui.isCurrent()) return;
    several = [];
    await take(got.skills);
    problem = got.problem;
    draw();
  }
  /** What a public link has: the server reads it. */
  const fromLink = async (link) => {
    const { skill, skills: all } = await ui.send('POST', `${SKILLS}/from-link`, { url: link });
    return skill ? { one: { called: skill.called, content: skill.content, files: skill.files, flags: skill.flags, others: skill.left, link: skill.url } } : { all };
  };
  /** The skill of a link. Its text is of a stranger: the server looks through it first. */
  async function readLink(link = ask.q.trim()) {
    const token = tokenOf(link);
    const at = `/api/share/${encodeURIComponent(token)}`;
    let given = [];
    let why = '';
    lastLink = link;
    reading = true;
    several = [];
    draw();
    try {
      const got = token ? null : await fromLink(link);
      const share = token ? await ui.api(at) : null;
      if (got?.one) given = [got.one];
      else if (got) several = got.all;
      else if (share.kind === 'profile') { ui.go(`#install/${encodeURIComponent(token)}`); return; }
      else if (share.ended) [why, giver] = ['off', share.by];
      else {
        const { bundle } = await ui.api(`${at}/bundle`);
        const plan = await ui.send('POST', '/api/profiles/import/preview', { bundle });
        given = plan.skills.map(({ name, description, content, flags, needs, omittedFiles }) => ({ name, description, content, flags, needs, others: omittedFiles, by: share.by, token }));
      }
    } catch (err) {
      if (!token && NO_LINK[err.data?.code]) why = NO_LINK[err.data.code];
      else if (err.status !== 404) ui.toast(err.message, { kind: 'err' });
      else why = link.replace(/^https?:\/\//, '').startsWith(`${location.host}/`) ? 'link' : 'other';
    } finally { reading = false; }
    if (!ui.isCurrent()) return;
    if (given.length || several.length || why) await take(given);
    problem = why;
    draw();
  }

  root.addEventListener('change', (e) => {
    if (!e.target.files?.length) return;
    read(chosen([...e.target.files]));
    e.target.value = '';
  });
  const hasFile = (e) => [...(e.dataTransfer?.types || [])].includes('Files');
  const onOver = (e) => {
    if (!hasFile(e)) return;
    e.preventDefault();
    if (!over) { over = true; draw(); }
  };
  const onOut = (e) => { if (over && !e.relatedTarget) { over = false; draw(); } };
  const onDrop = (e) => {
    if (!hasFile(e)) return;
    e.preventDefault();
    over = false;
    read(dropped(e.dataTransfer));
  };
  for (const [type, fn] of [['dragover', onOver], ['dragleave', onOut], ['drop', onDrop]]) {
    window.addEventListener(type, fn);
    ui.onLeave(() => window.removeEventListener(type, fn));
  }

  /* ---------- saving ---------- */

  const all = () => [...found, ...several.map((s) => s.f).filter(Boolean)];
  const of = (hit) => all().find((f) => f.key === (hit.dataset.f || hit.dataset.key));
  /** The person who made the link sees how many people added it. */
  const counted = (f) => { if (f.token) ui.send('POST', `/api/share/${encodeURIComponent(f.token)}/added`).catch(() => {}); };
  async function save(f, { name = f.name, over: twin = null } = {}) {
    const content = !hasHead(f.content) ? f.content : name !== f.name || !headOf(f.content).name ? setHead(f.content, { name }) : f.content;
    const gone = twin && f.files && !f.others ? (twin.files || []).filter((path) => !f.files.some((file) => file.path === path)) : []; // the new one does not have them
    const files = [...(f.files || []), ...gone.map((path) => ({ path, text: null }))];
    const got = await ui.send('POST', SKILLS, {
      name, description: f.description || '', content,
      ...(files.length ? { files } : {}), ...(f.link ? { from: f.link } : {}),
      ...(twin ? { id: twin.id, overwrite: true, profiles: twin.profiles } : idFor(name)),
    });
    counted(f);
    found = found.filter((x) => x !== f);
    skills = [got.skill, ...skills.filter((s) => s.id !== got.skill.id)];
    return got.skill;
  }
  async function saveOne(hit, how) {
    const f = of(hit);
    const one = several.find((s) => s.f === f);
    const last = found.length === 1;
    await busy(hit, async () => {
      try {
        const skill = await save(f, how);
        if (one) { one.kept = true; one.f = null; closeOpen(root.querySelector('.sh-b'), { focus: true }); }
        if (!last) { ui.toast(`${titleOf(skill)} is ready for your agents`); draw(); return; }
        sayNext(() => ui.toast(`${titleOf(skill)} is ready for your agents`));
        ui.go(hrefOf(skill));
      } catch (err) {
        if (err.data?.code === 'SECRET_IN_SKILL' && (last || one)) { f.secret = how; show(f); } else ui.toast(saveProblem(err), { kind: 'err' });
      }
    });
  }
  /** The keys in the text go to the Vault, and the text gets their names. Then it saves. */
  async function keysToVault(hit) {
    const f = of(hit);
    const how = f.secret;
    const files = f.files || [];
    try {
      const { texts } = await busy(hit, () => ui.send('POST', `${SKILLS}/keys`, { texts: [f.content, f.description || '', ...files.map((file) => file.text)], skill: f.name }));
      [f.content, f.description] = texts;
      if (f.files) f.files = files.map((file, i) => ({ ...file, text: texts[2 + i] }));
      f.secret = null;
      await saveOne(hit, how);
    } catch (err) { ui.toast(err.message, { kind: 'err' }); }
  }
  /** "Lead follow-up 2": a name that no skill has. */
  function freeName(name) {
    let n = 2;
    while (skills.some((s) => s.id === slug(`${name} ${n}`))) n += 1;
    return `${name} ${n}`;
  }
  const showMac = (got) => { mac = got.skills || []; draw(); };
  async function addFromMac(hit, ids) {
    await busy(hit, async () => {
      try {
        const got = await ui.send('POST', `${MAC}/add`, { skills: ids });
        const n = Number(got.added?.skills) || 0;
        ui.toast(n === 1 ? `${ids.length === 1 ? niceName(mac.find((s) => s.id === ids[0])?.name) : 'One skill'} is ready for your agents` : `${plural(n, 'skill')} are ready for your agents`);
        if (got.problem) ui.toast(got.problem, { kind: 'err' });
      } catch (err) { ui.toast(saveProblem(err), { kind: 'err' }); }
      await ui.fresh(MAC).then(showMac, () => {});
    });
  }

  acts(root, {
    link: () => { if (!reading) readLink(); },
    retry: () => { if (!reading) readLink(lastLink); },
    one: (hit) => openRow(hit, async (host) => {
      const one = several.find((s) => s.url === hit.dataset.url);
      const got = await fromLink(one.url);
      if (!got.one) throw new Error('There is no skill at this link.');
      [one.f] = await prepare([got.one]);
      one.f.host = host;
      return card(one.f);
    }),
    file: (hit) => openRow(hit, () => fileView(hit.dataset.path, of(hit).files.find((file) => file.path === hit.dataset.path).text), { scope: hit.closest('.skl-fl') }),
    'all-files': (hit) => { const f = of(hit); f.allFiles = true; show(f); },
    'read-file': (hit) => {
      const f = of(hit);
      const panel = hit.closest('.P');
      f.allFiles = true;
      show(f);
      const at = [...panel.querySelectorAll('[data-act=file]')].find((el) => el.dataset.path === hit.dataset.path);
      if (at.getAttribute('aria-expanded') !== 'true') at.click();
      at.scrollIntoView({ block: 'center' });
    },
    again: () => { problem = ''; draw(); root.querySelector('[data-ask]').focus(); },
    pick: () => root.querySelector('input[type=file]').click(),
    write: () => {
      const text = ask.q.trim();
      startNew(ui, !text ? {} : wordsOf(text).length < 5 ? { name: capital(text) } : { description: text }); // a few words are a name
    },
    edit: (hit) => { const f = of(hit); startNew(ui, { name: f.name, description: f.description, content: f.content, files: f.files, from: f.link, saved: () => counted(f) }); },
    no: (hit) => {
      if (several.some((s) => s.f === of(hit))) { closeOpen(root.querySelector('.sh-b'), { focus: true }); return; }
      found = found.filter((f) => f !== of(hit));
      draw();
    },
    use: (hit) => saveOne(hit, { over: of(hit).twin }),
    both: (hit) => saveOne(hit, { name: freeName(of(hit).name) }),
    'to-vault': keysToVault,
    'use-all': (hit) => busy(hit, async () => {
      let n = 0;
      try {
        for (const f of found.filter((x) => !x.twin)) { await save(f); n += 1; }
        ui.toast(`${plural(n, 'skill')} are ready for your agents`);
      } catch (err) { ui.toast(saveProblem(err), { kind: 'err' }); }
      draw();
    }),
    copy: () => ui.copy(forAgent(), 'Copied. Paste it to an agent'),
    mac: (hit) => addFromMac(hit, [hit.dataset.id]),
    'mac-all': (hit) => addFromMac(hit, mac.map((s) => s.id)),
    'mac-more': () => { macAll = true; draw(); },
  });

  draw();
  const mine = ui.load(SKILLS, (got) => { skills = got.skills || []; }).catch(() => {});
  if (looksLikeLink(ask.q)) mine.then(() => readLink()); // a link that was pasted on the page before, or the page of a shared skill
  if (ui.onThisMac()) ui.load(MAC, showMac).catch(() => {}); // a Loop on another computer cannot see this Mac
  return {
    route: () => false,
    busy: () => found.length + several.length > 0,
    shown: () => { likeAdd(ui, '#skills'); sayNow(); if (ask.q) root.querySelector('[data-ask]').focus(); },
  };
}
