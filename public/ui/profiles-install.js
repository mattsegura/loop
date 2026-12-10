// A profile from another person: what comes in, each part of it read, and then the yes. Its text is of a stranger and
// can try to fool a person or an agent. So this page shows it as text only, and "Add it" waits until each part was
// read. Loop plans it, checks it and adds it (lib/profile-import.mjs). Of a profile that the person has already, it shows
// what is new.
//   #install=v1.…      the profile is in the link          #install/<token>   a short link
//   #install           paste a link, or choose a file
import { acts, btn, busy, choices, closeOpen, day, empty, h, icon, logo, names, need, note, openRow, paint, PRIVATE, row, sec, sheet, tile, toggle } from './kit.js';
import { accountState, appName, knownLogo, profilesOf } from './facts.js';
import { accountTag, closeWithX, count, upper, waitsFor, whyOut } from './profiles-parts.js';

// What Loop can find in a text: what the row says, and what the person should know about it. The worst is first.
const FOUND = {
  command_pipe: ['It runs a script on your computer', 'An agent that uses it can do that. Read it with care.'],
  injection_phrase: ['It tells the agent to ignore rules', 'An honest one does not need that.'],
  hidden_text: ['It has hidden text', 'Loop shows you that text, too.'],
  vault_ref: ['It wanted one of your secrets', 'Loop took that out.'],
  secret_shape: ['It had a key in it', 'Loop took that out.'],
  foreign_url: ['It sends the agent to other sites', ''],
  path: ['It named a folder on a computer', 'Loop took that out.'],
};
const ODD = ['It has something odd in it', 'Read it with care.'];
const worst = (flags) => Object.keys(FOUND).filter((code) => flags.some((f) => f.code === code)).concat(flags.map((f) => f.code).filter((code) => !FOUND[code]));
const foundIn = (flags) => { const all = worst(flags); return `${(FOUND[all[0]] || ODD)[0]}${all.length > 1 ? `, and ${count(all.length - 1, 'more thing')}` : ''}`; };

// Letters that nobody can see. Loop shows them in the long texts; here they go out of the names.
const HIDDEN = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/g;
const plain = (v) => (typeof v === 'string' ? v.replace(HIDDEN, '')
  : Array.isArray(v) ? v.map(plain)
    : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([key, x]) => [key, plain(x)])) : v);

const BIGGEST = 600 * 1024; // a bundle can be 512 KB (lib/profile-export.mjs)
const PROBLEMS = {
  PROFILE_INSTALL_DIGEST: ['It is not all here', 'A part was cut off, or somebody changed it. Ask for it again.'],
  PROFILE_INSTALL_TOO_LARGE: ['It is too big for Loop', 'A profile can be 512 KB.'],
};

export async function install(root, ui, route) {
  let overview = null;
  let given = null; // what Loop reads again at the yes: { link }, { text } or { bundle }
  let plan = null; // what would come in
  let by = ''; // who made it, when Loop knows
  let changedAt = ''; // and when they changed it
  let problem = null; // [title, text, 'file' | 'link' | 'ended']
  let rules = false; // the person takes its stricter rules
  let seen = new Set(); // what the person read ('skill:0', 'know'), trusts ('to:c1 api.acme.com') and leaves out ('out:c2')
  let choice = {}; // the account for an app, where the person has several
  let others = false; // people show profiles to everybody (/profiles)

  const same = (a, b) => String(a).trim().toLowerCase() === String(b).trim().toLowerCase();
  const accountOf = (id) => overview.mcps.find((m) => m.id === id);
  // What would come in. Of a profile that the person has already (plan.mine): what is new in it.
  const rows = () => plan.connections.filter((r) => r.state !== 'blocked' && !r.kept);
  const out = () => plan.connections.filter((r) => r.state === 'blocked' && !r.kept);
  const skills = () => plan.skills.filter((s) => !(plan.mine && s.installed));
  const unsafe = () => plan.instructions.flags.length > 0 && !plan.instructions.same;
  const leaving = () => [...plan.leaves.apps, ...plan.leaves.skills];
  const nothingNew = () => plan.mine && plan.instructions.same && ![rows, out, skills, leaving].some((list) => list().length);
  const toOf = (r) => `to:${r.ref} ${r.host}`;

  /* ---------- to read it ---------- */

  async function read(what, from) {
    try {
      plan = plain(await ui.send('POST', '/api/profiles/import/preview', what));
      given = what;
      problem = null;
    } catch (err) {
      plan = null;
      problem = [...(PROBLEMS[err.data?.code] || (from === 'file' ? ['Loop cannot read this file', 'Choose a file that you got from Loop.'] : ['Loop cannot read this link', 'Ask for a new one.'])), from];
    }
    draw();
  }
  async function readShare(token) {
    const at = `/api/share/${encodeURIComponent(token)}`;
    try {
      const share = await ui.api(at);
      if (share.kind === 'skill') { ui.go(`#skills/add?q=${encodeURIComponent(`${location.origin}/s/${token}`)}`); return; }
      by = plain(share.by || '');
      if (!share.ended) {
        const copy = await ui.api(`${at}/bundle`);
        changedAt = copy.changedAt || '';
        await read({ bundle: copy.bundle }, 'link');
        return;
      }
    } catch (err) {
      if (err.status !== 404 && err.status !== 410) throw err;
    }
    problem = ['This link ended', `Ask ${by || 'the person who sent it'} for a new one.`, 'ended'];
    draw();
  }
  /** What the person pasted: a link, or the text of a file. */
  async function readText(text) {
    let link = null;
    try { link = new URL(text); } catch { /* not a link */ }
    const token = link && (/^\/s\/([\w-]+)\/?$/.exec(link.pathname) || /^#install\/([\w-]+)$/.exec(link.hash))?.[1];
    if (token && link.origin === location.origin) ui.go(`#install/${token}`);
    else if (token) { problem = ['This link is of another Loop', `Open it in your browser, and add it at ${link.host}.`, 'link']; draw(); } else await read({ text }, 'link');
  }
  async function readFile(file) {
    if (file.size <= BIGGEST) { await read({ text: await file.text() }, 'file'); return; }
    problem = [...PROBLEMS.PROFILE_INSTALL_TOO_LARGE, 'file'];
    draw();
  }

  /* ---------- to add it ---------- */

  /** What the person must still do, as the line under "Add it". '' = nothing. */
  function left() {
    const unread = skills().filter((_, i) => !seen.has(`skill:${i}`)).length;
    const open = rows().filter((r) => r.state === 'choose' && !choice[r.ref]).length;
    const strange = rows().filter((r) => r.newDestination && !seen.has(toOf(r))).length;
    const parts = [
      unread ? `read ${unread < skills().length ? count(unread, 'more skill') : unread === 1 ? 'the skill' : `the ${count(unread, 'skill')}`}` : '',
      unsafe() && !seen.has('know') ? 'read what the agent knows' : '',
      open ? `choose ${open === 1 ? 'an account' : 'the accounts'}` : '',
      strange ? `say that you trust ${strange === 1 ? 'the new address' : `the ${count(strange, 'new address', 'new addresses')}`}` : '',
      out().some((r) => !seen.has(`out:${r.ref}`)) ? `look at what Loop leaves out` : '',
    ].filter(Boolean);
    return parts.length ? `${upper(names(parts, parts.length))}, then you can ${plan.mine ? 'choose' : 'add it'}.` : '';
  }

  /** A name that no profile has: "Sales 2". */
  function freeName(name) {
    const taken = (n) => profilesOf(overview).some((p) => same(p.name, n));
    for (let n = 2; ; n += 1) if (!taken(`${name.slice(0, 56)} ${n}`)) return `${name.slice(0, 56)} ${n}`;
  }

  /** Adds it, or brings what is new into the profile `mine` that the person has already. */
  async function add(mine = null) {
    if (left() || !plan.canInstall) return;
    const { connections } = plan;
    const name = mine?.name || plan.profile.name;
    const twin = !mine && !plan.partial && profilesOf(overview).some((p) => same(p.name, name));
    const asMine = connections.filter((r) => r.kept && r.connectionId).map((r) => [r.ref, r.connectionId]);
    let got;
    try {
      got = await ui.send('POST', '/api/profiles/import', {
        ...given,
        ...(mine ? { update: mine.id } : {}),
        operationId: plan.bundleHash,
        choices: { ...Object.fromEntries(asMine), ...choice },
        confirm: { reviewed: true, newDestinations: connections.filter((r) => r.newDestination && seen.has(toOf(r))).map((r) => r.ref), applyPosture: rules },
      });
    } catch (err) {
      // Look again: Loop changed since the person read it, or the profile is here and only the answer did not come.
      await read(given, 'link');
      if (!plan?.installed) { ui.toast(err.message, { kind: 'err' }); return; }
      got = { profile: plan.profile };
    }
    const { id } = got.profile || got.checklist.profile;
    if (twin && !got.resumed) await ui.send('PATCH', `/api/profiles/${encodeURIComponent(id)}`, { name: freeName(name) }).catch(() => {});
    if (!ui.isCurrent()) return;
    const at = `#profiles/${encodeURIComponent(id)}`;
    ui.go(mine && !waitsFor(got.checklist).length ? at : `${at}/setup`);
    const lost = (got.errors || []).map((e) => connections.find((r) => r.ref === e.ref)?.name);
    if (lost.length) setTimeout(() => ui.toast(`${name} is here, but ${names(lost, 3)} did not come in.`, { kind: 'err' }), 600);
    else if (mine) ui.toast(`${name} is up to date`, got.undo ? { undo: () => goBack(id, got.undo) } : {});
  }
  const goBack = (id, change) => ui.send('POST', `/api/profiles/${encodeURIComponent(id)}/history/${change}/undo`)
    .then(() => ui.toast('Undone'), (err) => ui.toast(err.message, { kind: 'err' }));

  /* ---------- the page ---------- */

  const did = (text) => h`<span class="E k">${icon('check')}${text}</span>`;
  /** The button of one part, or the green words when the person did it. */
  const part = (id, ask, done) => (seen.has(id) ? did(done) : btn(ask, { act: 'ok', kind: 'o', size: 'sm', data: { id } }));
  const flagLine = (f) => {
    const [title, text] = FOUND[f.code] || ODD;
    return need({ lead: tile('alert', 'wb'), title, sub: f.hosts?.length ? `${f.hosts.join(', ')}` : text });
  };

  // A stranger can call an app "Gmail" that is not Gmail. So the logo of a brand is here only when the address is the
  // brand's own (gmail: mail.gmail.com), or Loop knows the app itself: then the name is Loop's.
  function brandOf(r) {
    const src = knownLogo(r.app || r.name);
    const brand = /([a-z0-9]+)\.svg$/.exec(src)?.[1];
    return r.kind === 'hub' || new RegExp(`(^|\\.)${brand}\\.com$`).test(r.host || '') ? src : '';
  }
  function appRow(r) {
    const picked = accountOf(choice[r.ref] || r.connectionId);
    const account = picked || accountOf(r.choices?.[0]?.id);
    const name = account ? appName(account) : r.name;
    const lead = logo({ name, logo: account ? account.logo : brandOf(r) });
    const have = plan.mine ? `New in ${plan.mine.name}` : 'You have it';
    if (r.choices?.length > 1) return h`<div class="R" data-key="app:${r.ref}"><button type="button" class="hit" data-act="choose" data-id="${r.ref}" aria-label="Choose an account of ${name}" aria-expanded="false"></button>${lead}<div class="T"><b>${name}</b><s>${have}</s></div><span class="E ${picked ? '' : 'w'}">${picked ? accountTag(picked, overview) || 'Main' : 'Choose an account'}</span>${icon('down')}</div>`;
    const later = { connect: 'You sign in after this', hub_connect: `You sign in with ${r.via} after this`, needs_hub: `It comes with ${r.via}. You add that after this`, key_needed: 'It needs a key after this', local_setup: 'It is a program for your computer. You set it up after this' }[r.state];
    const bad = account && r.state !== 'ready' ? accountState(account).text : '';
    const end = r.newDestination ? part(toOf(r), 'Trust it', 'You trust it')
      : !account ? note('New') : note(bad || accountTag(account, overview), bad ? 'w' : '');
    return h`<div class="R st" data-key="app:${r.ref}">${lead}<div class="T wr"><b>${name}</b><s>${r.newDestination ? `Your agents send data to ${r.host}. ${later}.` : account ? have : later}</s></div>${end}</div>`;
  }
  const outRow = (r) => h`<div class="R st" data-key="out:${r.ref}">${tile('alert', 'nb')}<div class="T wr"><b>${r.name}</b><s>${whyOut(r)}${r.commandText ? h` <code class="mo pf-cmd">${r.commandText}</code>` : ''}</s></div>${part(`out:${r.ref}`, 'Leave it out', 'Left out')}</div>`;
  function skillRow(s, i) {
    const odd = s.flags.length > 0;
    return h`<div class="R" data-key="skill:${i}"><button type="button" class="hit" data-act="read" data-id="${i}" aria-label="Read ${s.name}" aria-expanded="false"></button>${odd ? tile('alert', 'wb') : tile('file')}<div class="T ${odd ? 'wr' : ''}"><b>${s.name}</b><s class="${odd ? 'w' : ''}">${odd ? `${foundIn(s.flags)}` : s.changed ? 'It takes the place of yours' : s.description}</s></div>${seen.has(`skill:${i}`) ? did('You read it') : btn('Read it', { act: 'read', kind: 'o', size: 'sm', data: { id: i } })}</div>`;
  }
  const leaves = ({ id, name }, lead) => row({ lead, title: name, sub: `It leaves ${plan.mine.name}. You keep it.`, cls: 'st', data: { key: `leaves:${id}` } });
  const reader = (s, i) => h`<div class="OP pf-op pf-read">${s.flags.map(flagLine)}${s.needs.length || s.omittedFiles ? h`<p class="Q mt">${s.needs.length ? `It works with ${names(s.needs, 5)}. ` : ''}${s.omittedFiles ? `${upper(count(s.omittedFiles, 'file'))} of it did not come with the link.` : ''}</p>` : ''}<div class="pf-raw mt" role="region" aria-label="The text of ${s.name}">${s.content}</div><div class="fx mt">${btn('I read it', { act: 'ok', size: 'sm', data: { id: `skill:${i}` } })}</div></div>`;

  /** What became of the profile that the person has already. */
  function sinceThen() {
    if (!plan.mine.sameLink || !given.bundle) return 'This one is not the same.';
    return `${by || 'Somebody'} changed it${changedAt > plan.mine.addedAt ? ` on ${day(changedAt)}` : ''}.`;
  }
  function review() {
    const { mine } = plan;
    const name = mine?.name || plan.profile.name;
    const twin = plan.partial || mine ? null : profilesOf(overview).find((p) => same(p.name, name));
    const todo = left();
    const { text, flags } = plan.instructions;
    const [goneApps, goneSkills] = mine ? [plan.leaves.apps, plan.leaves.skills] : [[], []];
    const [nApps, nSkills] = [rows().length + goneApps.length, skills().length + goneSkills.length];
    const asks = plan.approvalPosture?.applicable ? (plan.approvalPosture.writes === 'ask' ? 'changes something' : 'deletes something') : '';
    return sheet({
      title: mine ? `You have ${name} already` : `Add ${name} to your Loop?`,
      sub: mine ? sinceThen() : `${by ? `${by} made it. ` : ''}Read what it does before you add it.`,
      body: h`${plan.partial ? h`<div class="L" data-key="partial">${row({ lead: tile('sync'), title: 'You began to add this before', sub: 'Loop adds what is missing.', cls: 'st' })}</div>` : ''}
        ${twin ? h`<div class="L" data-key="twin">${row({ lead: tile('layers'), title: `You have ${twin.name} already`, sub: 'This one comes in next to it.', end: btn('Look at yours', { href: `#profiles/${encodeURIComponent(twin.id)}`, kind: 'o', size: 'sm' }), cls: 'st' })}</div>` : ''}
        ${plan.integrity === 'missing' ? h`<div data-key="unchecked">${need({ lead: tile('alert', 'wb'), title: 'Loop cannot check this copy', sub: 'It has no check code, so somebody could have changed it on the way.' })}</div>` : ''}
        ${plan.profile.description && !mine ? h`<p class="Q c pf-about" data-key="about">“${plan.profile.description}”</p>` : ''}
        ${nApps ? h`${sec('Apps', { note: nApps })}<div class="L" data-key="apps">${rows().map(appRow)}${goneApps.map((a) => leaves(a, logo({ name: a.name, logo: accountOf(a.id)?.logo })))}</div>` : ''}
        ${nSkills ? h`${sec('Skills', { note: nSkills })}<div class="L" data-key="skills">${skills().map(skillRow)}${goneSkills.map((s) => leaves(s, tile('file')))}</div>` : ''}
        ${text && !plan.instructions.same ? h`${sec('What the agent knows', { note: plan.instructions.replaces ? 'It takes the place of yours' : '' })}<div data-key="know"><div class="L pf-know">${text}</div>${flags.map(flagLine)}${flags.length ? h`<div class="fx mt">${part('know', 'I read it', 'You read it')}</div>` : ''}</div>` : ''}
        ${plan.jobDefaults.length ? h`${sec('Which app for which job')}<div class="L in" data-key="jobs">${plan.jobDefaults.map((d) => h`<div class="R sm st"><div class="T li wr"><b>${d.job}: ${d.targetName}</b>${d.note ? h`<s>${d.note}</s>` : ''}</div></div>`)}</div>${plan.jobDefaultsFit ? '' : h`<p class="Q mt">You have many of these. Loop takes the ones that fit.</p>`}` : ''}
        ${asks ? h`${sec('Its rules')}<div class="L in" data-key="rules">${row({ title: `Ask me before an agent ${asks}`, sub: 'This is for all your agents, not only for this profile.', end: toggle(rules, 'rules', { label: `Ask me before an agent ${asks}` }), cls: 'st', wrap: true })}</div>` : ''}
        ${out().length ? h`${sec('Loop leaves these out', { note: out().length })}<div class="L" data-key="out">${out().map(outRow)}</div>` : ''}
        <div class="ct ml" data-key="yes">${mine
    ? h`${btn('Update mine', { act: 'update', size: 'lg', disabled: Boolean(todo) })}${mine.full ? '' : btn('Keep both', { act: 'add', kind: 'o', size: 'lg', disabled: Boolean(todo) })}`
    : h`${btn('Add it', { act: 'add', size: 'lg', disabled: Boolean(todo) })}${btn('No', { href: '#agents', kind: 'g', size: 'lg' })}`}</div>
        <p class="Q c mt" role="status" data-key="left">${todo}</p>`,
    });
  }

  const chooser = (label, cls = 'B o') => h`<label class="${cls} pf-file">${label}<input type="file" accept=".json,.md,.txt,application/json,text/markdown,text/plain" data-file></label>`;
  const card = (body) => sheet({ size: 'card', title: '', body });
  const page = () => {
    if (problem) {
      const [title, text, from] = problem;
      return card(h`<div class="H">${tile(from === 'file' ? 'file' : 'link', from === 'ended' ? 'hg' : 'hg nb')}<b>${title}</b><p>${text}</p>${from === 'file' ? chooser('Choose another', 'B') : from === 'ended' ? btn('Go to Home', { href: '#home' }) : btn('Try another', { act: 'again' })}</div>`);
    }
    if (!plan) {
      return sheet({
        title: 'Add a profile',
        sub: 'Somebody sent you a link or a file. You read it before Loop adds anything.',
        body: h`<form class="X pf-new"><div class="XH ${PRIVATE}"><input name="link" placeholder="Paste the link" aria-label="The link" autocomplete="off" spellcheck="false" data-focus></div>${chooser(h`${tile('file')}<span class="T"><b>Choose a file</b><s>Or drop it here</s></span>`, 'R pf-drop')}<div class="PF"><span>Or <a class="lk" href="#profiles/new">make your own profile</a>${others ? h`, or <a class="lk" href="/profiles">look at what others made</a>` : ''}</span><span class="z"></span>${btn('Read it', { type: 'submit' })}</div></form>`,
      });
    }
    if (plan.installed || nothingNew()) {
      const { id, name } = plan.mine || plan.profile;
      return card(empty({ icon: 'layers', title: `You have ${name} already`, text: 'It is the same one.', action: btn('Open it', { href: `#profiles/${encodeURIComponent(id)}` }) }));
    }
    if (!plan.canInstall) {
      const full = profilesOf(overview).length >= 50;
      return card(empty({ icon: 'layers', title: full ? 'You have 50 profiles' : 'Loop cannot add this', text: full ? 'That is the most that Loop can have now.' : plan.reason, action: btn('Show them', { href: '#agents' }) }));
    }
    return review();
  };
  function draw() {
    if (!ui.isCurrent()) return;
    ui.title(plan && !plan.installed ? `Add ${plan.profile.name}` : 'Add a profile');
    paint(root, page());
  }

  overview = await ui.load('/api/overview', (answer) => { overview = answer; if (plan) draw(); });
  if (route.link) await read({ link: route.link }, 'link');
  else if (route.sub) await readShare(route.sub);
  else {
    draw();
    ui.load('/api/share', ({ items }) => { others = items.length > 0; draw(); }).catch(() => {});
  }

  /* ---------- clicks ---------- */

  acts(root, {
    add: (hit) => busy(hit, () => add()),
    update: (hit) => busy(hit, () => add(plan.mine)),
    again: () => { if (route.sub || route.link) ui.go('#install'); else { problem = null; draw(); root.querySelector('[name=link]').focus(); } },
    rules: () => { rules = !rules; draw(); },
    read(from) {
      const i = Number(from.dataset.id);
      openRow(from.closest('.R').querySelector('.hit'), () => reader(skills()[i], i));
    },
    choose: (hit) => {
      const r = plan.connections.find((c) => c.ref === hit.dataset.id);
      openRow(hit, () => h`<div class="OP pf-op">${choices(r.choices.map((c) => [c.id, accountTag(accountOf(c.id) || c, overview) || 'Main']), choice[r.ref] || r.connectionId, 'take', { data: { id: r.ref } })}</div>`);
    },
    take(hit) {
      choice[hit.dataset.id] = hit.dataset.value;
      closeOpen(root.querySelector('.sh-b'), { focus: true });
      draw();
    },
    ok(hit) {
      seen.add(hit.dataset.id);
      if (hit.closest('.opn')) closeOpen(root.querySelector('.sh-b'));
      draw();
      [...root.querySelectorAll('.R .B[data-act], [data-act=add], [data-act=update]')].find((b) => !b.disabled)?.focus({ preventScroll: true }); // on to the next part
    },
  });
  root.addEventListener('submit', (e) => {
    e.preventDefault();
    const text = e.target.elements.link.value.trim();
    if (text) busy(e.target.querySelector('[type=submit]'), () => readText(text));
  });
  root.addEventListener('paste', (e) => {
    const text = e.target.name === 'link' ? e.clipboardData?.getData('text').trim() : '';
    if (!text) return;
    e.preventDefault();
    e.target.value = text;
    busy(e.target.form.querySelector('[type=submit]'), () => readText(text));
  });
  root.addEventListener('change', (e) => { if (e.target.matches('[data-file]') && e.target.files[0]) readFile(e.target.files[0]); });
  root.addEventListener('dragover', (e) => e.preventDefault());
  root.addEventListener('drop', (e) => {
    e.preventDefault();
    if (e.dataTransfer?.files[0]) readFile(e.dataTransfer.files[0]);
  });

  return {
    shown: () => closeWithX(ui),
    busy: () => seen.size > 0,
  };
}
