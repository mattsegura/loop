// One skill (#skills/<id>): what it tells an agent, what it needs, who can use it, its link and its older versions.
import { signInAgain } from './add.js';
import { GENERAL, needsFix, profileName, profilesOf } from './facts.js';
import { everyoneSwitch, sureOfEveryone } from './profiles-parts.js';
import { PRIVATE, acts, btn, busy, checks, clock, command, confirmIn, empty, faces, h, icon, kv, list, lk, logo, names, need, note, openRow, openTile, paint, row, sec, sheet, tile } from './kit.js';
import { bodyOf, changesIn, compare, compareView, fileView, isScript, plainOf, skillText } from './skills-file.js';
import { OVERVIEW, SKILLS, USES, agentsFor, appsNeeded, capital, dayIn, dayOf, hrefOf, inWords, isCore, isNews, markSeen, quietly, sayNow, textBefore, titleOf, useOfSkill, useWords, usesFrom } from './skills-text.js';
import { remove } from './undo.js';

const FILES_MAX = 8;
/** The secrets that a skill uses: {{vault:STRIPE_KEY}} in its text. ({{vault:KEY}} only shows how to write one.) */
const keysOf = (skill) => (isCore(skill) ? [] : [...new Set([...String(skill.content || '').matchAll(/\{\{\s*vault:\s*([A-Za-z0-9_.-]+)\s*\}\}/g)].map((m) => m[1]))].filter((key) => !/^(KEY|NAME)$/i.test(key)));
// Why a skill cannot work, from the state of an app that it needs (accountState() in ui/facts.js).
const WHY = {
  missing: () => 'It cannot work without it.',
  signin: (app) => `${app} is signed out.`,
  key: (app) => `The key of ${app} does not work.`,
  broken: (app) => `${app} does not answer.`,
  off: (app) => `${app} is off.`,
  tools: (app) => `${app} can do nothing: all its tools are off.`,
};

export default async function page(root, ui, route) {
  const url = `${SKILLS}/${encodeURIComponent(route.path[0])}`;
  ui.back('Skills', '#skills');
  let skill = null;
  let overview = ui.peek(OVERVIEW) || null;
  let uses = new Map();
  let secrets = []; // the names in the Vault, for a skill that uses one
  let versions = null; // null = this Loop keeps none
  let share; // undefined = no links here · null = no link yet
  let news = false; // an agent saved it, and the person did not look yet
  let seen = ''; // the save that the person saw before
  let gone = false;
  let leaving = false;
  let long = false; // its text is long: one part of it shows
  let whole = false;
  let allFiles = false;
  let inPlace = null; // draws again what is open in place

  const older = () => (versions || []).filter((v) => !v.current);
  const canEdit = () => !isCore(skill);

  /* ---------- the page ---------- */

  function head() {
    const use = useOfSkill(skill, uses, overview);
    if (use) return h`${faces(use.agents)}<span>${useWords(use)}</span>`;
    if (isCore(skill)) return '';
    const by = skill.addedBy || {};
    const from = by.kind === 'agent' ? `${by.name || 'An agent'} saved it ${dayIn(skill.importedAt)}. ` : /^From /.test(skill.source || '') ? `${skill.source}. ` : '';
    return h`<span>${from}No agent used it in the last 30 days</span>`;
  }

  function notices() {
    const out = [];
    for (const app of appsNeeded(skill, overview)) {
      const why = WHY[app.state];
      if (why) out.push(need({ lead: logo({ name: app.name, logo: app.account?.logo }), title: `${titleOf(skill)} needs ${app.name}`, sub: why(app.name), end: appButton(app), data: { key: `need:${app.ref}` } }));
    }
    const scripts = (skill.files || []).filter(isScript);
    if (scripts.length && skill.addedBy?.kind !== 'owner' && !skill.scriptsRead) {
      out.push(need({ lead: tile('alert', 'wb'), title: 'It runs a script', sub: 'Read it before an agent uses it.', end: h`<span class="BS">${btn('Read it', { act: 'read-script', size: 'sm', data: { path: scripts[0] } })}${btn('Remove', { act: 'delete', size: 'sm', kind: 'g' })}</span>`, data: { key: 'script' } }));
    }
    if (skill.secret) out.push(need({ lead: tile('key', 'wb'), title: 'There is a key in it', sub: 'Each agent can read it.', end: btn('Put it in the Vault', { act: 'to-vault', size: 'sm' }), data: { key: 'secret' } }));
    const was = news ? textBefore(versions || [], skill, seen) : null;
    if (was) {
      out.push(list([row({ lead: tile('hist'), title: `${skill.addedBy?.name || 'An agent'} changed it ${dayIn(skill.importedAt)}`, sub: whatChanged(was), act: 'look', data: { key: 'changed', id: was.id }, expanded: false, cls: 'skl-two', end: h`<span class="BS">${lk('Look', 'look')}${btn('Put the old one back', { act: 'put-back', kind: 'o', size: 'sm', data: { id: was.id } })}</span>` })]));
    }
    if (isCore(skill)) out.push(list([row({ lead: tile('star'), title: 'This one comes with Loop', sub: 'You cannot change it. You can make a copy.', end: btn('Make a copy', { act: 'copy-skill', kind: 'o', size: 'sm' }) })]));
    return out.length ? h`<div class="skl-ns" data-key="notices">${out}</div>` : '';
  }
  function whatChanged(was) {
    const { added, removed } = changesIn(compare(plainOf(was), plainOf(skill)));
    const line = (n, word) => (n ? `${inWords(n)} ${n === 1 ? 'line is' : 'lines are'} ${word}` : '');
    const text = [line(added, 'new'), line(removed, 'gone')].filter(Boolean).join(', ');
    return text ? capital(text) : 'The words are the same';
  }

  const appButton = (app) => (app.state === 'missing' ? btn(app.name.length > 20 ? 'Add it' : `Add ${app.name}`, { href: `#add?q=${encodeURIComponent(app.name)}`, size: 'sm' })
    : app.state === 'signin' ? btn(app.do, { act: 'sign-in', size: 'sm', data: { id: app.account.id } })
      : btn(app.do || 'Look', { href: `#home?app=${encodeURIComponent(app.account.id)}`, size: 'sm' }));

  function needsView() {
    const apps = appsNeeded(skill, overview);
    const keys = keysOf(skill);
    const files = skill.files || [];
    const shown = allFiles || files.length <= FILES_MAX ? files : files.slice(0, FILES_MAX - 1);
    if (!apps.length && !keys.length && !files.length) return '';
    const part = (lead, title, sub, amber = false) => h`${lead}<span class="T"><b>${title}</b><s class="${amber ? 'w' : ''}">${sub}</s></span>`;
    return h`${sec('It needs')}<div class="GR c4 m2 skl-gr">
      ${apps.map((app) => h`<a class="TL hz" data-key="app:${app.ref}" href="${app.account ? `#home?app=${encodeURIComponent(app.account.id)}` : `#add?q=${encodeURIComponent(app.name)}`}">${part(logo({ name: app.name, logo: app.account?.logo }), app.name, (app.state === 'works' && app.account.accountLabel) || app.text, app.state === 'missing' || needsFix(app.state))}</a>`)}
      ${keys.map((key) => { const have = secrets.find((s) => s.key === key); return h`<a class="TL hz" data-key="key:${key}" href="${have ? `#vault/${encodeURIComponent(key)}` : '#vault/add'}">${part(tile('key'), have?.description || key, have ? 'Secret' : 'Not in the Vault', !have)}</a>`; })}
      ${shown.map((path) => h`<button type="button" class="TL hz" data-key="file:${path}" data-act="file" data-path="${path}" aria-expanded="false">${part(tile('file'), path.split('/').pop(), 'File')}</button>`)}
      ${shown.length < files.length ? h`<button type="button" class="TL hz ds" data-key="files" data-act="all-files">${part(tile('more'), `${files.length - shown.length} more`, 'Files')}</button>` : ''}
    </div>`;
  }

  function moreView() {
    const back = older().length;
    return h`${sec('More')}${list([
      row({ title: 'Who can use it', end: h`${note(whoText())}${icon('down')}`, act: 'who', expanded: false, cls: 'sm', strong: false, data: { key: 'who' } }),
      share === undefined || !canEdit() ? '' : row({ title: 'Share', end: note(share?.on ? (share.listed ? 'Everyone' : 'Anyone with the link') : 'Only you'), act: 'share', expanded: false, chev: true, cls: 'sm', strong: false, data: { key: 'share' } }),
      back && canEdit() ? row({ title: 'Older versions', end: note(String(back)), act: 'versions', expanded: false, chev: true, cls: 'sm', strong: false, data: { key: 'versions' } }) : '',
      canEdit() ? row({ title: 'Delete this skill', act: 'delete', cls: 'sm no', strong: false, data: { key: 'delete' } }) : '',
    ], 'in')}`;
  }

  function view() {
    if (gone) return sheet({ title: '', body: empty({ icon: 'trash', title: 'This skill is not here', text: 'It is deleted, or the link is old.', action: btn('All skills', { href: '#skills' }) }) });
    return sheet({
      title: titleOf(skill),
      body: h`<div class="ct skl-ct">${head()}</div>${notices()}
        ${sec('What it tells an agent', { action: canEdit() ? h`<a href="${hrefOf(skill)}/edit">Edit</a>` : '' })}
        <div class="L"><div class="skl-md ${PRIVATE} ${whole ? '' : 'cut'} ${long && !whole ? 'long' : ''}">${bodyOf(skill.content).trim() ? skillText(skill.content, { title: skill.name, files: skill.files || [] }) : h`<p>Nothing yet.</p>`}</div>${long ? h`<button type="button" class="skl-all" data-act="whole">${whole ? 'Show less' : 'Show all of it'}${icon('down', whole ? 'up' : '')}</button>` : ''}</div>
        ${needsView()}${moreView()}`,
    });
  }
  function draw() {
    if (!skill && !gone) return;
    paint(root, view());
    inPlace?.();
    if (skill) ui.title(titleOf(skill));
  }
  /** A long text shows one part of it, so that what is under it is not far away. */
  function measure() {
    const text = root.querySelector('.skl-md');
    if (!text?.offsetParent || whole) return;
    const is = text.scrollHeight > text.clientHeight + 4;
    if (is !== long) { long = is; draw(); }
  }

  /* ---------- what opens in place ---------- */

  const openIt = (hit, makeView) => openRow(hit, (host) => { inPlace = () => paint(host, makeView()); inPlace(); }, { onClose: () => { inPlace = null; } });

  const named = () => (skill.profiles || []).filter((p) => p !== GENERAL && profilesOf(overview).some((r) => r.id === p));
  const whoText = () => (!profilesOf(overview).length ? 'All your agents' : names(named().map((p) => profileName(p, overview))) || 'General');
  function whoView() {
    const who = (profile) => names(agentsFor(overview?.agentKeys, skill, profile).map((a) => a.name), 3);
    const general = who(GENERAL);
    return h`<div class="OP skl-op"><div class="R sm st"><i class="CK on" aria-hidden="true"></i><span class="T li wr"><b>General</b><s>${general ? `${general} can use each skill` : 'An agent in General can use each skill'}</s></span></div>
      ${checks(profilesOf(overview).map((p) => [p.id, p.name, who(p.id) || 'No agents yet']), new Set(named()), 'profile')}</div>`;
  }
  async function setProfile(hit) {
    const set = new Set(named());
    const id = hit.dataset.value;
    if (!set.delete(id)) set.add(id);
    const was = skill;
    skill = { ...skill, profiles: set.size ? [...set] : [GENERAL] };
    draw();
    try {
      const got = await ui.send('PATCH', url, { profiles: skill.profiles });
      if (got?.skill) skill = { ...skill, profiles: got.skill.profiles };
    } catch (err) {
      skill = was;
      ui.toast(err.message, { kind: 'err' });
    }
    draw();
  }

  function shareView() {
    if (share && !share.on) return h`<div class="OP skl-op">${row({ lead: tile('link'), title: 'The link is off', sub: `Nobody new can add ${titleOf(skill)}.`, cls: 'sm', end: btn('Turn it on', { act: 'share-set', size: 'sm', data: { on: '1' } }) })}</div>`;
    return h`<div class="OP skl-op p ${PRIVATE}"><p>Anyone with the link can add a copy of ${titleOf(skill)}. It has no keys and no accounts.</p>
      ${share ? h`${command(share.url.replace(/^https?:\/\//, ''), { act: 'share-copy' })}${everyoneSwitch(share)}
        ${kv(share.added ? `${capital(inWords(share.added))} ${share.added === 1 ? 'person' : 'people'} added it` : 'Nobody added it yet', h`<a class="lk" href="/s/${encodeURIComponent(share.token)}" target="_blank" rel="noopener">Look at the page</a>`)}
        <div class="KV">${lk('Stop the link', 'share-set', { kind: 'rd z' })}</div>` : h`<div class="BS">${btn('Make a link', { act: 'share-make', size: 'sm' })}</div>`}</div>`;
  }
  async function saveShare(hit, change) {
    await busy(hit, async () => {
      try {
        const got = share ? await ui.send('PATCH', `/api/shares/${encodeURIComponent(share.token)}`, change) : await ui.send('POST', '/api/shares', { kind: 'skill', id: skill.id });
        share = got.share;
      } catch (err) { ui.toast(err.message, { kind: 'err' }); }
    });
    draw();
  }

  const versionsView = () => h`<div class="OP skl-op">${older().map((v) => row({
    title: `${dayOf(v.at)}, ${clock(v.at)}`,
    sub: v.by === 'You' ? 'You wrote it' : v.by ? `${v.by} wrote it` : '',
    act: 'version',
    data: { id: v.id },
    expanded: false,
    chev: true,
    cls: 'sm',
    strong: false,
    end: btn('Put it back', { act: 'put-back', kind: 'o', size: 'sm', data: { id: v.id } }),
  }))}</div>`;
  const changesView = (version) => {
    const lines = compare(plainOf(version), plainOf(skill));
    return changesIn(lines).places ? h`<div class="skl-cmp"><p class="K">What is different now</p>${compareView(lines)}</div>` : h`<p class="K skl-cmp">The words are the same as now.</p>`;
  };
  async function putBack(hit) {
    const now = versions.find((v) => v.current);
    const put = (id) => ui.send('POST', `${url}/versions/${encodeURIComponent(id)}/restore`);
    await busy(hit, async () => {
      try {
        await put(hit.dataset.id);
        news = false;
        markSeen(ui, skill);
        ui.toast('The old one is back', now ? { undo: () => put(now.id).then(load, (err) => ui.toast(err.message, { kind: 'err' })) } : {});
        await load();
      } catch (err) { ui.toast(err.message, { kind: 'err' }); }
    });
  }

  const texts = new Map(); // of the files that were open; the page itself never keeps a text in an attribute
  function openFile(path) {
    const hit = [...root.querySelectorAll('[data-act=file].TL')].find((t) => t.dataset.path === path);
    if (!hit) { allFiles = true; draw(); return root.querySelector(`.TL[data-path="${CSS.escape(path)}"]`) && openFile(path); }
    if (isScript(path) && !skill.scriptsRead) {
      skill = { ...skill, scriptsRead: true };
      ui.send('PATCH', url, { scriptsRead: true }).catch(() => {}); // else Loop asks again at the next look
      draw();
    }
    openTile(hit, async () => {
      const got = await ui.api(`${url}/file?path=${encodeURIComponent(path)}`);
      texts.set(path, got.text);
      if (typeof got.text !== 'string') return h`<div class="P"><div class="PH"><div class="T wr"><b>${path}</b><s>This is not a text. Loop cannot show it.</s></div></div></div>`;
      return fileView(path, got.text, { head: true, end: btn('Copy', { act: 'copy', kind: 'o', size: 'sm', data: { path } }) });
    });
    return hit;
  }

  /* ---------- what it loads ---------- */

  const loadSkill = () => ui.load(url, (got) => {
    skill = got.skill;
    gone = false;
    if (skill.addedBy?.kind !== 'agent') news = false;
    else if (isNews(skill)) {
      news = true;
      seen ||= skill.seenAt || '';
    }
    markSeen(ui, skill);
    draw();
    requestAnimationFrame(measure);
  }).catch((err) => {
    if (err.status !== 404) throw err;
    gone = true;
    draw();
  });
  const loadOverview = () => ui.load(OVERVIEW, (got) => { overview = got; draw(); }).catch(() => {});
  const loadUses = () => Promise.all(USES.map((u) => ui.load(u, () => { uses = usesFrom(USES.map(ui.peek)); draw(); }))).catch(() => {});
  // Both can be missing: an older Loop keeps no versions and makes no links.
  const loadVersions = () => ui.load(`${url}/versions`, (got) => { versions = got.versions || []; draw(); }).catch(() => {});
  const loadShare = () => ui.load(`/api/shares?kind=skill&id=${encodeURIComponent(skill.id)}`, (got) => { share = got.share ?? null; draw(); }).catch(() => {});
  const loadSecrets = () => ui.api('/api/vault').then((got) => { secrets = got.secrets || []; draw(); }, () => {});
  async function load() {
    await loadSkill();
    if (!skill || gone) return;
    await Promise.all([...(canEdit() ? [loadVersions(), loadShare()] : []), ...(keysOf(skill).length ? [loadSecrets()] : [])]);
  }

  acts(root, {
    whole: () => { whole = !whole; draw(); if (!whole) root.querySelector('.skl-md').scrollIntoView({ block: 'nearest' }); },
    file: (hit) => openFile(hit.dataset.path),
    'all-files': () => { allFiles = true; draw(); },
    'read-script': (hit) => openFile(hit.dataset.path)?.scrollIntoView({ block: 'center' }),
    'sign-in': (hit) => signInAgain(ui, overview.mcps.find((m) => m.id === hit.dataset.id)),
    look: (hit) => {
      const open = hit.closest('.R').querySelector('.hit');
      openRow(open, () => changesView(versions.find((v) => v.id === open.dataset.id)));
    },
    who: (hit) => openIt(hit, whoView),
    profile: setProfile,
    share: (hit) => openIt(hit, shareView),
    'share-make': (hit) => saveShare(hit),
    'share-set': (hit) => saveShare(hit, { on: hit.dataset.on === '1' }),
    'share-copy': () => ui.copy(share.url, 'The link is copied'),
    async 'share-list'(hit) {
      if (await sureOfEveryone(hit, share, titleOf(skill))) await saveShare(hit, { listed: !share.listed });
    },
    versions: (hit) => openIt(hit, versionsView),
    version: (hit) => openRow(hit, () => changesView(versions.find((v) => v.id === hit.dataset.id)), { scope: hit.closest('.OP') }),
    'put-back': putBack,
    copy: (hit) => ui.copy(texts.get(hit.dataset.path)),
    'to-vault': (hit) => busy(hit, async () => {
      try {
        const { texts: [content, description], keys } = await ui.send('POST', `${SKILLS}/keys`, { texts: [skill.content, skill.description || ''], skill: titleOf(skill), profiles: skill.profiles });
        await ui.send('PATCH', url, { content, description });
        ui.toast(keys.length === 1 ? 'The key is in your Vault' : 'The keys are in your Vault');
        await load();
      } catch (err) { ui.toast(err.message, { kind: 'err' }); }
    }),
    'copy-skill': (hit) => busy(hit, async () => {
      try {
        const got = await ui.send('POST', SKILLS, { name: `My ${titleOf(skill)[0].toLowerCase()}${titleOf(skill).slice(1)}`, description: skill.description || '', content: bodyOf(skill.content) });
        ui.go(`${hrefOf(got.skill)}/edit`);
      } catch (err) { ui.toast(err.message, { kind: 'err' }); }
    }),
    delete: async (hit) => {
      const text = `Delete ${titleOf(skill)}? Your agents cannot use it any more.`;
      if (leaving || !await confirmIn(hit.closest('.skl-ns, .L'), { text, yes: 'Delete' })) return;
      leaving = true;
      try {
        const href = hrefOf(skill);
        await remove(quietly(ui), url, { text: `${titleOf(skill)} is gone`, after: ({ undone }) => ui.go(undone ? href : '#skills') });
      } catch (err) {
        leaving = false;
        ui.toast(err.message, { kind: 'err' });
      }
    },
  });

  await Promise.all([load(), loadOverview(), loadUses()]);
  return {
    refresh(kinds) {
      if (leaving) return;
      if (kinds.has('all') || kinds.has('skills') || kinds.has('apps')) load().catch(() => {});
      if (kinds.has('all') || kinds.has('agents') || kinds.has('apps') || kinds.has('profiles')) loadOverview();
    },
    route: () => false,
    shown: () => { measure(); sayNow(); },
  };
}
