// The panel of one app, opened in place under its tile. In five seconds it says: does it work, whose account is it,
// who can use it, and what may it do. Everything else is one click deeper, in the same place.
//
//   openTile(hit, () => appPanel(ui, hit.dataset.id))     the id of any account of the app
//   appPanel(ui, id, { profile, forAgent, repair, only }) profile: the page of this profile opened it · forAgent: the agent
//                                                         (id or name) that wants this app · repair: this account needs repair
//                                                         · only: 'who' shows nothing but who can use it
//
// It lives by itself: it loads what it shows, takes its own clicks, and draws itself again after each change.
// How it looks: app-main.js, app-lines.js, app-tools.js, app-details.js, app-hub.js. What it knows: app-rules.js.
import { addApp, signInAgain } from './add.js';
import { canHaveMore } from './add-works.js';
import { detailActs, detailsView, loadProblems, reportOf, saveDetail, saveLogo } from './app-details.js';
import { hubActs, loadHub } from './app-hub.js';
import { linesView } from './app-lines.js';
import { footView, headView, mainView, setupOf, whoOnly } from './app-main.js';
import { agentRules, appPatch, appRule, firstOf, followers, linkOf, openLinks, outside, rivalsOf, toolsOf } from './app-rules.js';
import { closeTool, toolActs, toolsView } from './app-tools.js';
import { accountName, accountState, appsOf, computersOf, needsFix, ownerOf, profileName, usersOf } from './facts.js';
import { acts, busy, closeOpen, confirmIn, el, h, paint, plural } from './kit.js';
import { withPin } from './pin.js';
import { remove } from './undo.js';

const OVERVIEW = '/api/overview';
const APPROVALS = '/api/approvals';
const LIVE = ['apps', 'policies', 'agents', 'profiles', 'people', 'activity', 'all'];
const VIEWS = { main: mainView, tools: toolsView, details: detailsView };

export async function appPanel(ui, id, opts = {}) {
  const box = el(h`<div class="${opts.only ? 'OP' : 'P'} apn"></div>`);
  const ids = new Set([id]); // the accounts of this app
  const wishes = new Map(); // what the person chose, until Loop has it

  const s = {
    ui,
    box,
    opts: { ...opts },
    ov: null,
    app: null, // one of appsOf()
    hub: null, // the account of the hub, when the app is a hub
    hubApps: {}, // the id of an account of the hub → the apps in it
    links: [], // the sign-in links for other people
    sets: null, // the access sets, when an agent has one
    way: null, // the same app in Composio, when its own sign-in does not work
    view: 'main',
    account: opts.repair ? id : '', // the account that is open
    naming: '', // the account that gets a new name
    who: false, // the list of profiles is open
    hide: false, // in it: the agents that Loop hides the app from
    pack: null, // a program that gets a package: { id, from }
    find: '',
    news: null, // what just happened: { kind }

    get hubs() { return s.app.accounts.filter((a) => a.isHubParent); },
    /** The account that the agent of the link (opts.forAgent) wants. */
    get wanted() { return s.app.accounts.find((a) => a.id === id) || s.app.main; },
    /** A lent app belongs to another person: here it is on or off, and that is all. */
    get lent() { return s.app.accounts.every((a) => a.lent); },
    path: (account, rest = '') => `/api/mcps/${encodeURIComponent(account.id)}${rest}`,
    /** What the person chose a moment ago, or what Loop has. */
    want: (key, real) => (wishes.has(key) ? wishes.get(key).value : real),
    /** Runs fn for the accounts of the app, one after the other. */
    async each(fn, accounts = s.app.accounts) { for (const account of accounts) await fn(account); },

    draw() {
      box.toggleAttribute('data-off', !s.want('on', s.app.on));
      paint(box, opts.only ? whoOnly(s) : h`${headView(s)}${linesView(s)}${VIEWS[s.view](s)}${footView(s)}`);
    },
    async load() { take(await ui.fresh(OVERVIEW)); },
    /** Shows at once what the person chose, saves it, and then shows what Loop has. → false when Loop said no. */
    async change(key, value, save) {
      const wish = { value };
      wishes.set(key, wish);
      s.draw();
      let done = true;
      try { await save(); } catch (err) { done = false; ui.toast(err.message, { kind: 'err' }); }
      await s.load().catch(() => {});
      if (wishes.get(key) === wish) wishes.delete(key);
      s.draw();
      return done;
    },
    show(view) {
      const from = s.view;
      Object.assign(s, { view, find: '', who: false, hide: false, headers: false });
      s.draw();
      if (box.getBoundingClientRect().top < 0) box.scrollIntoView({ block: 'start' });
      box.querySelector(view === 'main' ? `[data-act=${from}]` : '[data-view]')?.focus({ preventScroll: true });
      if (view === 'details') loadProblems(s);
    },
    /** Loop reads the tools of these accounts again. → { fresh: how many are new, problem } */
    async readTools(accounts) {
      const before = new Set(toolsOf(s.app).map((t) => t.name));
      let problem = '';
      s.news = { kind: 'reading' };
      s.draw();
      await s.each(async (a) => {
        try { problem = (await ui.send('POST', s.path(a, '/sync'), {}))?.mcp?.lastError || problem; } catch (err) { problem = err.message; }
      }, accounts);
      s.news = null;
      await s.load().catch(() => {});
      const fresh = before.size ? toolsOf(s.app).filter((t) => !before.has(t.name)).length : 0;
      if (fresh) s.news = { kind: 'tools', count: fresh };
      s.draw();
      return { fresh, problem };
    },
  };

  function take(got) {
    const ov = s.from && !got.from ? { ...got, from: s.from } : got;
    s.ov = ov;
    const app = appsOf(ov, { waits: openLinks(s) }).find((one) => one.accounts.some((a) => ids.has(a.id)));
    if (!app) { if (s.app) close(); return; }
    s.app = app;
    s.hub = app.accounts.find((a) => a.isHubParent) || null;
    for (const a of app.accounts) ids.add(a.id);
    s.draw();
  }
  /** The app is gone. */
  function close() {
    const scope = box.closest('.opn')?.loopScope;
    if (scope) closeOpen(scope);
  }

  await ui.load(OVERVIEW, take);
  if (!s.app) await s.load();
  if (!s.app) throw new Error('This app is not in your Loop now.');

  /* ---------- what the overview does not have ---------- */

  async function loadLinks() {
    const waits = s.app.accounts.find((a) => a.explicitAgentsOnly && !a.readiness?.ready);
    if (!waits && !s.links.length) return;
    s.links = waits ? (await ui.api(s.path(waits, '/connect-links')).catch(() => null))?.links || [] : [];
    take(s.ov);
  }
  const later = (url, fn) => ui.load(url, (got) => { fn(got); s.draw(); }).catch(() => {});
  loadLinks();
  loadHub(s);
  if ((s.ov.agentKeys || []).some((a) => a.accessSet)) later('/api/access-sets', (got) => { s.sets = got.sets; });
  const out = s.app.accounts.find((a) => a.enabled !== false && needsFix(accountState(a).state)); // a hub can have this app, too
  if (out && s.ov.mcps.some((a) => a.isHubParent && a.enabled !== false)) ui.api(s.path(out, '/hub-alternatives')).then(({ alternatives }) => { s.way = alternatives.find((one) => one.hubProvider === 'composio') || null; s.draw(); }, () => {});
  if (s.lent && !ownerOf(s.app.main, s.ov)) ui.api('/api/people/from').then(({ from }) => { s.from = from; take(s.ov); }, () => {}); // who lends it

  /* ---------- changes ---------- */

  const accountOf = (hit) => s.ov.mcps.find((a) => a.id === hit.dataset.id) || s.app.main;
  const isOn = (hit) => (hit.getAttribute('aria-checked') || hit.getAttribute('aria-pressed')) === 'true';
  const fail = (err) => ui.toast(err.message, { kind: 'err' });
  /** A button that waits: saves, and shows what Loop has. */
  const wait = (hit, save) => busy(hit, async () => {
    try { await save(); } catch (err) { fail(err); }
    await s.load().catch(() => {});
  });

  let wereOn = []; // the accounts that were on when the app was turned off
  const turn = (on) => {
    const all = s.app.accounts.filter((a) => (a.enabled !== false) !== on);
    if (!on) wereOn = all.map((a) => a.id);
    const these = on && all.some((a) => wereOn.includes(a.id)) ? all.filter((a) => wereOn.includes(a.id)) : all;
    return s.change('on', on, () => s.each((a) => ui.send('POST', s.path(a, '/toggle'), { enabled: on }), these));
  };

  const putIn = (account, profile, on) => {
    const has = account.profiles || [];
    return has.includes(profile) === on ? null : ui.send('PATCH', s.path(account), { profiles: on ? [...has, profile] : has.filter((p) => p !== profile) });
  };

  const saveAgent = (agent, choice) => ui.send('PATCH', `/api/agents/${encodeURIComponent(agent.id)}`, { accountChoice: choice });

  /** Agents use this account first: the ones that used another account of the app come to it. */
  async function useFirst(account) {
    const key = account.serviceKey;
    const was = firstOf(account, s.app, s.ov);
    const moved = followers(account, s.app, s.ov);
    const done = await s.change('first', account.id, async () => {
      await ui.send('POST', s.path(account, '/default-account'), {});
      for (const agent of moved) await saveAgent(agent, { ...agent.accountChoice, [key]: account.id });
    });
    if (!done) return;
    ui.toast(`Agents use ${accountName(account)} first now`, was && was !== account ? {
      undo: async () => {
        try {
          await ui.send('POST', s.path(was, '/default-account'), {});
          for (const agent of moved) await saveAgent(agent, agent.accountChoice);
        } catch (err) { fail(err); }
        await s.load().catch(() => {});
      },
    } : {});
  }

  /** The person lets the agent of the link use the account of the link: it goes on, and into the profile of the agent. */
  async function allow() {
    const agent = s.ov.agentKeys.find((a) => a.id === s.opts.forAgent || a.name === s.opts.forAgent);
    if (outside(agent, s.wanted)) await putIn(s.wanted, agent.profile, true);
    const { agentCanUse } = await ui.send('POST', s.path(s.wanted, '/enable-for-agent'), { agentId: agent.id });
    if (agentCanUse) ui.toast(`${agent.name} can use ${s.app.name} now`, { app: s.app });
    else ui.toast(`${agent.name} has rules of its own that keep it out. Change them on its page.`, { kind: 'err' });
    s.opts.forAgent = '';
  }

  /* ---------- remove ---------- */

  /** Asks in the panel. The first sentence is bold. */
  function ask(question, more, yes = 'Remove', red = true) {
    const answer = confirmIn(box, { text: `${question} ${more}`.trim(), yes, no: 'Cancel', red });
    const words = box.querySelector('.CF[data-strip] > span');
    if (words) paint(words, h`<b>${question}</b> ${more}`);
    return answer;
  }
  /** Removes accounts. The message has one Undo for all of them. */
  async function removeAccounts(accounts, text) {
    const app = { name: s.app.name, logo: s.app.logo };
    const gone = [];
    try {
      await s.each(async (a) => { const { undo } = await ui.send('DELETE', s.path(a)); if (undo) gone.push(undo); }, accounts.slice(0, -1));
      await remove(ui, s.path(accounts.at(-1)), {
        text,
        app,
        after: async ({ undone }) => {
          if (undone) for (const one of gone) await ui.send('POST', `/api/removed/${encodeURIComponent(one)}/restore`);
          await s.load();
        },
      });
    } catch (err) {
      fail(err);
      await s.load().catch(() => {});
    }
  }

  /* ---------- clicks ---------- */

  acts(box, {
    power: () => turn(!s.want('on', s.app.on)),
    account: (hit) => { Object.assign(s, { account: s.account === hit.dataset.id ? '' : hit.dataset.id, naming: '', friend: '', pack: null }); s.draw(); },
    signin: (hit) => signInAgain(ui, accountOf(hit)),
    'add-account': () => addApp(ui, { account: [s.app.main, ...s.app.accounts].find(canHaveMore) }, { profile: s.opts.profile || '' }),
    tools: () => s.show('tools'),
    details: () => s.show(s.view === 'details' ? 'main' : 'details'),
    back: () => s.show('main'),
    mode: (hit) => {
      const mode = hit.dataset.value;
      if (mode === s.want('mode', appRule(s.app, s.ov.policies))) return;
      s.change('mode', mode, () => withPin(box, ui, (password) => ui.send('PATCH', '/api/policies', { ...appPatch(s.app, mode, s.ov.policies), password })));
    },
    'agent-rule': async (hit) => {
      const { key, agent, mode } = agentRules(s.app, s.ov).find((r) => r.key === hit.dataset.rule);
      const set = (rule) => withPin(box, ui, (password) => ui.send('PATCH', '/api/policies', { agentTools: { [key]: rule }, password }));
      if (!await s.change(`rule:${key}`, true, () => set(null)) || agentRules(s.app, s.ov).some((r) => r.key === key)) return;
      ui.toast(`${agent.name} follows the rule of ${s.app.name} now`, { app: s.app, undo: () => set(mode).catch(fail).then(() => s.load()).catch(() => {}) });
    },

    // Who can use it.
    who: () => { Object.assign(s, { who: !s.who, find: '', hide: false }); s.draw(); },
    profile: (hit) => { const on = !isOn(hit); s.change(`in:${hit.dataset.id}`, on, () => s.each((a) => putIn(a, hit.dataset.id, on))); },
    'profile-account': (hit) => { const on = !isOn(hit); s.change(`in:${hit.dataset.profile}:${hit.dataset.id}`, on, () => putIn(accountOf(hit), hit.dataset.profile, on)); },
    'out-of-profile': async () => {
      const { app, opts: { profile } } = s;
      const had = app.accounts.filter((a) => a.profiles?.includes(profile));
      if (!await s.change(`in:${profile}`, false, () => s.each((a) => putIn(a, profile, false)))) return;
      ui.toast(`${app.name} is not in ${profileName(profile, s.ov)} now`, { app, undo: () => s.each((a) => ui.send('PATCH', s.path(a), { profiles: a.profiles }), had).catch(fail).then(() => s.load()).catch(() => {}) });
    },
    hide: () => { s.hide = !s.hide; s.draw(); },
    'hide-from': (hit) => {
      const on = !isOn(hit);
      const mounts = { ...s.ov.agentKeys.find((a) => a.id === hit.dataset.id)?.mounts };
      for (const a of s.app.accounts) { if (on) mounts[a.id] = 'yield'; else delete mounts[a.id]; }
      s.change(`hide:${hit.dataset.id}`, on, () => ui.send('PATCH', `/api/agents/${encodeURIComponent(hit.dataset.id)}`, { mounts: Object.keys(mounts).length ? mounts : null }));
    },

    // One account.
    rename: (hit) => { s.naming = hit.dataset.id; s.draw(); box.querySelector('[data-save=label]')?.select(); },
    first: (hit) => {
      const account = accountOf(hit);
      const next = isOn(hit) ? rivalsOf(account, s.app).find((a) => a !== account) : account;
      if (next) useFirst(next);
    },
    'account-on': (hit) => { const on = !isOn(hit); s.change(`on:${hit.dataset.id}`, on, () => ui.send('POST', s.path(accountOf(hit), '/toggle'), { enabled: on })); },
    far: (hit) => {
      const account = accountOf(hit);
      const level = hit.dataset.value;
      const { deviceId, connId } = account.computerAccount || {};
      const url = deviceId ? `/api/connect/devices/${encodeURIComponent(deviceId)}/accounts/${encodeURIComponent(connId)}` : `/api/local/mcps/${encodeURIComponent(account.id)}/remote-access`;
      s.change(`far:${account.id}`, level, () => ui.send('PATCH', url, { remoteAccess: level }));
    },
    'bring-back': (hit) => wait(hit, async () => {
      await ui.send('POST', `/api/local/mcps/${encodeURIComponent(hit.dataset.id)}/demote`, {});
      ui.toast(`${s.app.name} runs on this computer again`, { app: s.app });
    }),
    pack: (hit) => { s.pack = s.pack ? null : { id: hit.dataset.id, from: 'npm' }; s.draw(); box.querySelector(s.pack ? '[data-pack=name]' : '[data-act=pack]')?.focus({ preventScroll: true }); },
    'pack-from': (hit) => { s.pack.from = hit.dataset.value; s.draw(); },
    'pack-save': (hit) => {
      const [name, version] = ['name', 'version'].map((what) => box.querySelector(`[data-pack=${what}]`).value.trim());
      if (!name || !version) { ui.toast('Type its name and its version.', { kind: 'err' }); return; }
      wait(hit, async () => {
        await ui.send('POST', `/api/local/mcps/${encodeURIComponent(hit.dataset.id)}/make-portable`, { installSpec: { source: s.pack.from, package: name, version } });
        s.pack = null;
        ui.toast(`Your other computers can run ${s.app.name}, too`, { app: s.app });
      });
    },
    'run-there': async (hit) => {
      const account = accountOf(hit);
      const computer = computersOf(s.ov).find((c) => c.id === hit.dataset.to);
      const { command, args } = setupOf(s, account).installSpec;
      if (!await ask(`Run this on ${computer.name}, too?`, [command, ...(args || [])].join(' '), 'Run it', false)) return;
      wait(hit, async () => {
        const got = await ui.send('POST', `/api/connect/tool-setups/${encodeURIComponent(account.toolSetupId)}/install`, { deviceId: computer.id });
        if (!got.ok) throw new Error(got.install?.missingStep || got.install?.lastError || `It did not start on ${computer.name}.`);
        ui.toast(`${s.app.name} runs on ${computer.name}, too`, { app: s.app });
      });
    },
    'through-hub': (hit) => addApp(ui, { id: s.app.id, name: s.app.name, logo: s.app.logo, hub: s.way.parentConnectionId, app: s.way.app, ready: s.way.connected }, { profile: s.opts.profile || '' }),
    everyone: (hit) => withPin(box, ui, (password) => ui.send('PATCH', s.path(accountOf(hit)), { credential: null, password })).then(() => s.load()).catch(fail),
    friend: (hit) => { s.friend = s.friend === hit.dataset.id ? '' : hit.dataset.id; s.draw(); },
    'friend-agent': (hit) => {
      const account = accountOf(hit);
      const agent = s.ov.agentKeys.find((a) => a.id === hit.dataset.agent);
      const on = !isOn(hit);
      const { [account.serviceKey]: _was, ...others } = agent.accountChoice || {};
      const to = on ? account : rivalsOf(account, s.app)[0];
      s.change(`friend:${account.id}:${agent.id}`, on, () => saveAgent(agent, to ? { ...others, [account.serviceKey]: to.id } : others));
    },
    'copy-account': (hit) => wait(hit, async () => {
      const account = accountOf(hit);
      const { deviceId, connId } = account.computerAccount || {};
      const url = account.canCopyToLoop ? `/api/local/mcps/${encodeURIComponent(account.id)}/copy-to-cloud` : `/api/connect/devices/${encodeURIComponent(deviceId)}/accounts/${encodeURIComponent(connId)}/copy`;
      const got = await ui.send('POST', url, {});
      if (got?.ok === false) throw new Error(got.error || 'Loop could not copy it.');
      await s.load();
      s.news = { kind: 'copied', account, copy: got?.connectionId || s.ov.mcps.find((a) => a.copyOf?.deviceId === deviceId && a.copyOf.connId === connId)?.id || '' };
    }),
    'copy-undo': (hit) => wait(hit, async () => { await ui.send('DELETE', `/api/mcps/${encodeURIComponent(s.news.copy)}`); s.news = null; }),
    'news-good': () => { s.news = null; s.draw(); },
    'news-look': () => { s.news = null; s.show('tools'); },

    // It does not work.
    again: (hit) => busy(hit, async () => { if ((await s.readTools([accountOf(hit)])).problem) ui.toast(`${s.app.name} does not answer yet.`, { kind: 'err' }); }),
    report: (hit) => ui.copy(reportOf(s, accountOf(hit)), 'Copied. Give it to an agent.'),

    // Other people and agents.
    'link-copy': (hit) => ui.copy(linkOf(s, hit.dataset.id)?.connectUrl || '', 'The link is copied'),
    'link-cancel': (hit) => wait(hit, async () => { await ui.send('DELETE', `/api/connect-links/${encodeURIComponent(linkOf(s, hit.dataset.id).id)}`); await s.load(); await loadLinks(); }),
    'link-new': (hit) => wait(hit, async () => {
      const { connectUrl } = await ui.send('POST', s.path(accountOf(hit), '/connect-links'), { accountLabel: accountOf(hit).accountLabel });
      ui.copy(connectUrl, 'The new link is copied');
      await loadLinks();
    }),
    'link-seen': (hit) => wait(hit, () => ui.send('POST', s.path(accountOf(hit), '/connect-link-notice/dismiss'), {})),
    'link-choose': (hit) => { s.account = hit.dataset.id; s.friend = hit.dataset.id; s.draw(); box.querySelector('.apn-fr button')?.focus(); },
    allow: (hit) => wait(hit, allow),
    refuse: () => { s.opts.forAgent = ''; s.draw(); },
    'added-good': (hit) => wait(hit, async () => {
      await s.each((a) => ui.send('POST', s.path(a, '/approve-name'), {}), s.app.accounts.filter((a) => a.namePending));
      if (!s.app.on) await s.each((a) => ui.send('POST', s.path(a, '/toggle'), { enabled: true }));
    }),

    remove: async () => {
      const { app } = s;
      const n = app.accounts.length;
      const users = usersOf(app, s.ov, s.sets).length;
      const inside = s.ov.mcps.filter((a) => app.accounts.some((hub) => hub.id === a.parentConnectionId)); // without their hub they do nothing
      const stays = app.accounts.every((a) => a.place === 'computer') ? `It stays on ${app.main.placeName}.` : '';
      const more = [inside.length ? `Its ${plural(inside.length, 'app')} ${inside.length === 1 ? 'goes' : 'go'}, too.` : '', users ? `${plural(users, 'agent')} can use it now.` : '', stays].filter(Boolean).join(' ');
      if (await ask(`Remove ${app.name}${n > 1 ? ` and its ${n} accounts` : ''}?`, more)) await removeAccounts([...inside, ...app.accounts], `${app.name} is gone`);
    },
    'remove-account': async (hit) => {
      const account = accountOf(hit);
      const others = s.app.accounts.length - 1;
      if (await ask(`Remove ${accountName(account)}?`, others === 1 ? `The other account of ${s.app.name} stays.` : `The other ${others} accounts of ${s.app.name} stay.`)) await removeAccounts([account], `${accountName(account)} is gone`);
    },
    'stop-lent': async () => {
      const giver = ownerOf(s.app.main, s.ov);
      if (await ask(`Stop using ${s.app.name}?`, giver ? `${giver} can lend it to you again.` : '', 'Stop using it')) await removeAccounts(s.app.accounts, `${s.app.name} is gone`);
    },
    ...toolActs(s),
    ...detailActs(s),
    ...hubActs(s),
  });

  /* ---------- typing ---------- */

  box.addEventListener('input', (e) => {
    if (!e.target.matches('[data-find]')) return;
    Object.assign(s, { find: e.target.value, limit: 0 });
    s.draw();
  });
  box.addEventListener('change', (e) => {
    if (e.target.matches('[data-logo]')) { saveLogo(s, e.target.files[0]); e.target.value = ''; } else if (e.target.dataset.save && e.target.dataset.save !== 'label') saveDetail(s, e.target.dataset.save, e.target.value.trim(), e.target);
  });
  box.addEventListener('focusout', (e) => { // the new name of an account
    const account = e.target.dataset.save === 'label' ? s.app.accounts.find((a) => a.id === s.naming) : null;
    if (!account) return;
    const name = e.target.value.trim();
    s.naming = '';
    if (name && name !== accountName(account)) s.change(`name:${account.id}`, name, () => ui.send('PATCH', s.path(account), { accountLabel: name }));
    else s.draw();
  });
  box.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target.matches('input[data-save]')) { e.preventDefault(); e.target.blur(); return; }
    if (e.key === 'Enter' && e.target.matches('.apn-hd input')) { e.preventDefault(); e.target.closest('.apn-hd').querySelector('.B').click(); return; }
    if (e.key === 'Escape' && !e.defaultPrevented && !box.querySelector('.CF[data-strip], .PS') && goBack(e.target)) e.preventDefault();
  });
  /** Escape closes what is open in the panel, one after the other. → false when nothing is, and the panel itself closes. */
  function goBack(from) {
    const to = (query) => { s.draw(); box.querySelector(query)?.focus({ preventScroll: true }); return true; };
    if (from.matches('[data-find]') && s.find) { s.find = ''; from.value = ''; s.draw(); return true; }
    if (s.naming) { const at = s.naming; s.naming = ''; return to(`[data-act=rename][data-id="${at}"]`); }
    if (closeTool(s)) return true;
    if (s.view !== 'main') { s.show('main'); return true; }
    if (s.who) { s.who = false; return to('[data-act=who]'); }
    if (s.pack) { s.pack = null; return to('[data-act=pack]'); }
    if (s.account) { const at = s.account; s.account = ''; return to(`[data-act=account][data-id="${at}"]`); }
    return false;
  }

  /* ---------- live ---------- */

  let seen = false;
  const off = ui.onLive((kinds) => {
    seen ||= box.isConnected;
    if (seen && !box.isConnected) { off(); return; }
    if (LIVE.some((kind) => kinds.has(kind))) s.load().then(() => (s.links.length ? loadLinks() : null)).catch(() => {});
    if (kinds.has('approvals')) ui.fresh(APPROVALS).then(() => s.draw()).catch(() => {});
  });
  return box;
}
