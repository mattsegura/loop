// The first steps of a person in Loop (#welcome). GET /api/onboarding keeps where the person is.
//   #welcome/plan    the free week: only where Loop sells plans, and before the agents, because a hosted Loop
//                    says no to each agent of an account with no plan
//   #welcome/trial   back from the card page of Stripe
//   #welcome/agent   which agent; #welcome/agent/<kind> is the line to paste to that one
//   #welcome/tools   the first app
//   #welcome/ready   it works: try it
import { PRIVATE, acts, askField, btn, busy, command, day, face, faces, h, icon, kv, lk, logo, names, openRow, paint, plural, sec, sheet } from './kit.js';
import { addressOf as loopAddress, kindFace, kindOf, kindsFor, wayOf } from './agents-kinds.js';
import { GENERAL, appOf, appsOf, knownLogo } from './facts.js';
import { PHONE, dots, hasPlan, inWords, sayThis, steps, thisComputer } from './getin-parts.js';
import { infinity, setInfinity, startInfinity } from './loader.js';
import { safeSignInUrl } from './signin.js';

// The agents that most people have. All that Loop knows are at Agents (agents-kinds.js).
const KINDS = [...['claude-code', 'codex', 'cursor', 'gemini', 'vscode', 'windsurf', 'zed', 'opencode', 'antigravity', 'kimi-code', 'hermes', 'muse', 'claude-desktop', 'chatgpt']
  .map((kind) => ({ kind, name: kindOf(kind).name })), { kind: 'other', name: 'Any other agent' }];

// The apps that most people want, and a first thing to say to an agent that has one. `google` is three of them in one sign-in.
const APPS = [
  ['google', 'Google', 'What is new in my inbox?'], ['gmail', 'Gmail', 'What is new in my inbox?'], ['googlecalendar', 'Calendar', 'What is on my calendar today?'],
  ['slack', 'Slack', 'What is new in Slack?'], ['notion', 'Notion', 'What did I write in Notion this week?'], ['github', 'GitHub', 'What are my open pull requests?'],
  ['linear', 'Linear', 'Which Linear issues are mine?'], ['googledrive', 'Drive', 'What did I change in Drive this week?'], ['stripe', 'Stripe', 'How much came in on Stripe this week?'],
  ['supabase', 'Supabase', 'Show me my Supabase projects.'], ['vercel', 'Vercel', 'Did my last Vercel deploy work?'], ['sentry', 'Sentry', 'What are the newest errors in Sentry?'],
  ['cloudflare', 'Cloudflare', 'Which sites do I have on Cloudflare?'], ['hubspot', 'HubSpot', 'Which HubSpot deals are new this week?'], ['airtable', 'Airtable', 'What is in my Airtable bases?'],
  ['calendly', 'Calendly', 'Who booked time with me this week?'], ['asana', 'Asana', 'Which Asana tasks are mine?'],
].map(([id, name, line]) => ({ id, name, line }));
const idOf = (name) => String(name || '').toLowerCase().replace(/[^a-z0-9]+/g, '');

const COMMANDS = ['curl -fsSL https://useloop.sh/install.sh | sh', 'loop start', 'loop add'];
const STEPS = ['plan', 'trial', 'agent', 'tools', 'ready']; // the addresses
const ORDER = ['holds', 'look', 'plan', 'trial', 'agent', 'ready', 'done']; // the steps that the server knows
const POLL_MS = 2500;

const track = (name, props) => window.__loopAnalytics?.track?.(name, props);
const said = (err) => err?.message || 'That did not work. Try again.';
/** Opens a program on this computer (cursor://…). */
const launch = (link) => { const a = document.createElement('a'); a.href = link; a.click(); };

export async function welcome(root, ui, route) {
  let info = null; // GET /api/onboarding
  let billing = {}; // GET /api/billing ({}: this Loop sells no plans)
  let texts = false; // a person can text their agents
  let step = ''; // what is on screen
  let turn = 0;
  let timer = 0;
  let checkout = ''; // the checkout that Stripe sent back
  let late = false; // Stripe did not answer yet
  let found = []; // the agents on this computer (only a Loop that is not hosted can see them)
  let known = null; // agent id → when Loop saw it last, before this page
  let pick = null; // the agent to connect: { kind, name, way, link, place, url, command, agentId, problem }
  let opened = ''; // the kind of the agent that a click opened
  let agent = null; // the agent that is connected: { id, name, seen }
  let tiles = []; // the apps to add: { id, name, account (its sign-in is missing), one (one click) }
  let here = []; // the apps that agents on this computer have, and Loop does not
  let app = null; // the app that the person adds: { id, from, name, logo, made, job, many }

  /* ---------- what the server knows ---------- */

  const saved = () => info.onboarding;
  const over = () => Boolean(saved().completedAt || saved().dismissedAt);
  const macOnly = () => !hasPlan(billing) && saved().planChoice === 'free';
  // Never after a checkout: Stripe can be slow to say it, and nobody must pay two times.
  const needsPlan = () => !hasPlan(billing) && !macOnly() && !checkout;
  const firstAgent = () => info.setup.agents.find((a) => a.lastSeenAt);
  const agentName = () => agent?.name || saved().agentName || firstAgent()?.name || '';

  async function save(patch) {
    try {
      const got = await ui.send('PATCH', '/api/onboarding', patch);
      if (got?.onboarding) info = got;
      return true;
    } catch { return false; } // the steps go on without it
  }
  let telling = Promise.resolve();
  /** Tells the server which step this is, in the order that it takes. */
  const tell = (to) => { telling = telling.then(() => tellNow(to)); return telling; };
  async function tellNow(to) {
    const at = () => ORDER.indexOf(saved().step);
    if (over() || saved().step === to) return;
    if (saved().step === 'holds' && to !== 'look') await save({ step: 'look' });
    if (to === 'ready' && at() < ORDER.indexOf('agent')) await save({ step: 'agent' });
    if (saved().step !== to) await save({ step: to });
  }
  async function finish() {
    await tell('ready');
    if (!over() && !await save({ complete: true })) await save({ dismiss: true });
  }

  /* ---------- from step to step ---------- */

  /** What an address shows. */
  function where({ sub, path }) {
    const at = STEPS.includes(sub) ? sub : saved().step === 'ready' || (firstAgent() && !['plan', 'trial'].includes(saved().step)) ? 'tools' : 'agent';
    if (at === 'trial' && !hasPlan(billing)) return 'trial';
    if (at === 'tools' || at === 'ready') return at;
    if (macOnly()) return 'mac';
    if (needsPlan()) return 'plan';
    return KINDS.some((k) => k.kind === path[1]) ? 'link' : 'agent';
  }
  const ADDRESS = { mac: 'plan', link: 'agent', sign: 'tools' };
  const addressOf = (name) => ADDRESS[name] || name;

  function to(path) {
    if (location.hash === `#welcome/${path}`) enter({ sub: path, path: path.split('/') });
    else ui.go(`#welcome/${path}`);
  }
  async function enter({ sub, path, params }) {
    const mine = (turn += 1);
    clearTimeout(timer);
    const back = params?.get('checkout'); // from the card page of Stripe
    const id = params?.get('session_id') || '';
    if (back === 'success' && /^cs_(?:test|live)_[A-Za-z0-9_]{4,200}$/.test(id)) checkout = id;
    if (back === 'cancel') ui.toast('The card page closed. You paid nothing.');
    let next = where({ sub, path });
    if (next === 'agent') await findAgents();
    if (next === 'tools' || next === 'ready') next = await findApps(next, Boolean(sub));
    if (next === 'ready' && !agent) await findAgent();
    if (mine !== turn || !ui.isCurrent()) return;
    pick = null;
    if (next === 'link') {
      const { kind, name } = KINDS.find((k) => k.kind === path[1]);
      const link = linkOf(kind);
      const place = wayOf(kind, { endpoint: info.mcpUrl, profile: GENERAL }).text || ''; // an agent that takes only an address
      pick = { kind, name, link, place, way: link ? 'open' : place || kind === 'other' ? 'url' : 'say' };
    }
    const at = addressOf(next);
    const hash = `#welcome/${at}${pick ? `/${pick.kind}` : ''}`;
    if (location.hash !== hash) history.replaceState(null, '', hash);
    window.__loopAnalytics?.pageview?.(`#welcome/${at}`, { section: 'welcome', step: at });
    await show(next);
    if (at === 'plan' || at === 'trial' || at === 'agent') tell(at);
    if (next === 'tools') tell('ready');
    if (next === 'trial') settle();
    if (next === 'link') { await findAgent(); await makeLink(); }
    if (next === 'ready') { finish(); watch(); }
  }
  /** Puts another step on screen, with the page turn of Loop. */
  async function show(next) {
    const first = !step;
    const swap = () => { step = next; root.replaceChildren(); draw(); };
    if (first || document.hidden || !document.startViewTransition || matchMedia('(prefers-reduced-motion: reduce)').matches) swap();
    else {
      const t = document.startViewTransition(swap);
      t.ready.catch(() => {});
      t.finished.catch(() => {});
      await t.updateCallbackDone;
    }
    if (first) return;
    window.scrollTo(0, 0);
    root.querySelector('.sh-h')?.focus({ preventScroll: true });
  }
  const draw = () => { paint(root, PAGE[step]()); startInfinity(root); };
  const later = (more = '') => h`<p class="gi-later">${more}${lk('Set up later', 'later', { kind: 'm' })}</p>`;

  /* ---------- the plan ---------- */

  function planPage() {
    const pro = billing.plans?.find((p) => p.id === 'pro') || {};
    const price = `$${pro.priceMonthly ?? 12}`;
    const days = billing.trialDays || 7;
    const week = days === 7 ? 'week' : `${days} days`;
    const free = billing.trialEligible !== false;
    const ended = !free && Boolean(billing.trialUsedAt);
    const n = pro.hostedLimits?.maxDevices || 0;
    const get = [
      'All your agents use all your apps',
      'Loop is on when your computer is off',
      n === 1 ? 'One computer' : n ? `${inWords(n)[0].toUpperCase()}${inWords(n).slice(1)} computers` : 'All your computers',
      texts ? 'You can text your agents' : '',
    ].filter(Boolean);
    return sheet({
      title: free ? `Start your free ${week}` : ended ? `Your free ${week} ended` : 'Choose a plan',
      sub: ended ? 'Your agents wait. Nothing is lost.' : 'Your agents need it to use Loop.',
      body: h`<div class="P gi-plan"><div class="PG nt"><div class="PL"><p class="K">What you get</p><ul>${get.map((t) => h`<li>${icon('check', 'k')}${t}</li>`)}</ul></div><div class="PR"><p class="K">${free ? 'Today' : 'Each month'}</p><p class="gi-pr">${free ? '$0' : price}</p>${free ? kv(`From ${day(Date.now() + days * 86400000)}`, h`<b>${price} a month</b>`) : ''}${kv('You can stop it', h`<b>At any time</b>`)}${btn(free ? `Start the free ${week}` : 'Start the plan', { act: 'pay', size: 'lg fw' })}</div></div><div class="PF"><span>The card page of Stripe opens.</span><span class="z">${lk(`Use Loop on ${thisComputer} only, for $0`, 'mac')}</span></div></div>${later()}`,
    });
  }

  const macPage = () => sheet({
    title: `Loop on ${thisComputer}`,
    sub: 'Put these three lines in the Terminal, one after the other.',
    body: h`<div class="P gi-p"><div class="in">${steps([
      ['Get Loop', command(COMMANDS[0])],
      ['Start it, and keep that window open', command(COMMANDS[1])],
      ['Add your agents, in a new window', command(COMMANDS[2])],
    ])}<div class="ct">${btn('Go to Home', { act: 'later', size: 'lg' })}</div></div><div class="PF"><span>Loop can be on all your computers, too.</span><span class="z">${lk('Look at the plan', 'plan')}</span></div></div>`,
  });

  const pay = (hit) => busy(hit, async () => {
    try {
      await save({ planChoice: 'pro' });
      const got = await ui.send('POST', '/api/billing/checkout', { plan: 'pro', returnTo: 'onboarding' });
      location.assign(safeSignInUrl(got?.url));
      await new Promise((done) => { setTimeout(done, 5000); }); // the page leaves now
    } catch (err) {
      if (err?.data?.code !== 'ALREADY_SUBSCRIBED') { ui.toast(err?.status ? said(err) : 'The card page did not open. Try again.', { kind: 'err' }); return; }
      billing = await ui.api('/api/billing').catch(() => billing);
      to('agent');
    }
  });

  const trialPage = () => sheet({
    title: late ? 'Stripe did not answer yet' : 'One moment',
    sub: late ? 'It can take a minute. You do not have to pay again.' : '',
    body: h`<div class="P gi-p"><div class="in md"><div data-keep>${infinity({ logo: knownLogo('stripe'), name: 'Stripe' })}</div>${late ? h`<div class="ct">${btn('Look again', { act: 'settle' })}${btn('Go on', { act: 'on', kind: 'g' })}</div>` : h`<p role="status">Loop waits for Stripe.</p>`}</div></div>`,
  });
  /** Back from the card page: Stripe can need a few seconds. */
  async function settle() {
    const mine = turn;
    const gone = () => mine !== turn || !ui.isCurrent();
    late = false;
    draw();
    for (let tries = 4; tries; tries -= 1) {
      const got = await (checkout ? ui.send('POST', '/api/billing/checkout/sync', { sessionId: checkout }) : ui.api('/api/billing')).catch(() => null);
      if (gone()) return;
      if (got && !got.pending && got.plan && got.plan !== 'free') {
        billing = await ui.api('/api/billing').catch(() => got);
        ui.toast(billing.trialing && billing.trialEndsAt ? `Your free week started. You pay nothing until ${day(billing.trialEndsAt)}.` : 'Your plan started');
        to('agent');
        return;
      }
      if (tries > 1) await new Promise((done) => { setTimeout(done, 1500); });
      if (gone()) return;
    }
    late = true;
    draw();
  }

  /* ---------- the first agent ---------- */

  async function findAgents() {
    if (info.hosted) return;
    const got = await ui.api('/api/agents/installable').catch(() => null);
    found = (got?.agents || []).filter((a) => a.installed);
  }
  /** The link that opens an agent on this computer, which then asks if it can add Loop. Some agents have one. */
  const linkOf = (kind) => { const got = wayOf(kind, { endpoint: info.mcpUrl, profile: GENERAL }); return got.way === 'open' && !PHONE ? got.link : ''; };
  /** The agents to show, the ones on this computer first. here: one click connects it. done: it has Loop. */
  function agentsToShow() {
    const rank = (a) => { const at = KINDS.findIndex((k) => k.kind === a.kind); return at < 0 ? KINDS.length : at; };
    const mine = found.map((a) => ({ kind: a.id, name: a.name, here: true, done: a.connected === true })).sort((a, b) => rank(a) - rank(b));
    const can = kindsFor(info.mcpUrl); // not the ones on the internet, when Loop is on one computer only
    const other = KINDS.filter((k) => !mine.some((a) => a.kind === k.kind) && (k.kind === 'other' || can.some((c) => c.id === k.kind)));
    return [...mine, ...other.map((k) => ({ ...k, here: false, done: info.setup.agents.some((a) => a.kind === k.kind && a.lastSeenAt) }))];
  }
  const faceOf = (a, size = '') => (a.kind === 'other' ? h`<i class="F p" aria-hidden="true">+</i>` : face(kindFace({ id: a.kind, name: a.name }), size));

  const agentCard = (a) => h`<div class="gi-ag">${faceOf(a, 'hg')}<b>${a.name}</b><p class="${a.done ? 'k' : ''}">${a.done ? 'Connected' : a.here || linkOf(a.kind) ? 'One click' : 'One line to paste'}</p>${a.done ? btn('Go on', { act: 'next', kind: 'o', size: 'fw', data: { name: a.name } }) : btn('Connect', { act: 'connect', size: 'fw', data: { kind: a.kind } })}</div>`;

  function agentPage() {
    const all = agentsToShow();
    const other = info.hosted ? 'Another agent, or one on another computer' : 'Another agent';
    return sheet({
      title: 'Which agent do you use?',
      sub: found.length ? `Loop found ${inWords(found.length)} on ${thisComputer}. It gives your agents your apps, keys and notes, so you set them up once.` : 'Loop gives it your apps, keys and notes, so you set them up once for every agent.',
      body: h`<div class="GR c3 m1 gi-ags">${all.slice(0, 3).map(agentCard)}</div><div class="L gi-more"><div class="R"><button type="button" class="hit" data-act="more" aria-expanded="false" aria-label="${other}"></button>${faces(all.slice(3, 7).map((a) => kindFace({ id: a.kind, name: a.name })), 4)}<div class="T li wr"><b>${other}</b></div>${icon('chev')}</div></div>${dots(1)}${later(lk('Skip to apps', 'skip', { kind: 'm' }))}`,
    });
  }
  const moreAgents = () => h`<div class="gi-all"><div class="GR c4 m2">${agentsToShow().slice(3).map((a) => h`<button type="button" class="TL hz" data-act="connect" data-kind="${a.kind}">${faceOf(a)}<span class="T li wr"><b>${a.name}</b></span></button>`)}</div></div>`;

  /** One click: Loop writes itself into the settings of an agent on this computer. */
  const install = (hit, { id: kind, name }) => busy(hit, async () => {
    try {
      const got = await ui.send('POST', '/api/agents/install', { targets: [kind] });
      const one = got?.results?.[0];
      if (!one?.ok) throw new Error(one?.error || (got?.verificationUrl ? 'This computer is in your Loop on the web. Add the agent there.' : ''));
      track('onboarding_agent_installed', { agent: kind });
      connected({ id: one.agentId, name: one.name || name });
    } catch (err) { ui.toast(err?.data?.results?.[0]?.error || err?.message || `Loop could not connect ${name}.`, { kind: 'err' }); }
  });

  async function agentRows() {
    const rows = (await ui.api('/api/agents'))?.agents || [];
    known ||= new Map(rows.map((a) => [a.id, a.lastSeenAt || '']));
    return rows;
  }
  /** The agent that the person connected before. */
  async function findAgent() {
    const rows = await agentRows().catch(() => []);
    const one = rows.find((a) => a.id === saved().agentId && (a.hasToken || a.lastSeenAt)) || rows.find((a) => a.lastSeenAt);
    if (one) agent = { id: one.id, name: one.name, seen: Boolean(one.lastSeenAt) };
  }
  /** A link that the person gives to the agent, wherever it runs. The agent does the rest. */
  async function makeLink() {
    const mine = pick;
    if (mine.way === 'say' || mine.way === 'run') {
      try {
        const rows = await agentRows();
        const last = rows.find((a) => a.id === saved().agentId && !a.hasToken && !a.lastSeenAt && !a.oauthClientId); // the one of an earlier try
        const kind = kindOf(mine.kind)?.kind || 'other';
        if (last?.kind === kind) mine.agentId = last.id;
        else {
          const made = await ui.send('POST', '/api/agents', { name: mine.kind === 'other' ? 'My agent' : mine.name, kind, key: false });
          mine.agentId = made.agent.id;
          await save({ agentId: mine.agentId });
          if (last) forget(last.id);
        }
        const link = await ui.send('POST', `/api/agents/${encodeURIComponent(mine.agentId)}/link`, { from: '' });
        Object.assign(mine, { url: link.url, command: link.command, problem: '' });
      } catch (err) { mine.problem = said(err); }
      if (pick !== mine || !ui.isCurrent()) return;
      draw();
    }
    watch();
  }
  const forget = (id) => ui.send('DELETE', `/api/agents/${encodeURIComponent(id)}`).catch(() => {});

  /** Looks if the agent came since this page opened. */
  async function lookForAgent() {
    const rows = await agentRows().catch(() => []);
    if (!ui.isCurrent()) return;
    const called = (a) => Boolean(a.lastSeenAt) && a.lastSeenAt !== (known.get(a.id) || '');
    if (step === 'link' && pick) {
      const kind = kindOf(pick.kind)?.kind || 'other';
      // The other agents of the person can work in the meantime: this page does not wait for those.
      const hit = rows.find((a) => a.id === pick.agentId && a.hasToken) || rows.find((a) => called(a) && (!known.get(a.id) || a.kind === kind));
      if (hit) connected(hit);
    } else if (step === 'ready' && agent && !agent.seen && rows.some((a) => a.id === agent.id && called(a))) {
      agent.seen = true;
      save({ agentConnected: true });
      draw();
    }
  }
  function watch() {
    clearTimeout(timer);
    if (step !== 'link' && (step !== 'ready' || !agent || agent.seen)) return;
    timer = setTimeout(async () => { await lookForAgent(); watch(); }, document.hidden ? 15000 : POLL_MS);
  }
  function connected(a) {
    clearTimeout(timer);
    agent = { id: a.id, name: a.name, seen: Boolean(a.lastSeenAt) };
    if (pick?.agentId && pick.agentId !== a.id) forget(pick.agentId); // it connected in its own way
    save({ agentId: a.id, agentName: a.name, ...(agent.seen ? { agentConnected: true } : {}) });
    ui.toast(`${a.name} has Loop now`);
    to('tools');
  }

  function linkPage() {
    const { name, kind, way, place, url, command: line, problem } = pick;
    const who = kind === 'other' ? 'your agent' : name;
    const Who = kind === 'other' ? 'Your agent' : name;
    const text = { say: url ? `Connect to my Loop: ${url}` : '', run: line, url: loopAddress(info.mcpUrl, GENERAL) }[way];
    const ways = [['say', 'a line for your agent'], line ? ['run', 'a command for the Terminal'] : null, ['url', 'only the address of your Loop']].filter((w) => w && w[0] !== way);
    const others = way === 'open' || text ? h`<p class="gi-way">Or copy ${ways.map(([w, label], i) => h`${i ? ' or ' : ''}${lk(label, 'way', { kind: 'm', data: { way: w } })}`)}</p>` : '';
    const box = problem ? h`<div class="gi-no"><p class="er">${problem}</p>${btn('Try again', { act: 'again', kind: 'o', size: 'sm' })}</div>`
      : way === 'open' ? h`${btn(opened === kind ? 'Open it again' : `Open ${name}`, { act: 'launch', kind: 'o', size: 'sm' })}${others}`
        : h`<div class="${PRIVATE}">${text ? command(text) : h`<div class="CM"><i class="SK"></i></div>`}</div>${others}`;
    const todo = {
      open: [[`Open ${name}`, box], [`Say yes in ${name}`, 'It asks if it can add Loop.'], ['Say yes to Loop', 'A page of Loop asks you one time.']],
      say: [['Copy this', box], [`Paste it to ${who}`, 'It connects by itself.'], ['Say yes', `${Who} asks you one time.`]],
      run: [['Copy this', box], ['Paste it in the Terminal', 'It connects by itself.'], [`Start ${who} again`, 'Then it has Loop.']],
      url: [['Copy this', box], [`Paste it in ${who}`, place || 'In its settings, at MCP or at Connectors.'], ['Say yes', 'A page of Loop asks you one time.']],
    }[way];
    return sheet({
      title: kind === 'other' ? 'Connect your agent' : `Connect ${name}`,
      sub: info.hosted && way !== 'open' ? 'It can be on any computer.' : `It must be on ${thisComputer}.`,
      body: h`<div class="P gi-p"><div class="in">${steps(todo)}</div><div class="PF"><span class="fx"><i class="D w"></i>Loop waits for ${who}</span>${way === 'say' || way === 'run' ? h`<span class="z">This link works one time, for 24 hours</span>` : ''}</div></div>${dots(1)}${later(lk('Pick another agent', 'pick', { kind: 'm' }))}`,
    });
  }
  async function changeWay(way) {
    pick.way = way;
    draw();
    if (!pick.url) await makeLink();
    if (pick?.way === way && !pick.problem) root.querySelector('.CM [data-act=copy]')?.click();
  }

  /* ---------- the first app ---------- */

  /** Reads the apps, and says which step comes: 'tools', 'ready', or 'sign' (a sign-in came back with a problem). */
  async function findApps(next, asked) {
    const [all, files, overview] = await Promise.all([
      ui.api('/api/catalog').catch(() => null),
      ui.onThisMac() ? ui.api('/api/import/sources').catch(() => null) : null,
      ui.fresh('/api/overview').catch(() => null),
    ]);
    const apps = appsOf(overview);
    const items = (all?.items || []).filter((i) => i.available);
    const has = (id) => items.some((i) => i.id === id);
    tiles = APPS.map(({ id, name }) => {
      const item = items.find((i) => i.id === id);
      const mine = apps.find((a) => idOf(a.name) === id || idOf(a.name) === idOf(item?.name));
      if (mine ? !mine.fix[0] : item?.connected) return null; // Loop has it
      if (!mine && !item && (id === 'google' || !has('composio') || (has('google') && /^g(mail|oogle)/.test(id)))) return null;
      return { id, name: id === 'google' ? item?.name || name : name, account: mine?.fix[0].account.id || '', one: Boolean(mine || item) };
    }).filter(Boolean).slice(0, 8);
    here = [];
    for (const s of (files?.sources || []).flatMap((x) => x.servers || [])) if (s.status === 'new' && !here.some((x) => idOf(x.name) === idOf(s.name))) here.push(s);

    const back = ui.lastSignIn(); // a sign-in that left this tab (a phone) comes back here
    const mine = back ? appOf(apps, back.id) : null;
    if (mine) {
      app = { id: back.id, name: mine.name, logo: mine.logo || knownLogo(mine.name), job: back.ok && back.ready !== false ? null : { state: 'problem', problem: back.problem || back.next } };
      return app.job ? 'sign' : 'ready';
    }
    const one = app ? null : apps.find((a) => a.works);
    if (one) app = { id: one.id, name: one.name, logo: one.logo || knownLogo(one.name) };
    return app && (next === 'ready' || !asked) ? 'ready' : 'tools';
  }

  const toolsPage = () => sheet({
    title: `What should ${agentName() || 'your agents'} use?`,
    sub: 'Click an app and sign in. All your agents can use it.',
    body: h`<div class="GR c4 m2 gi-apps">${tiles.map((t) => h`<button type="button" class="TL hz" data-act="app" data-id="${t.id}">${logo({ name: t.name, logo: knownLogo(t.id) })}<span class="T li"><b>${t.name}</b></span>${icon('plus')}</button>`)}</div><div class="gi-find">${askField({ placeholder: 'Find another app' })}</div>${here.length ? h`${sec(`You have these on ${thisComputer} already`, { note: plural(here.length, 'app') })}<div class="L"><div class="R st"><span class="gi-here">${here.slice(0, 5).map((s) => logo({ name: s.name, logo: knownLogo(s.name) }, 'ti'))}</span><div class="T li"><b>${names(here.map((s) => s.name), 3)}</b></div>${btn(here.length === 1 ? 'Add it' : 'Add all', { act: 'all', size: 'sm' })}</div></div>` : ''}${dots(2)}${later()}`,
  });

  /** A click on an app: its sign-in window opens at once. An app that comes with another one is the work of Add. */
  function addApp(tile) {
    if (!tile.one) { toAdd(tile.name); return; }
    app = { id: tile.account, from: tile.id, name: tile.name, logo: knownLogo(tile.id), made: '', job: null };
    signInto(app);
    show('sign');
  }
  function signInto(mine) {
    ui.signIn({
      id: mine.id,
      name: mine.name,
      add: async () => {
        const got = await ui.send('POST', `/api/catalog/${encodeURIComponent(mine.from)}/add`, {});
        mine.id = mine.made = got.connection.id;
        if (mine !== app) { dropAccount(mine.id); throw new Error('The person stopped it.'); }
        return { id: mine.id, url: got.signIn?.url };
      },
      onState(job) {
        mine.job = job;
        if (mine !== app || !ui.isCurrent()) return;
        if (job.state === 'done' && job.ready) { to('ready'); return; }
        if (job.state === 'done') Object.assign(job, { state: 'problem', problem: job.next || 'You are signed in, but the app does not answer. Try again.' });
        if (step === 'sign') drawSign();
      },
    });
  }
  const signBad = () => ['problem', 'key', 'client'].includes(app.job?.state);
  function drawSign() {
    draw();
    setInfinity(root, signBad() ? 'error' : 'loading');
  }
  function againApp() {
    if (app.job?.state === 'waiting') app.job.again();
    else signInto(app);
  }
  const dropAccount = (id) => ui.send('DELETE', `/api/mcps/${encodeURIComponent(id)}`).catch(() => {});
  /** Back to the apps. An app that this page added, and that nobody signed in to, goes away again. */
  async function dropApp() {
    const { job, made } = app;
    app = null;
    job?.cancel?.();
    if (made) dropAccount(made);
    show('tools');
  }
  function signPage() {
    const { name, job } = app;
    const key = job?.state === 'key' || job?.state === 'client';
    const bad = signBad();
    const text = key ? `${name} wants a key. You can paste it on the next page.` : bad ? job.problem || 'The sign-in was not complete. Try again.'
      : job?.state === 'waiting' ? `The ${name} window is open. Loop waits here.` : `Loop opens ${name}.`;
    return sheet({
      title: bad && !key ? `${name} is not connected` : `Sign in to ${name}`,
      body: h`<div class="P gi-p"><div class="in md"><div data-keep>${infinity({ state: bad ? 'error' : 'loading', logo: app.logo, name })}</div><p role="status">${text}</p><div class="ct">${key ? btn('Go on', { href: `#add/${encodeURIComponent(app.id)}` }) : bad ? btn('Try again', { act: 'retry' }) : job?.state === 'waiting' ? btn('Open it again', { act: 'retry', kind: 'o' }) : ''}${bad ? btn('Use a different app', { act: 'drop', kind: 'o' }) : btn('Cancel', { act: 'drop', kind: 'g' })}</div></div></div>${dots(2)}`,
    });
  }

  /** All apps that other agents on this computer have. */
  const addAll = (hit) => busy(hit, async () => {
    try {
      const got = await ui.send('POST', '/api/import/sources', { keys: here.map((s) => s.key) });
      const added = [...(got.added || []), ...(got.updated || [])];
      track('onboarding_mcp_json_imported', { added: got.added?.length || 0, updated: got.updated?.length || 0, secrets_moved: got.secretsMoved || 0 });
      if (!added.length) throw new Error('Loop could not add these apps.');
      if (got.secretsMoved) ui.toast('The keys of these apps are in the Vault now');
      const [one] = added;
      app = { id: one.id, name: added.length > 1 ? plural(added.length, 'app') : one.name, logo: knownLogo(one.name) || one.logo || '', many: added.length > 1 };
      to('ready');
    } catch (err) { ui.toast(said(err), { kind: 'err' }); }
  });

  /* ---------- it works ---------- */

  function readyPage() {
    const name = agentName();
    const who = name || 'your agent';
    const line = app.many ? 'What can you do with Loop?' : APPS.find((a) => a.id === idOf(app.name) || idOf(a.name) === idOf(app.name))?.line || `What can you do with ${app.name}?`;
    return sheet({
      title: `${name || 'Your agents'} can use ${app.name} now`,
      body: h`<div class="P gi-p"><div class="in md"><div data-keep>${infinity({ state: 'done', logo: app.logo, name: app.name })}</div>${sayThis(agent && !agent.seen ? `Start ${who} again. Then say this to it:` : `Try it. Say this to ${who}:`, line)}<div class="ct">${btn('Go to Home', { href: '#home', size: 'lg' })}</div></div></div>${dots(3)}`,
    });
  }

  const PAGE = { plan: planPage, mac: macPage, trial: trialPage, agent: agentPage, link: linkPage, tools: toolsPage, sign: signPage, ready: readyPage };

  /* ---------- the page ---------- */

  acts(root, {
    pay,
    mac: (hit) => busy(hit, async () => { await save({ planChoice: 'free' }); to('plan'); }),
    plan: async () => { await save({ planChoice: null }); to('plan'); },
    settle,
    on: () => to('agent'),
    connect(hit) {
      const { kind } = hit.dataset;
      const one = found.find((a) => a.id === kind);
      if (one) { install(hit, one); return; }
      const link = linkOf(kind);
      opened = link ? kind : '';
      if (link) launch(link); // in the click: later, the browser stops it
      to(`agent/${kind}`);
    },
    launch: () => { launch(pick.link); opened = pick.kind; draw(); },
    next: (hit) => { agent = { id: '', name: hit.dataset.name, seen: true }; to('tools'); },
    more: (hit) => openRow(hit, moreAgents),
    again: () => { pick.problem = ''; draw(); makeLink(); },
    way: (hit) => changeWay(hit.dataset.way),
    pick: () => to('agent'),
    skip: () => { agent = null; to('tools'); },
    copy(hit) {
      ui.copy(hit.dataset.text);
      if (step === 'link') track('onboarding_agent_copied', { agent: pick.kind });
    },
    app: (hit) => addApp(tiles.find((t) => t.id === hit.dataset.id)),
    all: addAll,
    retry: againApp,
    drop: dropApp,
    later: (hit) => busy(hit, async () => {
      if (step === 'tools') await finish();
      else await save({ dismiss: true });
      ui.go('#home');
    }),
  });
  // The field opens Add, with what the person typed.
  function toAdd(text) {
    finish();
    ui.go(text ? `#add?q=${encodeURIComponent(text)}` : '#add');
  }
  root.addEventListener('pointerdown', (e) => { if (e.target.closest?.('.af')) { e.preventDefault(); toAdd(''); } });
  root.addEventListener('input', (e) => { if (e.target.matches?.('[data-ask]')) toAdd(e.target.value); });
  root.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.matches?.('[data-ask]')) toAdd(e.target.value); });
  // Back from the card page or from a sign-in with the Back button of the browser: that page did not wait for us.
  const again = (e) => { if (e.persisted) location.reload(); };
  window.addEventListener('pageshow', again);
  ui.onLeave(() => { clearTimeout(timer); window.removeEventListener('pageshow', again); });

  [info, billing, texts] = await Promise.all([
    ui.api('/api/onboarding'),
    ui.api('/api/billing').catch(() => ({})),
    ui.api('/api/sms-agent').then((got) => got?.enabled === true, () => false),
    agentRows().catch(() => {}), // who is in Loop before this page
  ]);
  await enter(route);

  return {
    route: (next) => { enter(next); return true; },
    refresh: (kinds) => { if ((step === 'link' || step === 'ready') && (kinds.has('agents') || kinds.has('all'))) return lookForAgent(); },
    busy: () => ['link', 'sign', 'trial'].includes(step),
  };
}
