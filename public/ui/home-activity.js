// Activity: what the agents did, in plain words, the newest first. A part of it with an address like
// #activity?agent=<id>&outcome=error&connection=<account id>&device=<computer id>&q=<words>, each one optional.
import { group, isQuiet, isYou, nice, say, secretsOf, todayOf } from './did.js';
import { accountName, agentsOf, appName, appsOf, appsOn, computersOf, placeOf } from './facts.js';
import { acts, askField, busy, clock, day, empty, face, h, icon, kv, list, lk, names, newId, note, openRow, paint, personFace, plural, PRIVATE, row, sec, secAct, sheet, toggle } from './kit.js';

const OVERVIEW = '/api/overview';
const NAMES = ['agent', 'outcome', 'connection', 'device', 'q'];
const RESULTS = [['ok', 'Worked'], ['error', 'Did not work'], ['blocked', 'Loop stopped it'], ['waiting', 'Waits for you']];
const NOW = 180000; // an agent that did something in the last 3 minutes is at work
const FRESH = 3600000; // a question of the last hour has a page: what became of it, and "Let it try again"
const CALLS = 10; // calls that an opened line shows

const keyOf = (e) => `${e.callId || ''}|${e.method}|${e.at}`;
const newestFirst = (a, b) => Date.parse(b.at) - Date.parse(a.at);
const low = (text) => text.charAt(0).toLowerCase() + text.slice(1);
const askFor = (what) => `/api/activity?${new URLSearchParams(Object.entries(what).filter(([, v]) => v))}`;

/** "Today", "Yesterday", "Monday", "December 1" */
function dayName(at) {
  const ago = Math.round((new Date().setHours(0, 0, 0, 0) - new Date(at).setHours(0, 0, 0, 0)) / 86400000);
  if (ago < 2) return ago < 1 ? 'Today' : 'Yesterday';
  return ago < 7 ? new Date(at).toLocaleDateString('en-US', { weekday: 'long' }) : day(at);
}

/** The person that did this; '' for an agent. */
const personOf = (e) => (isYou(e) ? 'You' : /^people\/(join|leave)$/.test(e.method) ? e.target : e.method === 'connect_link/complete' ? e.account || 'A person' : '');

/** "Done in 3 seconds" */
function took(ms) {
  if (!Number.isFinite(ms)) return 'Done';
  const s = Math.round(ms / 1000);
  return s < 1 ? 'Done in less than a second' : s < 90 ? `Done in ${plural(s, 'second')}` : `Done in ${plural(Math.round(s / 60), 'minute')}`;
}

/** Who, what and how much of a call, when Loop keeps it. */
const factsOf = ({ to, with: guests, in: places, people, title, amount, search, found }) => [
  ...[['To', to], ['With', guests], ['In', places]].map(([label, who]) => [label, who && `${names(who, 12)}${people > who.length ? ` and ${people - who.length} more` : ''}`]),
  [to ? 'Subject' : 'Title', title], ['Amount', amount], ['Searched for', search], ['Found', found >= 0 && plural(found, 'thing')],
].filter(([, value]) => value);

/** One choice: the word is the button, and the list is the one of the browser or the phone. */
const choice = (name, label, none, options, value) => h`<label class="hm-pick ${value ? 'on' : ''}"><span aria-hidden="true">${options.find(([v]) => v === value)?.[1] || none}</span>${icon('down')}<select data-pick="${name}" aria-label="${label}">${[['', none], ...options].map(([v, text]) => h`<option value="${v}"${v === value ? h` selected` : ''}>${text}</option>`)}</select></label>`;

export async function activity(root, ui, route) {
  let overview = null;
  let only = null; // what the address asks for: { agent, outcome, connection, device, q }
  let rows = []; // the log, as far as it is read: the newest first
  let recent = []; // with a filter: the newest 500 of everything (an answer of the person names no agent)
  let more = false; // Loop has older ones
  let lines = []; // what the page shows
  let read = false; // the first answer is here
  const lineOf = new Map(); // a row of the log → its line on the page, so an opened line stays open

  const filtered = () => NAMES.some((name) => only[name]);
  const agentOf = (id, name) => overview.agentKeys.find((a) => a.id === id) || { name: name || 'An agent' };

  /* ----- the lines ----- */

  function readLines() {
    const here = new Set(rows.map(keyOf));
    const used = new Set();
    const oldest = more && rows.length ? Date.parse(rows.at(-1).at) : 0;
    const onComputer = only.device ? new Set(overview.mcps.filter((m) => m.computerAccount?.deviceId === only.device).map((m) => m.id)) : null;
    const words = only.q.toLowerCase().split(/\s+/).filter(Boolean);
    const asked = { ok: 'yes', blocked: 'no', waiting: 'open' }[only.outcome]; // how a question of this result ended

    const fits = ({ entry, entries, at, who, text, where, end }) => {
      if (at < oldest) return false; // there can be others between this one and the last one that is here
      if (only.agent && entry.agentId !== only.agent) return false;
      if (only.connection && entry.connectionId !== only.connection) return false;
      if (onComputer && !onComputer.has(entry.connectionId)) return false;
      if (only.outcome && (entry.asked ? entry.asked !== asked : entry.outcome !== only.outcome)) return false;
      if (!words.length || entries.some((e) => here.has(keyOf(e)))) return true;
      const all = `${who} ${text} ${where} ${end} ${entry.tool || ''} ${entry.account || ''} ${entry.error || ''} ${dayName(at)}`.toLowerCase();
      return words.every((w) => all.includes(w));
    };

    const log = filtered() ? [...rows, ...recent.filter((e) => !here.has(keyOf(e)))].sort(newestFirst) : rows;
    lines = group(log).map((g) => {
      const keys = g.entries.map(keyOf);
      let id = keys.map((key) => lineOf.get(key)).find((one) => one && !used.has(one));
      if (!id) id = newId('line');
      used.add(id);
      for (const key of keys) lineOf.set(key, id);
      const person = personOf(g.entry);
      const agent = g.entry.agentId ? agentOf(g.entry.agentId, g.entry.agentName)
        : g.entry.method === 'agent/handoff_claim' ? overview.agentKeys.find((a) => a.name === g.entry.agentName) || { name: g.entry.agentName } : { name: 'Loop' };
      const at = Date.parse(g.entry.at);
      return { ...g, ...say(g.entry, overview, { count: g.count }), id, at, person, agent, who: person || agent.name, now: Date.now() - at < NOW };
    }).filter(fits);
  }

  const lineRow = (l) => row({
    cls: `sm hm-line ${l.now && !l.person ? 'now' : ''} ${l.entry.facts ? PRIVATE : ''}`,
    lead: l.person ? personFace({ name: l.person === 'You' ? ui.auth.name || overview.settings?.ownerName || 'You' : l.person }) : face(l.agent),
    title: l.where ? h`${l.text} <u>${l.where}</u>` : l.text,
    strong: false,
    act: 'line',
    expanded: false,
    data: { key: l.id },
    label: [l.text.startsWith(l.who) ? l.text : `${l.who}: ${l.text}`, l.where, l.end && `(${l.end})`].filter(Boolean).join(' '),
    end: h`${l.end ? note(l.end, l.tone || 'q') : only.agent || l.text.startsWith(l.who) ? '' : note(l.who, 'q hm-who')}${note(l.now ? 'Now' : clock(l.at), 'q hm-at')}`,
  });

  /** What an opened line says. */
  function details(l) {
    const { entry, app: account } = l;
    const b = (text, cls = '') => h`<b class="${cls}">${text}</b>`;
    const calls = l.entries.filter((e) => e.callId && e.method === entry.method);
    const end = l.end || (entry.ok === false ? '' : entry.method === 'tools/call' ? took(entry.ms) : 'Done');
    const question = entry.asked && Date.now() - l.at < FRESH && /\((apr_\w+)\)$/.exec(entry.target)?.[1];
    const secret = /^secret\//.test(entry.method) && secretsOf(entry);
    const site = secret && /→ (?:https:\/\/)?([^\s/,]+\.[a-z]{2,})\b/i.exec(entry.target)?.[1]; // "STRIPE_KEY → api.stripe.com"
    const facts = [
      l.end && !l.person && ['Agent', b(l.who)],
      account && ['Account', b([appName(account), account.accountLabel, low(placeOf(account, overview))].filter(Boolean).join(', '))],
      ...factsOf(entry.facts || {}).map(([label, value]) => [label, b(value)]),
      entry.tool && ['Tool', b(entry.tool, 'mo')],
      secret && ['Secret', b(secret)],
      site && ['Site', b(site)],
      end && ['Result', h`${b(end, l.tone)}${question ? h`<a class="lk m" href="#approvals?id=${question}">Look</a>` : ''}`],
      entry.error && !entry.asked && ['Why', h`<span class="hm-error ${PRIVATE}">${entry.error}</span>`],
      ...calls.slice(0, CALLS).map((e) => [calls.length > 1 ? `Call at ${clock(e.at)}` : 'Call', h`${b(e.callId, 'mo')}${lk('Copy', 'copy', { kind: 'm', data: { text: e.callId } })}`]),
      calls.length > CALLS && ['', h`<span class="Q">and ${calls.length - CALLS} more</span>`],
    ].filter(Boolean);
    return h`<div class="OP hm-op ${entry.facts ? PRIVATE : ''}">${facts.map(([label, value], i) => kv(label, value, { first: !i }))}</div>`;
  }

  /* ----- the page ----- */

  const nameOfAccount = (id) => {
    const account = overview.mcps.find((m) => m.id === id);
    return account ? appName(account) : nice(id) || 'an app';
  };
  const nameOfComputer = (id) => computersOf(overview).find((c) => c.id === id)?.name || 'a computer';

  function title() {
    const agents = overview.agentKeys.length;
    const all = agents === 1 ? 'Your agent' : 'Your agents';
    if (!filtered()) {
      const n = todayOf(overview);
      return `${all} did ${n ? plural(n, 'thing') : 'nothing'} today`;
    }
    const who = only.agent ? agentOf(only.agent, rows.find((e) => e.agentId === only.agent)?.agentName || 'an agent').name : '';
    const where = only.connection ? ` in ${nameOfAccount(only.connection)}` : only.device ? ` on ${nameOfComputer(only.device)}` : '';
    if (only.outcome === 'ok') return `What worked${who && ` for ${who}`}${where}`;
    if (only.outcome === 'error') return `What did not work${who && ` for ${who}`}${where}`;
    if (only.outcome === 'blocked') return who ? `What Loop did not let ${who} do${where}` : `What Loop stopped${where}`;
    if (only.outcome === 'waiting') return `What ${who ? `${who} asks you` : 'waits for you'}${where}`;
    return `What ${who || low(all)} did${where}`;
  }

  function choices() {
    const apps = appsOf(overview);
    const accounts = apps.flatMap((app) => app.accounts.map((a) => [a.id, app.count > 1 ? `${app.name}, ${accountName(a)}` : app.name]));
    const computers = computersOf(overview).filter((c) => appsOn(c.id, apps).length || c.id === only.device).map((c) => [`device:${c.id}`, `Apps on ${c.name}`]);
    const agents = agentsOf(overview).map((a) => [a.id, a.name]);
    const gone = (options, id, name) => (id && !options.some(([v]) => v === id) ? [[id, name]] : []); // what is not in Loop now
    return h`<div class="hm-fl" data-key="choices">${
      choice('agent', 'Agent', 'All agents', [...agents, ...gone(agents, only.agent, 'Another agent')], only.agent)}${
      choice('app', 'App', 'All apps', [...accounts, ...computers, ...gone(accounts, only.connection, nameOfAccount(only.connection))], only.connection || (only.device && `device:${only.device}`))}${
      choice('outcome', 'Result', 'Every result', RESULTS, only.outcome)}${
      NAMES.some((name) => name !== 'q' && only[name]) ? lk('Show everything', 'everything') : ''}</div>`;
  }

  function draw() {
    if (!overview || !read) return;
    readLines();
    const days = [];
    for (const l of lines) {
      if (days.at(-1)?.day !== l.day) days.push({ day: l.day, at: l.at, lines: [] });
      days.at(-1).lines.push(l);
    }
    if (more && !days.length) days.push({ day: '', lines: [] });
    const older = row({ cls: 'sm hm-older', lead: h`<i class="I c more" aria-hidden="true"></i>`, title: 'Show older', strong: false, act: 'older', data: { key: 'older' } });
    paint(root, sheet({
      title: title(),
      body: h`<div class="hm-find" data-key="find">${askField({ placeholder: 'Find something they did', value: only.q })}</div>${choices()}${
        days.length ? days.map((d, i) => h`<section class="hm-day" data-key="day:${d.day}">${d.day ? sec(dayName(d.at), { action: i ? '' : secAct('Download', 'download') }) : ''}${list([...d.lines.map(lineRow), more && i === days.length - 1 ? older : ''])}</section>`)
          : h`<div data-key="none">${filtered() ? empty({ icon: 'search', title: only.outcome === 'waiting' ? 'Nothing waits for you' : 'Nothing like that', text: only.outcome === 'waiting' ? '' : 'Loop keeps what agents did for 30 days.' }) : empty({ icon: 'pulse', title: 'Nothing yet', text: 'What your agents do shows here.' })}</div>`}${
        list(row({ title: 'Say who, what and how much', sub: 'Loop keeps who a message goes to, its subject and the amount, for 30 days.', strong: false, wrap: true, end: toggle(overview.settings?.activityFacts, 'facts', { label: 'Say who, what and how much' }) }), 'hm-facts')}`,
    }));
  }

  /** Loop starts to keep who, what and how much; or it stops, and forgets what it kept. */
  async function turnFacts(on) {
    const show = (activityFacts) => { overview = { ...overview, settings: { ...overview.settings, activityFacts } }; draw(); };
    show(on);
    try {
      await ui.send('PATCH', '/api/settings', { activityFacts: on });
    } catch (err) {
      show(!on);
      ui.toast(err.message, { kind: 'err' });
      return;
    }
    if (!on) ui.toast('Loop forgot who, what and how much');
    load().catch(() => {});
  }

  /* ----- reading ----- */

  const want = (all) => Object.fromEntries(NAMES.map((name) => [name, all.get(name) || '']));
  only = want(route.params);

  /** The newest page of the log. The older ones that are here stay, when they follow on it. */
  function take(page) {
    const here = new Set(page.entries.map(keyOf));
    const older = rows.some((e) => here.has(keyOf(e))) ? rows.filter((e) => !here.has(keyOf(e))).filter((e) => Date.parse(e.at) <= Date.parse(page.entries.at(-1).at)) : [];
    rows = [...page.entries, ...older];
    if (!older.length) more = page.hasMore;
  }

  async function load() {
    const mine = only;
    const get = (url) => ui.fresh(url);
    const [ov, page, all] = await Promise.all([get(OVERVIEW), get(askFor({ ...mine, limit: 100 })), filtered() ? get(askFor({ limit: 500 })) : null]);
    if (mine !== only || !ui.isCurrent()) return;
    overview = ov;
    recent = all?.entries || [];
    take(page);
    read = true;
    draw();
  }

  async function loadOlder() {
    const mine = only;
    const last = rows.length ? new Date(Date.parse(rows.at(-1).at) + 1).toISOString() : ''; // with the ones of the same moment
    const page = await ui.api(askFor({ ...mine, limit: 100, before: last }));
    if (mine !== only) return;
    const here = new Set(rows.map(keyOf));
    rows = [...rows, ...page.entries.filter((e) => !here.has(keyOf(e)))];
    more = page.hasMore && page.entries.length > 0;
    draw();
  }

  /** The address says what the page shows, so a link to it, Back and a reload show the same. */
  function ask(change) {
    const q = new URLSearchParams(Object.entries({ ...only, ...change }).filter(([, v]) => v));
    location.replace(`#activity${q.size ? `?${q}` : ''}`);
  }

  /* ----- a file of it ----- */

  async function download() {
    let all = lines.flatMap((l) => l.entries);
    if (!only.q) {
      all = [];
      let page = null;
      do {
        const before = all.length ? new Date(Date.parse(all.at(-1).at) + 1).toISOString() : '';
        const here = new Set(all.map(keyOf));
        page = await ui.api(askFor({ ...only, limit: 500, before }));
        const fresh = page.entries.filter((e) => !here.has(keyOf(e)));
        if (!fresh.length) break;
        all.push(...fresh);
      } while (page.hasMore && all.length < 10000);
    }
    const cell = (v) => { const text = String(v ?? ''); return `"${(/^[=+\-@\t\r]/.test(text) ? `'${text}` : text).replace(/"/g, '""')}"`; };
    const table = all.filter((e) => !isQuiet(e)).map((e) => {
      const s = say(e, overview);
      return [new Date(e.at).toLocaleString('en-US'), personOf(e) || e.agentName, `${s.text} ${s.where}`.trim(), s.end || 'Done', s.app ? appName(s.app) : '', s.app?.accountLabel, e.tool, e.ms === undefined ? '' : (e.ms / 1000).toFixed(1), e.callId, e.error];
    });
    const text = [['Time', 'Agent', 'What it did', 'Result', 'App', 'Account', 'Tool', 'Seconds', 'Call', 'Why'], ...table].map((r) => r.map(cell).join(',')).join('\r\n');
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([`﻿${text}`], { type: 'text/csv' }));
    a.download = `loop-activity-${new Date().toLocaleDateString('en-CA')}.csv`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  }

  /* ----- clicks and keys ----- */

  const work = (hit, fn) => busy(hit, fn).catch((err) => ui.toast(err.message, { kind: 'err' }));
  const input = () => root.querySelector('[data-ask]');
  let typing = 0;
  const find = (text, wait = 300) => {
    clearTimeout(typing);
    typing = setTimeout(() => ask({ q: text.trim() }), wait);
  };

  acts(root, {
    line: (hit) => openRow(hit, () => { const l = lines.find((one) => one.id === hit.dataset.key); return l && details(l); }),
    older: (hit) => work(hit, loadOlder),
    download: (hit) => work(hit, download),
    copy: (hit) => ui.copy(hit.dataset.text),
    facts: () => turnFacts(!overview.settings?.activityFacts),
    everything: () => {
      input().value = '';
      ask({ agent: '', outcome: '', connection: '', device: '', q: '' });
      root.querySelector('.sh-h').focus({ preventScroll: true }); // the link is gone now
    },
    'ask-clear': () => { input().value = ''; input().focus(); find('', 0); },
  });
  root.addEventListener('input', (e) => { if (e.target === input()) find(e.target.value); });
  root.addEventListener('keydown', (e) => {
    if (e.target !== input()) return;
    if (e.key === 'Enter') find(e.target.value, 0);
    if (e.key === 'Escape' && e.target.value) { e.preventDefault(); e.target.value = ''; find('', 0); }
  });
  root.addEventListener('change', (e) => {
    const { pick } = e.target.dataset;
    const { value } = e.target;
    if (pick === 'app') ask(value.startsWith('device:') ? { device: value.slice(7), connection: '' } : { connection: value, device: '' });
    else if (pick) ask({ [pick]: value });
  });

  /* ----- life ----- */

  const tick = setInterval(() => { if (!document.hidden) draw(); }, 30000); // "Now" ends
  let soon = 0;
  ui.onLeave(() => { clearInterval(tick); clearTimeout(soon); clearTimeout(typing); });

  overview = ui.peek(OVERVIEW) || null;
  const kept = ui.peek(askFor({ ...only, limit: 100 }));
  if (overview && kept) {
    recent = filtered() ? ui.peek(askFor({ limit: 500 }))?.entries || [] : [];
    take(kept);
    read = true;
    draw();
    load().catch(() => {});
  } else await load();
  if (agentsOf(overview).some((a) => a.id === only.agent)) ui.back(agentOf(only.agent).name, `#agents/${encodeURIComponent(only.agent)}`);
  else if (overview.mcps.some((m) => m.id === only.connection)) ui.back(nameOfAccount(only.connection), `#home?app=${encodeURIComponent(only.connection)}`);

  return {
    route(next) {
      only = want(next.params);
      rows = [];
      read = false; // what is on screen stays until the new list is here
      load().catch((err) => ui.toast(err.message, { kind: 'err' }));
      return true;
    },
    refresh() {
      soon ||= setTimeout(() => { soon = 0; load().catch(() => {}); }, filtered() ? 2000 : 500);
    },
  };
}
