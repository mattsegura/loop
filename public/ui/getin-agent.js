// The question of an agent that wants to connect (/?loop-oauth=<id>).
//
// A wrong yes on this page gives a stranger every app. So:
//   - Nobody checked the name of the agent, and the page says so. When the sign-in goes to an address that is not on
//     this computer, the whole address is on screen. "No" is the main button for an agent that is new, but not for one
//     whose address Loop knows (chatgpt.com): only that site gets the sign-in, so its name comes from the address.
//   - One request, one answer: both buttons stop at the first click, the question goes away when the request ends, and
//     a page that the browser kept (its Back button) reads the request again.
//   - "You said no" stands only for a no that Loop took. When the answer did not get to Loop, the buttons work again.
//     When the request is closed, the page says that, and not that the person said no. A request for another Loop gets
//     no answer from this page: the person goes to that Loop, or leaves.
//   - A new agent gets what the page says: never a secret, and with a profile only what is in that profile. The rules
//     of the server for a new agent hold too (an OpenClaw, which strangers can write to, gets less).
//   - An agent that Loop knows keeps its limits: only what the person changes here goes to Loop.
import { PRIVATE, acts, agentPicture, btn, busy, choices, command, face, field, h, icon, kv, lk, need, paint, personFace, plural, sheet, tile, toggle } from './kit.js';
import { GENERAL, appsOf, isGeneral, profileName, profilesOf } from './facts.js';
import { ThisComputer, hasPlan, onThisComputer, sayThis, state, thisComputer } from './getin-parts.js';
import { infinity, setInfinity, startInfinity } from './loader.js';

/* ---------- what the request means (no page: a test reads these) ---------- */

/** The sign-in comes back to this computer: to a port of it, or to an app on it (cursor://…). */
export function isLocalCallback(raw) {
  if (!raw) return true;
  try {
    const { protocol, hostname } = new URL(raw);
    if (protocol === 'http:') return ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(hostname.toLowerCase());
    return protocol !== 'https:';
  } catch { return false; }
}
/** The address that the sign-in goes to. A letter of another alphabet, which can look like ours, shows as a code. */
export function callbackOf(request) {
  const raw = String(request?.redirectUri || request?.redirectHost || '');
  try { return /^[\x21-\x7e]*$/.test(raw) ? raw : new URL(raw).href; } catch { return raw; }
}

// The agents on the web whose address Loop knows: the exact host that their sign-in comes back to.
const ON_THE_WEB = { 'chatgpt.com': 'ChatGPT', 'claude.ai': 'Claude', 'claude.com': 'Claude' };
/** The agent that owns the address ('' = Loop does not know it). */
export function webAgentOf(raw) {
  try {
    const { protocol, host, username } = new URL(raw);
    return protocol === 'https:' && !username ? ON_THE_WEB[host] || '' : '';
  } catch { return ''; }
}

/** The name that the agent gives itself ('' when it gives none). Its client can be "Claude Code (loop)". */
export function agentNameOf(request) {
  const name = String(request?.clientName || '').replace(/[\p{Cc}\p{Cf}]/gu, '').replace(/\s+\(loop[\w-]*\)$/i, '').trim();
  return name === 'MCP Client' ? '' : name;
}

/** Its name on the pages: what its address says, else what it says. */
const nameOf = (request) => webAgentOf(callbackOf(request)) || agentNameOf(request);

/** The agent of an earlier yes, or null when it is new. */
export const knownAgent = (data) => (data?.agent ? { ...data.agent, ...data.agentAccess } : null);

/** The agents that this sign-in may reconnect (same kind of app, no client id of its own yet). */
export const reconnectable = (data) => (!data?.agent && Array.isArray(data?.existingAgents) ? data.existingAgents : []);
/** The agent that the person picked to reconnect ('new' or '' = a new agent), as the page knows an agent. */
export function reconnectOf(data, pick) {
  const one = pick && pick !== 'new' ? reconnectable(data).find((a) => a.id === pick) : null;
  return one ? { ...one, toolGrants: one.toolGrants === true || undefined } : null;
}
/** The choice that the page starts with: the first agent that it may reconnect, else none. */
export const startReconnect = (data) => reconnectable(data)[0]?.id || '';

/** The profile that it starts with: the one that it asks for, else the one that it has, else General. */
export function startProfile({ request, agentAccess, profileRecords }) {
  if (agentAccess?.toolGrants) return agentAccess.profile || GENERAL; // it has some tools of some apps: that stays (yesBody)
  const there = (id) => isGeneral(id) || profilesOf({ profileRecords }).some((p) => p.id === id);
  if (request?.requestedProfile && there(request.requestedProfile)) return request.requestedProfile;
  return agentAccess?.profile && there(agentAccess.profile) ? agentAccess.profile : GENERAL;
}

const inProfile = (id) => (item) => isGeneral(id) || (item?.profiles || []).includes(id);
const noNotes = (agent) => agent?.modules?.memory === false; // Memory is not a part of the Loop that this agent has
const memoryOn = (agent) => agent?.memoryAccess !== 'none' && !noNotes(agent);
/** Strangers can write to it, so a new one gets less (newOAuthAgentDefaults of the server). */
export const isOpenClaw = (name) => /open[\s_-]?claw/i.test(name);
/** It sees the notes and does not write any. */
const onlyReads = (agent, name) => (agent ? ['read', 'read_offer'].includes(agent.memoryAccess) : isOpenClaw(name));
/** It may change the Loop (add apps, for example): a new agent in General may (newAgentRights of the server). */
const mayChange = (agent, profile, name) => (agent ? agent.canManage === true : isGeneral(profile) && !isOpenClaw(name));

/** What goes to Loop with a yes: { profile, access? }. `memory` and `changes` are the switches of the page (null = not touched). */
export function yesBody({ agent, profile, memory, changes = null }) {
  if (agent?.toolGrants) return { profile: agent.profile || GENERAL }; // it has some tools of some apps: that stays
  // No list of apps: the server keeps an agent in its profile, and it gets what comes into that profile later.
  const access = {};
  if (memory !== memoryOn(agent)) access.memoryAccess = memory ? 'read_write' : 'none';
  if (changes !== null) access.canManage = changes;
  return { profile, ...(Object.keys(access).length ? { access } : {}) };
}

/** How many apps it gets with a profile: "every app", "4 apps". */
function appsIn(profile, { agent = null, overview }) {
  const only = agent?.toolGrants ? Object.keys(agent.toolGrants) : agent?.allowedConnections;
  if (isGeneral(profile) && !only) return 'every app';
  const n = appsOf({ ...overview, mcps: (overview.mcps || []).filter((m) => inProfile(profile)(m) && (!only || only.includes(m.id))) }).length;
  const tools = agent?.toolGrants ? `${plural(Object.values(agent.toolGrants).flat().length, 'tool')} of ` : '';
  return n ? `${tools}${plural(n, 'app')}` : 'no apps';
}

/** The line "It can use: General, every app". With profiles to choose from, a click opens their list in place. */
export function useRow({ agent = null, profile, overview, open, first = false }) {
  // An agent to reconnect that has some tools of some apps: the page knows only that it has them, and they stay.
  if (agent?.toolGrants === true) return kv('It can use', h`<b>${profileName(profile, overview)}, the tools you chose</b>`, { first });
  const all = agent?.toolGrants ? [] : profilesOf(overview);
  const value = h`<b>${profileName(profile, overview)}, ${appsIn(profile, { agent, overview })}</b>`;
  if (!all.length) return kv('It can use', value, { first });
  const options = [{ id: GENERAL, name: 'General' }, ...all].map((p) => [p.id, p.name, appsIn(p.id, { agent, overview }).replace(/^./, (c) => c.toUpperCase())]);
  return h`<button type="button" class="KV ${first ? 'nb' : ''}" data-act="open" aria-expanded="${String(open)}"><s>It can use</s>${value}${icon('down')}</button>${open ? h`<div class="L">${choices(options, profile, 'profile')}</div>` : ''}`;
}

/** The question. `data` is GET /api/oauth/requests/<id>, `who` the account that is signed in. */
export function askPage({ data, overview, profile, memory, changes = null, open = false, who = '', canChange = false, noPlan = '', reconnect = '' }) {
  const known = knownAgent(data);
  const others = reconnectable(data);
  const picked = reconnectOf(data, reconnect);
  const agent = known || picked;
  const pick = others.length ? h`<div class="gi-kv">${kv('This agent', '', { first: true })}${choices([
    ...others.map((a) => [a.id, `Reconnect existing ${a.name}`, 'Keeps its Vault keys and permissions']),
    ['new', 'Connect as a new agent', 'A separate agent with no Vault keys'],
  ], picked ? picked.id : 'new', 'reconnect')}</div>` : '';
  const back = callbackOf(data.request);
  const web = webAgentOf(back);
  const named = nameOf(data.request);
  const local = isLocalCallback(back);
  const stranger = !local && !known && !web;
  const level = !memory ? 'Does not see your notes' : onlyReads(agent, named) ? 'Reads your notes' : 'Reads and saves notes';
  const rows = h`<div class="gi-kv">${local ? kv('It runs on', h`<b>${ThisComputer}</b>`, { first: true }) : h`${kv('The sign-in goes to', '', { first: true })}<div class="CM gi-cb"><code class="mo">${back}</code></div>`}${useRow({ agent, profile, overview, open, first: !local })}${kv('Memory', h`<b>${level}</b>${agent?.toolGrants || noNotes(agent) ? '' : toggle(memory, 'memory', { label: 'Memory' })}`)}${(agent && !agent.toolGrants) || mayChange(agent, profile, named) ? kv('It can change your Loop', toggle(changes ?? mayChange(agent, profile, named), 'changes', { label: 'It can change your Loop' })) : ''}</div>`;
  const yesNo = stranger
    ? h`<p class="gi-ask"><b>Did you start it?</b></p>${btn('No', { act: 'no', size: 'lg fw' })}${btn('Yes, connect it', { act: 'yes', kind: 'g', size: 'fw' })}`
    : h`<p class="Q c">${web && !known ? '' : 'The name is not verified. '}Connect it only if you started this.</p>${btn('Connect', { act: 'yes', size: 'lg fw' })}${btn('No', { act: 'no', kind: 'g', size: 'fw' })}`;
  return sheet({
    title: stranger ? 'Loop does not know this agent' : `Connect ${named || 'this agent'} ${known ? 'again' : 'to your Loop'}?`,
    sub: stranger ? named ? `It says that it is ${named}. That is not verified.` : 'It has no name.' : known ? 'It keeps what you chose for it.' : picked ? `It connects as ${picked.name} and keeps what you chose for it.` : '',
    body: h`<div class="P gi-p ${PRIVATE}"><div class="in as">${stranger ? tile('alert', 'hg wb') : h`<div data-keep>${infinity({ state: 'idle', logo: agentPicture({ name: named }), name: named })}</div>`}${pick}${rows}${noPlan ? need({ lead: icon('zap'), title: noPlan, sub: 'It can use Loop when you choose a plan.' }) : ''}${yesNo}</div><div class="PF"><span>${who ? `You are ${who}` : onThisComputer ? `This is the Loop on ${thisComputer}` : 'This is your Loop'}</span>${canChange ? lk('Use another account', 'account', { kind: 'm z' }) : ''}</div></div>`,
  });
}

/** The address that Loop opens after the yes: what the agent gave, and nothing that runs in this page. */
function callbackUrl(raw) {
  const { protocol } = new URL(raw);
  if (/^(javascript|data|vbscript|blob|file|about):$/.test(protocol) || (protocol === 'http:' && !isLocalCallback(raw))) throw new Error('This address is not safe.');
  return raw;
}

/* ---------- the page ---------- */

const SOON_MS = 400; // the second click of a double click on the page before this one is not a yes
const LATE_MS = 2500;

export async function connectAgent(view, ctx, txId) {
  const { api, toast, copy, auth } = ctx;
  const at = `/api/oauth/requests/${encodeURIComponent(txId)}`;
  const post = (what, body) => api(`${at}/${what}`, { method: 'POST', ...(body ? { body: JSON.stringify(body) } : {}) });

  let step = ''; // what is on screen
  let data = {}; // the request
  let overview = {};
  let billing = {};
  let profile = GENERAL;
  let memory = true;
  let changes = null; // "It can change your Loop", when the person touched it
  let open = false; // the list of profiles
  let reconnect = ''; // the agent that exists that this sign-in reconnects ('new' or '' = a new agent)
  let shownAt = 0;
  let answered = false;
  let sent = ''; // the address that the yes opened: a one-time code is in it
  let late = false; // the agent did not take it yet
  let help = false;
  let problem = '';
  let lateNo = false; // the request closed before Loop got the no of the person
  let ends = 0; // the timers
  let poll = 0;

  const named = () => nameOf(data.request);
  const who = () => named() || 'this agent';
  const Who = () => named() || 'This agent';
  const faceOf = () => (named() ? face({ name: named() }, 'hg') : tile('alert', 'hg wb'));
  const noPlan = () => (hasPlan(billing) ? '' : billing.trialUsedAt ? 'Your free week ended' : 'Your Loop has no plan yet');
  const canChange = auth.mode === 'better-auth';
  const current = () => knownAgent(data) || reconnectOf(data, reconnect); // the agent that the yes connects
  /** The page starts from the agent that the yes connects: its profile and Memory. */
  function startFrom() {
    const picked = reconnectOf(data, reconnect);
    const there = (id) => isGeneral(id) || profilesOf(overview).some((p) => p.id === id);
    profile = picked ? (picked.toolGrants || there(picked.profile) ? picked.profile || GENERAL : GENERAL) : startProfile(data);
    memory = memoryOn(current());
    changes = null;
    open = false;
  }

  /* ---------- the question ---------- */

  async function load() {
    clearTimeout(ends);
    try {
      data = await api(at);
    } catch (err) {
      // It ended, or it has its answer and the agent signs in now.
      const got = err?.status === 404 ? await api(`${at}/status`).catch(() => null) : null;
      if (got) data = { request: { clientName: got.clientName } };
      if (got?.status === 'waiting') { show('wait'); follow(); } else if (err?.status === 404) result(got?.status || 'expired', got?.error);
      else show('down');
      return;
    }
    if (!data.canApprove) {
      show(data.needsLocalRestore ? 'password' : data.workspaceMismatch && data.canSwitchWorkspace ? 'other' : 'account');
      return;
    }
    try {
      [overview, billing] = await Promise.all([api('/api/overview?schemas=0'), api('/api/billing').catch(() => ({}))]);
    } catch { show('down'); return; }
    if (data.profileRecords) overview = { ...overview, profileRecords: data.profileRecords };
    reconnect = startReconnect(data);
    startFrom();
    answered = false;
    lateNo = false;
    show('ask');
    ends = setTimeout(() => { if (step === 'ask' && !answered) show('ended'); }, Math.max(0, data.request.expiresAt - Date.now()));
  }

  async function yes(hit) {
    if (answered || Date.now() - shownAt < SOON_MS) return;
    const no = view.querySelector('[data-act=no]');
    answered = true;
    no.disabled = true;
    try {
      const picked = !knownAgent(data) && reconnectOf(data, reconnect);
      const body = yesBody({ agent: current(), profile, memory, changes });
      const got = await busy(hit, () => post('approve', picked ? { ...body, existingAgentId: picked.id } : body));
      sent = callbackUrl(got?.redirectUrl);
    } catch (err) {
      if (err?.status === 404) { show('ended'); return; }
      answered = false;
      no.disabled = false;
      toast(err?.status ? err.message : 'That did not work. Try again.', { kind: 'err' });
      return;
    }
    show('wait');
    follow();
    location.assign(sent);
  }

  /** A no, for the question on screen only. The page says "You said no" after Loop took it, and not before. */
  async function no(hit) {
    if (answered || step !== 'ask') return;
    const yesButtons = [...view.querySelectorAll('[data-act=yes]')];
    answered = true;
    for (const b of yesButtons) b.disabled = true;
    let got = null;
    try {
      got = await busy(hit, () => post('deny'));
    } catch (err) {
      if (err?.status === 404) {
        // The request is closed for this Loop: it ended, it has its answer, or it is for another Loop. Loop took no
        // "no". The page reads what is true now.
        lateNo = true;
        await load();
        if (step === 'ask') toast('Loop did not get your answer. Try again.', { kind: 'err' }); // the request is open after all
        return;
      }
      answered = false;
      for (const b of yesButtons) b.disabled = false;
      toast(err?.status ? err.message : 'Loop did not get your answer. Try again.', { kind: 'err' });
      return;
    }
    show('no');
    try { location.assign(callbackUrl(got.redirectUrl)); } catch { /* the page says it */ }
  }

  /* ---------- after the yes ---------- */

  /** Looks if the agent came and took its sign-in. */
  function follow() {
    let over = false;
    const stop = () => { over = true; clearTimeout(poll); clearTimeout(ends); };
    window.addEventListener('pagehide', stop, { once: true });
    clearTimeout(ends);
    if (sent) ends = setTimeout(() => { late = true; draw(); }, LATE_MS);
    const look = async () => {
      const got = await api(`${at}/status`).catch((err) => (err?.status === 404 ? { status: 'expired' } : null));
      if (over) return;
      if (['connected', 'failed', 'expired'].includes(got?.status)) { stop(); result(got.status, got.error); } else poll = setTimeout(look, 1000);
    };
    poll = setTimeout(look, 700);
  }
  const stopOpening = () => window.stop(); // the page of the agent can still be on its way

  function result(status, why = '') {
    stopOpening();
    problem = why;
    show(status === 'connected' ? 'done' : status === 'failed' ? 'failed' : 'ended');
  }

  /* ---------- the pages ---------- */

  const card = (content) => sheet({ size: 'card', title: '', body: h`<div class="P gi-p ${PRIVATE}">${content}</div>` });
  const goHome = btn('Go to Home', { href: '/', size: 'sm' }); // not '#home': the request is in the address of this page
  const linked = ({ title, il, body }) => sheet({ title, body: h`<div class="P gi-p ${PRIVATE}"><div class="in as md"><div data-keep>${infinity({ state: il, logo: agentPicture({ name: named() }), name: named() })}</div>${body}</div></div>` });

  /** The agent did not come: the address again, to open or to paste. */
  function helpBox() {
    const code = new URL(sent).searchParams.get('code') || '';
    const muse = /\bmuse\b/i.test(named());
    return h`<div class="gi-help"><p>${muse ? 'Press Enter in the Terminal, then open it again. Or paste this link to Muse:' : `Or paste this link in ${who()}:`}</p>${command(sent)}${code ? h`<p class="Q">${who()[0].toUpperCase()}${who().slice(1)} wants only a code? ${lk('Copy the code', 'copy', { kind: 'm', data: { text: code } })}</p>` : ''}</div>`;
  }

  const PAGE = {
    ask: () => askPage({ data, overview, profile, memory, changes, open, who: auth.email || auth.name, canChange, noPlan: noPlan(), reconnect }),
    wait: () => linked({
      title: late ? 'Loop still waits' : `Connecting ${who()}`,
      il: 'loading',
      body: late ? h`<p>Did you say yes in ${who()}?</p><div class="ct">${btn('Open it again', { act: 'open-again' })}${btn('Get help', { act: 'help', kind: 'g' })}</div>${help ? helpBox() : ''}` : h`<p role="status">Loop waits for ${who()}.</p>`,
    }),
    done: () => (noPlan() ? card(state({
      lead: tile('zap', 'hg wb'),
      title: noPlan(),
      text: 'Your agents wait. Nothing is lost.',
      action: btn('Choose a plan', { href: '/#settings/plan', size: 'sm' }),
    })) : linked({
      title: `${Who()} is connected`,
      il: 'done',
      body: h`${sayThis(`Go back to ${who()} and say this:`, 'What can you do with Loop?')}<div class="ct">${btn('Go to Home', { href: '/', size: 'lg' })}</div>`,
    })),
    failed: () => card(state({ lead: faceOf(), title: `${Who()} is not connected`, text: problem || `Connect it again in ${named() || 'your agent'}.`, action: goHome })),
    ended: () => card(state({ lead: faceOf(), title: `${Who()} does not wait now`, text: lateNo ? 'The request closed before Loop got your answer.' : `Connect it again in ${named() || 'your agent'}.`, action: goHome })),
    // The person left a request that this page cannot answer (it is for another Loop): nobody said no.
    left: () => card(state({ lead: faceOf(), title: 'You gave no answer', text: `${Who()} is not connected. Its request ends by itself.`, action: h`${btn('Go back', { act: 'load', size: 'sm' })}${btn('Go to Home', { href: '/', kind: 'g', size: 'sm' })}` })),
    no: () => card(state({ lead: faceOf(), title: 'You said no', text: `${Who()} cannot use your Loop.`, action: goHome })),
    down: () => card(state({
      lead: tile('alert', 'hg nb'),
      title: 'Loop does not answer',
      text: 'The problem is in Loop. You did nothing wrong.',
      action: btn('Try again', { act: 'load', size: 'sm' }),
    })),
    account: () => card(state({
      lead: personFace(auth, 'hg'),
      title: 'This is another account',
      text: `${auth.email || auth.name ? `You are ${auth.email || auth.name}. ` : ''}${Who()} wants a different Loop.`,
      action: canChange ? btn('Change the account', { act: 'account', size: 'sm' }) : goHome,
    })),
    other: () => card(state({
      lead: faceOf(),
      title: 'This is another Loop',
      text: data.workspace === 'local' ? `${Who()} wants your Loop on the web. You are in the Loop on ${thisComputer}.` : `${Who()} wants your own Loop.`,
      action: h`${btn('Go to that one', { act: 'switch', size: 'sm' })}${btn('Close', { act: 'leave', kind: 'g', size: 'sm' })}`,
    })),
    password: () => card(h`<form class="in gi-pw" novalidate>${state({ lead: tile('lock', 'hg'), title: 'Type your password', text: `${Who()} wants the Loop on ${thisComputer}.` })}${field({ name: 'password', type: 'password', placeholder: 'Your password', auto: 'current-password', required: true })}<p class="er" role="alert" data-keep></p>${btn('Open it', { type: 'submit', size: 'lg fw' })}${btn('Close', { act: 'leave', kind: 'g', size: 'fw' })}</form>`),
  };
  const TITLE = { wait: 'Connecting', done: 'Connected', failed: 'Not connected', ended: 'Not connected', no: 'Not connected', left: 'Not connected' };

  function draw() {
    paint(view, PAGE[step]());
    setInfinity(view, { wait: 'loading', done: 'done' }[step] || 'idle');
    startInfinity(view);
  }
  function show(next) {
    if (next !== 'ask') clearTimeout(ends);
    if (next !== 'ended') lateNo = false;
    step = next;
    shownAt = Date.now();
    document.title = `${TITLE[next] || 'Connect an agent'} · Loop`;
    if (!['wait', 'done'].includes(next)) view.replaceChildren();
    draw();
    (view.querySelector('form input') || view.querySelector('.sh-h'))?.focus({ preventScroll: true });
  }

  acts(view, {
    yes,
    no,
    leave: () => show('left'), // no answer goes to Loop: a no from here does not get to the Loop of the request
    load: (hit) => busy(hit, load),
    open: () => { open = !open; draw(); },
    profile: (hit) => { profile = hit.dataset.value; changes = null; open = false; draw(); },
    memory: () => { memory = !memory; draw(); },
    reconnect: (hit) => { reconnect = hit.dataset.value; startFrom(); draw(); },
    changes: () => {
      const was = mayChange(current(), profile, named());
      changes = (changes ?? was) === was ? !was : null;
      draw();
    },
    account: (hit) => busy(hit, () => ctx.signOut()),
    switch: (hit) => busy(hit, () => post('switch-workspace')).then(load, (err) => (err?.status === 404 ? show('ended') : toast(err.message, { kind: 'err' }))),
    'open-again': () => { stopOpening(); location.assign(sent); },
    help: () => { help = !help; draw(); },
    copy: (hit) => copy(hit.dataset.text),
  });
  view.addEventListener('submit', (e) => {
    e.preventDefault();
    const { password } = e.target.elements;
    const er = view.querySelector('form .er');
    if (!password.value) { password.focus(); return; }
    er.textContent = '';
    busy(e.target.querySelector('[type=submit]'), async () => {
      try { await api('/api/auth/claim-local', { method: 'POST', body: JSON.stringify({ password: password.value }) }); } catch (err) {
        er.textContent = /password/i.test(err?.message || '') ? 'This is not your password.' : err?.message || 'That did not work. Try again.';
        password.select();
        return;
      }
      load();
    });
  });
  window.addEventListener('pageshow', (e) => { if (e.persisted) location.reload(); });

  await load();
}
