// Add an agent (#agents/add, ?profile=<id> for an agent of that profile): choose it. Then (#agents/add/<kind>) Loop waits
// for its first call, and says that it works.
import { PRIVATE, acts, agentPicture, askField, btn, busy, command, face, h, icon, kv, list, lk, paint, row, sec, sheet, tile, toggle } from './kit.js';
import { GENERAL, computersOf, memoryOn, profileName, profilesOf } from './facts.js';
import { KINDS, addressOf, connectCommand, kindFace, kindOf, kindsFor, promptFor, wayOf } from './agents-kinds.js';
import { FIRST_WORDS, memoryPatch, memoryWords, nameLine, profilePick } from './agents-one.js';
import { putIn, spotOf, waitPanel } from './agents-wait.js';
import { withPin } from './pin.js';
import { safeSignInUrl } from './signin.js';
import { frame } from './shell.js';

const AGENTS = '/api/agents';
const FIRST = 12; // so many other agents show first

/** Opens the link of a program on this computer ("cursor://…"). Only in a click. */
function launch(link) {
  const a = document.createElement('a');
  a.href = link;
  a.click();
}

export default async function addAgent(root, ui, route, { asAdd }) {
  const overview = await ui.load('/api/overview'); // the address of Loop, the profiles and the computers
  let q = '';
  let every = false; // all agents that Loop knows
  let near = []; // the agents that one click connects: [{ at: a computer or 'here', title, agents (null = Loop looks) }]
  let texts = false; // Loop can text
  let job = null; // the agent that the person adds, or null: the list
  let into = GENERAL; // the profile that it gets
  let timer = 0;
  let onScreen = false;
  const fail = (err) => ui.toast(err.message, { kind: 'err' });

  /* ---------- the list ---------- */

  function loadNear() {
    const place = (a) => KINDS.findIndex((k) => k.id === a.id) + 1 || 99; // the ones that most people have first
    const put = (at, title, url, want) => {
      const spot = { at, title, agents: null };
      near.push(spot);
      ui.load(url, (got) => { spot.agents = (got.agents || []).filter(want).sort((a, b) => place(a) - place(b)); draw(); }).catch(() => { spot.agents = []; draw(); });
    };
    if (Array.isArray(overview.connectDevices)) {
      for (const d of computersOf(overview)) if (d.online) put(d.id, `On ${d.name}`, `/api/connect/devices/${encodeURIComponent(d.id)}/agents`, (a) => !a.connected || a.elsewhere);
    } else if (ui.onThisMac()) put('here', /Mac/.test(navigator.platform) ? 'On This Mac' : 'On this computer', '/api/agents/installable', (a) => a.installed && !a.connected);
    ui.load('/api/sms-agent', (got) => { texts = got.enabled === true; draw(); }).catch(() => {});
  }

  const fits = (name) => !q || ` ${name.toLowerCase()}`.includes(q.length < 3 ? ` ${q}` : q);
  const nearTile = (spot, a) => h`<button type="button" class="TL hz" data-act="connect" data-at="${spot.at}" data-id="${a.id}" data-key="near:${spot.at}:${a.id}">${face(kindFace(a), 'mb')}<span class="T"><b>${a.name}</b></span><span class="B sm">Connect</span></button>`;
  const kindTile = (k) => h`<a class="TL hz" href="#agents/add/${k.id}" data-act="kind" data-id="${k.id}" data-key="kind:${k.id}">${face(kindFace(k))}<span class="T"><b>${k.name}</b></span></a>`;
  const loadingTile = h`<div class="TL hz ag-none" aria-hidden="true"><i class="SK sk-i"></i><div class="T"><div class="SK sk-1"></div></div></div>`;

  function drawList() {
    const here = near.map((spot) => ({ ...spot, agents: spot.agents && spot.agents.filter((a) => fits(a.name)) })).filter((spot) => (spot.agents ? spot.agents.length : !q));
    const taken = here.flatMap((spot) => (spot.agents || []).map((a) => a.id));
    const others = kindsFor(overview.endpoint).filter((k) => fits(k.name) && !taken.includes(k.id));
    const shown = q || every || others.length <= FIRST ? others : others.slice(0, FIRST - 1);
    const none = q && !others.length && !here.length;
    paint(root, sheet({
      title: 'Add an agent',
      body: h`${askField({ placeholder: 'Find an agent' })}
${here.map((spot) => h`<section class="ag-sec" data-key="near:${spot.at}">${sec(spot.title, { note: 'One click connects' })}<div class="GR c3 m1">${spot.agents ? spot.agents.map((a) => nearTile(spot, a)) : [loadingTile, loadingTile, loadingTile]}</div></section>`)}
${others.length || none ? h`<section class="ag-sec" data-key="others">${sec(here.length || q ? 'Other agents' : 'Agents')}<div class="GR c4 ag-kinds">${shown.map(kindTile)}${shown.length < others.length ? h`<button type="button" class="TL hz" data-act="every" data-key="every">${icon('more')}<span class="T li"><b>${others.length - shown.length} more</b></span></button>` : ''}${none ? h`<a class="TL hz ds" href="#agents/add/other?name=${encodeURIComponent(input().value.trim())}" data-key="any">${icon('plus')}<span class="T li"><b>Add “${input().value.trim()}”</b></span></a>` : ''}</div></section>` : ''}
${q ? '' : h`<section class="ag-sec" data-key="ways">${sec('Another way')}${list([
        texts ? row({ lead: tile('phone'), title: 'Text your agents', sub: 'Loop gives you a phone number', href: '#agents/text', chev: true, data: { key: 'text' } }) : '',
        Array.isArray(overview.connectDevices) ? row({ lead: tile('mac'), title: 'On another computer', sub: 'Pair a computer so its local apps and agents can connect', href: '#agents/add-computer', chev: true, data: { key: 'computer' } }) : '',
        row({ lead: tile('link'), title: 'Any other agent', sub: 'It needs an address, and sometimes a key', href: '#agents/add/other', chev: true, data: { key: 'other' } }),
      ])}</section>`}`,
    }));
  }

  /* ---------- one agent ---------- */

  function start(id, { name = '', agentId = '', known = null, yes = null, opened = false } = {}) {
    const kind = kindOf(id) || { id, name: name || 'the agent', kind: id === 'other' ? 'other' : id };
    job = {
      id,
      kind: kind.kind,
      name: id === 'other' ? name : kind.name,
      profile: into,
      state: 'wait', // wait · joined (it is in Loop, and did nothing yet) · ready
      agentId, // the agent in Loop, when it is clear which one it is
      agent: null,
      known, // the agents that were here before: id → { mark, seen }
      yes, // the page where the person says yes: { url, code }
      opened, // its program is open
      until: Date.now() + 10 * 60000, // Loop asks for it so long; later only a live change does
      made: null, // the agent that Loop made for a link or a key
      token: '',
      open: false, // the key can be read
      box: null, // a command or a link for another computer: { text, hint }
      panel: waitPanel({ logo: agentPicture(kindFace(kind)), name: kind.name }),
    };
  }

  function waitBody() {
    const way = wayOf(job.id, { endpoint: overview.endpoint, profile: job.profile });
    const say = (text) => h`<p class="ag-tell big" role="status">${text}</p>`;
    const cancel = btn('Cancel', { href: '#agents/add', kind: 'g' });
    const box = job.box ? h`<div class="ag-box ${PRIVATE}">${command(job.box.text)}<p class="Q c">${job.box.hint}</p></div>` : '';
    if (job.yes) return h`${say('Say yes on the page of your Loop. Loop waits here.')}${job.yes.code ? h`<p class="Q c">The code there is ${job.yes.code}.</p>` : ''}<div class="ct">${btn('Open the page', { href: job.yes.url, kind: 'o' })}${cancel}</div>`;
    if (job.state === 'joined') return h`${say(`Loop is in ${job.name} now. Start it again. Loop waits here.`)}<div class="ct">${btn('Done', { href: '#agents', kind: 'o' })}</div>`;
    if (way.way === 'open') return h`${say(job.opened ? `${job.name} is open. Say yes there. Loop waits here.` : `Open ${job.name} and say yes there. Loop waits here.`)}<div class="ct">${btn(job.opened ? 'Open it again' : `Open ${job.name}`, { act: 'launch', kind: 'o' })}${cancel}</div>${box}`;
    return h`${say(way.way === 'steps' ? way.text : `Run this where ${job.name} is. Loop waits here.`)}<div class="ag-box ${PRIVATE}">${command(way.box)}</div><div class="ct">${way.link ? btn(`Open ${job.name}`, { href: way.link, kind: 'o' }) : way.prompt ? btn('Copy a prompt for it', { act: 'copy', kind: 'o', data: { text: way.prompt } }) : ''}${cancel}</div>${box}`;
  }
  const pick = (id, say) => profilePick(id, overview, { say });
  const waitFoot = () => h`<div class="PF"><span>It can use</span>${pick(job.profile)}${job.state === 'joined' || job.yes ? '' : h`<span class="ag-far z"><span>Is it on another computer?</span>${wayOf(job.id, { endpoint: overview.endpoint, profile: job.profile }).way === 'open' ? lk('Copy a command', 'command') : ''}${lk('Send a link', 'link')}</span>`}</div>`;

  function drawWait() {
    paint(root, sheet({ title: `Connect ${job.name}`, body: spotOf(job.id) }));
    putIn(root, job.panel);
    job.panel.draw({ state: 'loading', body: waitBody(), foot: waitFoot() });
  }

  function drawReady() {
    const a = job.agent;
    paint(root, sheet({ title: `${a.name} is ready`, body: spotOf(job.id) }));
    putIn(root, job.panel);
    job.panel.draw({
      state: 'done',
      body: h`<div class="L ag-try"><div class="R st"><div class="T wr"><s>Try it. Say this to ${a.name}:</s><b>${FIRST_WORDS}</b></div>${btn('Copy', { act: 'copy', kind: 'o', size: 'sm', data: { text: FIRST_WORDS } })}</div></div>${nameLine(a.name, { first: true })}${kv('Profile', pick(a.profile, (name, id) => (id === GENERAL ? 'General, every app' : name)))}${kv('Memory', h`<b>${memoryWords(a)}</b>${toggle(memoryOn(a), 'memory', { label: 'Memory' })}`)}<div class="ct">${btn('Done', { href: '#agents' })}${btn('Add another agent', { href: '#agents/add', kind: 'g' })}</div>`,
    });
  }

  function drawOther() {
    const address = addressOf(overview.endpoint, job.profile);
    const key = job.open ? job.token : `loop_••••••••••••${job.token.slice(-4)}`;
    const step = (n, title, body) => h`<div class="ag-step"><i class="F p" aria-hidden="true">${n}</i><b>${title}</b><div>${body}</div></div>`;
    paint(root, sheet({
      title: job.name ? `Connect ${job.name}` : 'Any other agent',
      body: h`<div class="P ag-wait"><div class="ag-steps">${step(1, 'Give it this address', h`<div class="${PRIVATE}">${command(address)}</div>`)}${step(2, 'If it asks for a key, use this one', h`<div class="CM ${PRIVATE}"><code class="mo">${key}</code>${btn('Copy', { act: 'key', size: 'sm' })}</div><p class="Q">You see this key only now. It works for this one agent.</p>`)}${step(3, 'Or let the agent do it', h`<p>Paste a prompt to it. ${lk('Copy the prompt', 'copy', { data: { text: promptFor(overview.endpoint, job.profile) } })}</p>`)}</div><div class="PF"><span class="fx"><i class="D w"></i>Loop waits for its first message</span><span class="ag-far z">It can use${pick(job.profile)}</span></div></div>`,
    }));
  }

  /* ---------- the wait ---------- */

  async function check() {
    clearTimeout(timer);
    const mine = job;
    if (!mine || mine.state === 'ready' || !ui.isCurrent()) return;
    if (!document.hidden) {
      const got = await ui.fresh(AGENTS).catch(() => null);
      if (job !== mine || !ui.isCurrent()) return;
      if (got) look(mine, got.agents || []);
    }
    if (mine.state !== 'ready' && Date.now() < mine.until) timer = setTimeout(check, 4000);
  }
  const marks = (agents) => new Map(agents.map((a) => [a.id, { mark: `${a.tokenHint} ${a.oauthClientId}`, seen: a.lastSeenAt }]));
  function look(mine, agents) {
    if (!mine.known) { mine.known = marks(agents); return; }
    const its = (a) => a.kind === mine.kind;
    const came = (a) => {
      if (mine.agentId) return a.id === mine.agentId;
      const was = mine.known.get(a.id);
      if (!was) return !a.parentAgentId && Boolean(a.hasToken || a.oauthClientId || a.lastSeenAt); // a new one
      return its(a) && was.mark !== `${a.tokenHint} ${a.oauthClientId}`; // it signed in again
    };
    const all = agents.filter(came);
    const a = all.find(its) || all.find((x) => x.kind === 'other' || mine.id === 'other'); // some programs do not say what they are
    if (!a) return;
    const state = a.lastSeenAt && a.lastSeenAt !== mine.known.get(a.id)?.seen ? 'ready' : 'joined';
    if (state === mine.state) return;
    Object.assign(mine, { state, agent: a, agentId: a.id });
    if (state === 'ready') {
      if (mine.id === 'other') mine.panel = waitPanel({ logo: agentPicture(a), name: a.name }); // now Loop knows what it is
      ui.back(null);
      window.scrollTo(0, 0);
    }
    draw();
  }

  /** The person's other Loop (on the internet) asks for a yes first. */
  async function waitForYes(mine, id, seconds) {
    await new Promise((go) => { setTimeout(go, Math.max(2, seconds || 5) * 1000); });
    if (job !== mine || !ui.isCurrent()) return;
    const got = await ui.send('POST', `/api/local/connect/agent-requests/${encodeURIComponent(id)}`, {}).catch((err) => { fail(err); return { ended: true }; });
    if (job !== mine || !ui.isCurrent()) return;
    if (got.pending) { waitForYes(mine, id, seconds); return; }
    const done = got.results?.[0];
    if (!done?.ok) { if (done?.error) ui.toast(done.error, { kind: 'err' }); ui.go('#agents/add'); return; }
    Object.assign(mine, { yes: null, state: 'joined', agentId: done.agentId || '' });
    if (into !== GENERAL && done.agentId) ui.send('PATCH', `${AGENTS}/${encodeURIComponent(done.agentId)}`, { profile: into }).catch(fail);
    draw();
  }

  /** One click: Loop writes itself into the settings of an agent. */
  async function install(spot, a) {
    const known = marks((await ui.fresh(AGENTS)).agents || []);
    const got = await (spot.at === 'here' ? ui.send('POST', '/api/agents/install', { targets: [a.id] }) : ui.send('POST', `/api/connect/devices/${encodeURIComponent(spot.at)}/agents`, { agents: [a.id] }))
      .catch((err) => { if (err.data?.results?.[0]?.error) throw new Error(err.data.results[0].error); throw err; });
    if (got.requestId) {
      start(a.id, { known, yes: { url: safeSignInUrl(got.verificationUrl), code: got.userCode || '' } });
      waitForYes(job, got.requestId, got.interval);
    } else {
      const done = got.results?.[0];
      if (!done?.ok) throw new Error(done?.error || `Loop could not connect ${a.name}.`);
      start(a.id, { known, agentId: done.agentId || '' });
      job.state = 'joined';
      if (into !== GENERAL && done.agentId) ui.send('PATCH', `${AGENTS}/${encodeURIComponent(done.agentId)}`, { profile: into }).catch(fail);
    }
    ui.go(`#agents/add/${encodeURIComponent(a.id)}`);
  }

  /** The agent in Loop that a link or a key is for. Loop makes it only when the person wants one. */
  async function made(key) {
    if (!job.made) {
      const got = await ui.send('POST', AGENTS, { name: job.name || 'New agent', kind: job.kind, profile: job.profile, ...(key ? {} : { key: false }) });
      job.made = got.agent;
      job.token = got.token || '';
    }
    return job.made;
  }

  async function saveReady(patch) {
    const mine = job;
    const was = mine.agent;
    mine.agent = { ...was, ...patch };
    draw();
    try {
      const done = await withPin(mine.panel.el, ui, (pin) => ui.send('PATCH', `${AGENTS}/${encodeURIComponent(was.id)}`, pin ? { ...patch, password: pin } : patch));
      mine.agent = done?.value?.agent ? { ...mine.agent, ...done.value.agent } : was;
    } catch (err) { mine.agent = was; fail(err); }
    if (job === mine) draw();
  }

  /* ---------- the page ---------- */

  const input = () => root.querySelector('[data-ask]');
  function find(text) {
    q = text.trim().toLowerCase();
    if (!q) input().value = '';
    draw();
  }

  function draw() {
    if (!job) drawList();
    else if (job.state === 'ready') drawReady();
    else if (job.id === 'other') drawOther();
    else drawWait();
    if (onScreen) light();
  }
  /** The + of the menu is lit while the person adds. The last page is one of the agents. */
  function light() {
    if (job?.state === 'ready') frame({ nav: 'agents' });
    else asAdd();
    job?.panel.start();
  }
  function enter({ path: [, id = ''], params }) {
    clearTimeout(timer);
    if (id && id !== 'other' && id !== job?.id && !kindOf(id)) { // an agent that is in Loop already, or an old link
      location.replace((overview.agentKeys || []).some((a) => a.id === id) ? `#agents/${encodeURIComponent(id)}` : '#agents/add');
      id = '';
    }
    if (params.has('profile')) into = profilesOf(overview).some((p) => p.id === params.get('profile')) ? params.get('profile') : GENERAL;
    if (!id) job = null;
    else if (job?.id !== id || job.state === 'ready') start(id, { name: id === 'other' ? (params.get('name') || '').trim().slice(0, 60) : id });
    if (!job) ui.back(into === GENERAL ? 'Agents' : profileName(into, overview), into === GENERAL ? '#agents' : `#profiles/${encodeURIComponent(into)}`);
    else if (id === 'other') ui.back('Add an agent', '#agents/add');
    else ui.back(null);
    ui.title(!job ? 'Add an agent' : job.name ? `Connect ${job.name}` : 'Any other agent');
    draw();
    check();
  }

  acts(root, {
    every: () => { every = true; draw(); },
    'ask-clear': () => { find(''); input().focus(); },
    kind: (hit) => { // a link that opens the program must be in the click
      const way = wayOf(hit.dataset.id, { endpoint: overview.endpoint, profile: into });
      if (way.way === 'open') { start(hit.dataset.id, { opened: true }); launch(way.link); }
      ui.go(hit.getAttribute('href'));
    },
    connect: (hit) => {
      const spot = near.find((n) => n.at === hit.dataset.at);
      const a = spot.agents.find((x) => x.id === hit.dataset.id);
      busy(hit.querySelector('.B'), () => install(spot, a)).catch(fail);
    },
    launch: () => { launch(wayOf(job.id, { endpoint: overview.endpoint, profile: job.profile }).link); job.opened = true; draw(); },
    copy: (hit) => ui.copy(hit.dataset.text),
    command: () => {
      job.box = { text: connectCommand(overview.endpoint, job.id, job.profile), hint: 'Run it on the other computer. Say yes in the browser there.' };
      draw();
      ui.copy(job.box.text, 'Copied. Run it on the other computer.');
    },
    link: (hit) => busy(hit, async () => {
      const mine = job;
      const agent = await made(false);
      const got = await ui.send('POST', `${AGENTS}/${encodeURIComponent(agent.id)}/link`, {});
      if (job !== mine) return;
      job.box = { text: got.url, hint: got.thisComputerOnly ? 'Open it on this computer. It works one time, for 24 hours.' : 'Open it on the other computer. It works one time, for 24 hours.' };
      draw();
      ui.copy(got.url, 'Copied. Send it to the other computer.');
    }).catch(fail),
    key: (hit) => busy(hit, async () => {
      const mine = job;
      await made(true);
      if (job !== mine) return;
      job.open = !await ui.copy(job.token);
      draw();
    }).catch(fail),
    memory: () => saveReady(memoryPatch(job.agent, !memoryOn(job.agent))),
  });
  root.addEventListener('input', (e) => { if (e.target.matches('[data-ask]')) find(e.target.value); });
  root.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target.matches('[name=name]')) e.target.blur();
    if (!e.target.matches('[data-ask]')) return;
    if (e.key === 'Enter' && q) root.querySelector('.ag-sec .TL')?.click();
    if (e.key === 'Escape' && input().value) { e.preventDefault(); find(''); }
  });
  root.addEventListener('change', async ({ target }) => {
    if (target.matches('[name=name]')) {
      const name = target.value.trim();
      if (name && name !== job.agent.name) saveReady({ name }); else target.value = job.agent.name;
    } else if (target.matches('[data-pick=profile]')) {
      const profile = target.value;
      if (job.state === 'ready') { saveReady({ profile }); return; }
      job.profile = profile;
      job.box = null;
      draw();
      const id = job.agentId || job.made?.id;
      if (id) ui.send('PATCH', `${AGENTS}/${encodeURIComponent(id)}`, { profile }).catch(fail);
    }
  });

  loadNear();
  enter(route);
  return {
    shown() { onScreen = true; light(); },
    route(next) {
      if (next.sub !== 'add') return false;
      enter(next);
      window.scrollTo(0, 0);
      root.querySelector('.sh-h')?.focus({ preventScroll: true });
      return true;
    },
    refresh(kinds) { if (job && (kinds.has('agents') || kinds.has('activity') || kinds.has('all'))) check(); },
    destroy() { clearTimeout(timer); },
  };
}
