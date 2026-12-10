// The computers of this Loop: their rows on the page of the agents, what opens under one, and "Add a computer".
import { PRIVATE, acts, btn, busy, command, confirmIn, day, el, faces, field, h, icon, kv, lk, logo, names, need, note, paint, plural, row, segment, sheet, tile, toggle } from './kit.js';
import { appsOf, appsOn, computerOf, computersOf } from './facts.js';
import { nameLine } from './agents-one.js';
import { putIn, spotOf, waitPanel } from './agents-wait.js';

const url = (id, more = '') => `/api/connect/devices/${encodeURIComponent(id)}${more}`;
const WAYS = [['loop_relay', 'The usual way'], ['tailscale', 'Tailscale'], ['cloudflare_tunnel', 'Cloudflare']];
const wayName = (mode) => (WAYS.find(([v]) => v === mode) || WAYS[0])[1];
const isPrivate = (mode) => mode === 'tailscale' || mode === 'cloudflare_tunnel';
export const HERE = /Mac/.test(navigator.platform) ? 'This Mac' : 'This computer';
const computerIcon = (name) => (/\b(mini|studio|imac|server|desktop|tower|pc|linux)\b/i.test(name) ? 'mon' : 'mac');
const agentsOn = (overview, id) => (overview?.agentKeys || []).filter((a) => computerOf(a) === id);
/** The agents on a computer: the ones that came through it or say its name, and the ones that it says are in this Loop (`scan`). */
function agentsAt(overview, id, scan = []) {
  const { name } = computersOf(overview).find((d) => d.id === id) || {};
  const known = (overview?.agentKeys || []).filter((a) => computerOf(a) === id || (a.computer && a.computer === name));
  const more = scan.filter((a) => a.connected && !a.elsewhere && !known.some((k) => k.name === a.name || k.oauthClientId === `paired:${id}:${a.id}`));
  return [...known, ...more.map((a) => ({ name: a.name, kind: a.id }))];
}
/** The ids of its apps that can run on Loop too, for the copy. */
const canCopy = (account) => (account.computerAccount ? account.computerAccount.canCopy && !account.computerAccount.copyOnLoop : account.canCopyToLoop);

function offWords(dev) {
  const min = Math.floor((Date.now() - Date.parse(dev.lastSeenAt || '')) / 60000);
  if (!(min >= 0)) return 'Off';
  if (min < 60) return `Off for ${plural(Math.max(1, min), 'minute')}`;
  if (min < 2880) return `Off for ${plural(Math.floor(min / 60), 'hour')}`;
  return min < 14 * 1440 ? `Off for ${plural(Math.floor(min / 1440), 'day')}` : `Off since ${day(dev.lastSeenAt)}`;
}
const has = (agents, apps) => [agents && plural(agents, 'agent'), apps && plural(apps, 'app')].filter(Boolean);

/** A row of the list of computers. */
export function computerRow(my, dev) {
  return row({
    lead: tile(computerIcon(dev.name)),
    title: dev.name,
    sub: has(agentsAt(my.overview, dev.id, my.ui.peek(url(dev.id, '/agents'))?.agents).length, appsOn(dev.id, my.apps).length).join(', ') || 'No apps yet',
    end: dev.online ? h`<span class="E k"><i class="D"></i>On</span>` : note(offWords(dev)),
    act: 'computer',
    data: { id: dev.id, key: `computer:${dev.id}` },
    chev: true,
    expanded: false,
  });
}

/** What opens under the row of a computer → { el, draw(), refresh() } */
export function computerPanel(my, id) {
  const { ui } = my;
  const box = el(h`<div class="OP ag-c"></div>`);
  let scan = null; // the agents that are installed on it
  let found = []; // the apps that its agents have and Loop does not: [{ name, agent }]
  // How Loop reaches it, while the person changes it: { mode, address, only, bad, saving }. It is the draft of the
  // person: it stays open, with what they chose and typed, until Loop saved it (saveWay). `bad` is the line under it.
  let way = null;
  let later = false; // "Not now": its agents stay in the other Loop
  let saving = {};
  const computer = () => {
    const dev = computersOf(my.overview).find((d) => d.id === id);
    return dev ? { ...dev, ...saving } : null;
  };
  const fail = (err) => ui.toast(err.message, { kind: 'err' });

  function load() {
    if (!computer()?.online) return;
    ui.load(url(id, '/agents'), (got) => {
      scan = got.agents || [];
      draw();
      setTimeout(() => { if (ui.isCurrent()) my.draw(); }); // its row says how many there are
    }).catch(() => {});
    ui.load(url(id, '/import'), (got) => { found = (got.sources || []).flatMap((s) => (s.servers || []).filter((x) => x.status === 'new').map((x) => ({ name: x.name, agent: x.agent || s.label }))); draw(); }).catch(() => {});
  }

  function agentRows(dev) {
    const all = agentsAt(my.overview, id, scan || []);
    const other = later ? [] : (scan || []).filter((a) => a.elsewhere);
    const loose = (scan || []).filter((a) => !a.connected && !a.elsewhere);
    return [
      ...(all.length ? [kv('Agents on it', faces(all, 6))] : []),
      ...(other.length ? [h`<div class="KV ag-two"><div class="T wr"><b>${other.length === 1 ? `${other[0].name} uses` : `${plural(other.length, 'agent')} use`} the Loop on ${dev.name}</b><s>Move ${other.length === 1 ? 'it' : 'them'}, and ${other.length === 1 ? 'it gets' : 'they get'} all your apps.</s></div><span class="BS">${btn('Not now', { act: 'later', kind: 'g', size: 'sm' })}${btn(other.length === 1 ? 'Move it' : 'Move them', { act: 'join', size: 'sm', data: { ids: other.map((a) => a.id).join(' ') } })}</span></div>`] : []),
      ...(loose.length ? [kv(`${names(loose.map((a) => a.name))} ${loose.length === 1 ? 'is' : 'are'} on it too`, lk(loose.length === 1 ? 'Connect it' : 'Connect them', 'join', { data: { ids: loose.map((a) => a.id).join(' ') } }))] : []),
    ];
  }

  function appRows() {
    const apps = appsOn(id, my.apps).filter((app) => app.accounts.some((a) => a.computerAccount?.deviceId === id && !a.twin));
    const copies = apps.flatMap((app) => app.accounts).filter((a) => a.computerAccount?.deviceId === id && canCopy(a));
    const who = [...new Set(found.map((f) => f.agent).filter(Boolean))];
    return [
      ...(apps.length ? [kv('Apps that stop when it is off', h`<span class="ag-logos" title="${apps.map((a) => a.name).join(', ')}">${apps.slice(0, 5).map((app) => logo(app, 'ti'))}${apps.length > 5 ? h`<span class="Q">${apps.length - 5} more</span>` : ''}</span>${copies.length ? lk(copies.length === 1 ? 'Copy it to Loop' : 'Copy them to Loop', 'copy') : ''}`)] : []),
      ...(found.length ? [kv(`${who.length ? names(who) : 'Its agents'} ${who.length === 1 ? 'has' : 'have'} ${plural(found.length, 'more app', 'more apps')}`, h`<a class="lk" href="#add/found?device=${encodeURIComponent(id)}">${found.length === 1 ? 'Add it' : 'Add them'}</a>`)] : []),
    ];
  }

  function wayRows(dev) {
    const mode = way?.mode || dev.transportMode;
    return h`<div class="KV ag-kv"><button type="button" class="hit" data-act="way" aria-expanded="${String(Boolean(way))}" aria-label="How Loop reaches it, ${wayName(dev.transportMode)}"></button><s>How Loop reaches it</s><b>${wayName(dev.transportMode)}</b>${icon('down')}</div>${way
      ? h`<div class="ag-in"><p>The usual way is good for most people.</p><div class="mt">${segment(WAYS, mode, 'way-to', { label: 'How Loop reaches it' })}</div>${isPrivate(mode)
        ? h`${field({ label: `Its address on ${wayName(mode)}`, name: 'address', value: way.address ?? (mode === dev.transportMode ? dev.tunnelEndpoint || '' : ''), placeholder: 'https://', mono: true, mode: 'url', error: way.bad || '' })}<div class="KV nb"><s>Only this way</s>${toggle(way.only ?? (mode === dev.transportMode && dev.requirePrivateTunnel), 'way-only', { label: 'Only this way', disabled: Boolean(way.saving) })}</div><span class="BS mt">${btn('Save', { act: 'way-save', kind: 'o', size: 'sm', disabled: Boolean(way.saving) })}</span>`
        : way.bad ? h`<p class="er mt" role="alert">${way.bad}</p>` : ''}</div>` : ''}`;
  }

  function draw() {
    const dev = computer();
    if (!dev) return;
    const rows = [
      ...agentRows(dev),
      ...appRows(),
      ...(dev.removedAccounts || []).map((a) => kv(`You removed ${a.name}`, lk('Bring it back', 'bring', { data: { id: a.id, name: a.name } }))),
      kv('Your other computers can use its apps', toggle(dev.shareAccounts !== false, 'share', { label: 'Your other computers can use its apps' })),
      kv('New apps run here first', toggle(dev.isDefault, 'first', { label: 'New apps run here first' })),
      wayRows(dev),
      nameLine(dev.name, { max: 40 }),
      kv(lk('Remove this computer', 'remove', { kind: 'rd' }), ''),
    ];
    paint(box, h`${!dev.online && isPrivate(dev.transportMode) ? need({ lead: icon('alert'), title: `Loop cannot reach ${dev.name}`, sub: `${wayName(dev.transportMode)} or the computer is off.`, end: h`<span class="BS">${btn('Use the usual way', { act: 'usual', kind: 'g', size: 'sm' })}${btn('Try again', { act: 'again', size: 'sm' })}</span>` }) : ''}${rows}`);
    drawn();
  }
  /** After each paint: while Loop saves the way, its choices and its address do not change. */
  function drawn() {
    const frozen = Boolean(way?.saving);
    for (const choice of box.querySelectorAll('[data-act=way-to]')) choice.disabled = frozen;
    const address = box.querySelector('[name=address]');
    if (address) address.readOnly = frozen;
  }

  async function save(patch, call) {
    saving = { ...saving, ...patch };
    draw();
    try { await call(); await my.reload(); } catch (err) { fail(err); }
    saving = {};
    my.draw();
  }
  const patchIt = (patch) => save(patch, () => ui.send('PATCH', url(id), patch));
  /**
   * Saves how Loop reaches it, from the draft. The draft stays open as the person made it (the way, the address,
   * "Only this way") until Loop saved it. When Loop says no, or the request did not get to Loop, the reason shows
   * under the draft and the person can change it or save again: nothing that they typed goes away.
   */
  async function saveWay(body) {
    const draft = way;
    draft.bad = '';
    draft.saving = true;
    draw();
    try {
      await ui.send('PATCH', url(id, '/network'), body);
    } catch (err) {
      draft.saving = false;
      draft.bad = err?.status ? err.message : 'Loop did not save it. Try again.';
      if (way !== draft) { fail(err); return; }
      draw();
      box.querySelector('[name=address]')?.focus();
      return;
    }
    if (way === draft) way = null; // saved: the draft closes with the next paint, which has what Loop saved
    try { await my.reload(); } catch (err) { fail(err); }
    my.draw();
  }
  const network = (body) => save({ transportMode: body.transportMode, tunnelEndpoint: body.tunnelEndpoint || null, requirePrivateTunnel: body.requirePrivateTunnel === true }, () => ui.send('PATCH', url(id, '/network'), body));

  acts(box, {
    share: () => patchIt({ shareAccounts: computer().shareAccounts === false }),
    first: () => { const on = !computer().isDefault; save({ isDefault: on }, () => ui.send('PATCH', '/api/connect/devices/default', { deviceId: on ? id : null })); },
    later: () => { later = true; draw(); },
    way: () => { if (way?.saving) return; way = way ? null : {}; draw(); },
    'way-to': (hit) => {
      if (way?.saving) return;
      const mode = hit.dataset.value;
      // An address that the person typed stays when they look at another way.
      way = { mode, ...(way?.address !== undefined ? { address: way.address } : {}) };
      if (isPrivate(mode)) { draw(); box.querySelector('[name=address]')?.focus(); return; }
      if (computer().transportMode === mode) { way = null; draw(); return; }
      saveWay({ transportMode: mode });
    },
    'way-only': () => { if (way.saving) return; const dev = computer(); const mode = way.mode || dev.transportMode; way.only = !(way.only ?? (mode === dev.transportMode && dev.requirePrivateTunnel)); draw(); },
    'way-save': (hit) => {
      if (way.saving) return;
      const input = box.querySelector('[name=address]');
      const address = input.value.trim();
      way.address = input.value;
      if (!/^https:\/\/\S+$/.test(address)) { way.bad = 'The address starts with https://'; draw(); input.focus(); return; }
      const dev = computer();
      const transportMode = way.mode || dev.transportMode;
      const only = way.only ?? (transportMode === dev.transportMode && dev.requirePrivateTunnel);
      busy(hit, () => saveWay({ transportMode, tunnelEndpoint: address, requirePrivateTunnel: Boolean(only) }));
    },
    usual: (hit) => busy(hit, () => network({ transportMode: 'loop_relay' })),
    again: (hit) => busy(hit, () => my.reload()),
    join: (hit) => busy(hit, async () => {
      const { results = [] } = await ui.send('POST', url(id, '/agents'), { agents: hit.dataset.ids.split(' ') });
      const ok = results.filter((r) => r.ok).map((r) => r.name);
      const no = results.find((r) => !r.ok);
      if (ok.length) ui.toast(`${names(ok, 3)} ${ok.length === 1 ? 'is' : 'are'} in your Loop. Start ${ok.length === 1 ? 'it' : 'them'} again.`);
      else if (no) ui.toast(no.error || `Loop could not connect ${no.name}.`, { kind: 'err' });
      await Promise.all([my.reload(), ui.fresh(url(id, '/agents')).then((got) => { scan = got.agents || []; draw(); }, () => {})]);
    }).catch(fail),
    bring: (hit) => busy(hit, async () => {
      await ui.send('POST', url(id, `/accounts/${encodeURIComponent(hit.dataset.id)}`), {});
      ui.toast(computer().online ? `${hit.dataset.name} is in your Loop again` : `${hit.dataset.name} comes back when ${computer().name} is on`);
      await my.reload();
    }).catch(fail),
    copy: (hit) => busy(hit, async () => {
      const accounts = my.apps.flatMap((app) => app.accounts).filter((a) => a.computerAccount?.deviceId === id && canCopy(a));
      const done = [];
      let problem = null;
      let sign = 0;
      for (const a of accounts) {
        try { // one after the other: the computer sends each app
          const got = await ui.send('POST', url(id, `/accounts/${encodeURIComponent(a.computerAccount.connId)}/copy`), {});
          done.push(a.computerAccount.connId);
          if (got.signInNeeded) sign += 1;
        } catch (err) { problem = err; }
      }
      await my.reload();
      if (problem) fail(problem);
      else ui.toast(`${plural(done.length, 'app')} ${done.length === 1 ? 'is' : 'are'} on Loop too${sign ? `. Sign in to ${sign === done.length ? (sign === 1 ? 'it' : 'them') : plural(sign, 'of them', 'of them')} one time` : ''}`);
    }),
    remove: async (hit) => {
      const dev = computer();
      const apps = appsOn(id, my.apps).length;
      const agents = agentsOn(my.overview, id).length;
      const ends = [apps && `its ${apps === 1 ? 'app leaves' : `${apps} apps leave`} Loop`, agents && `its ${agents === 1 ? 'agent signs' : `${agents} agents sign`} in again`].filter(Boolean);
      const said = ends.length ? ` ${ends.join(', and ').replace(/^i/, 'I')}.` : '';
      if (!await confirmIn(box, { text: `Remove ${dev.name}?${said} Nothing changes on the computer.` })) return;
      await busy(hit, () => ui.send('DELETE', url(id)).then(() => { ui.toast(`${dev.name} is gone`); return my.reload(); })).catch(fail);
    },
  });
  // The address is in the draft while the person types it, so no paint and no failed save takes it away.
  box.addEventListener('input', (e) => {
    if (!way || !e.target.matches('[name=address]')) return;
    way.address = e.target.value;
    if (way.bad) { way.bad = ''; draw(); }
  });
  box.addEventListener('change', (e) => {
    if (!e.target.matches('[name=name]')) return;
    const name = e.target.value.trim();
    const was = computer().name;
    if (name && name !== was) patchIt({ name }); else e.target.value = was;
  });

  draw();
  load();
  return { el: box, draw, refresh: load };
}

/* ---------- add a computer ---------- */

// The icon of a laptop, for the loader (its picture is always on a light tile).
const LAPTOP = `data:image/svg+xml,${encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#0C1424" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M18 5a2 2 0 0 1 2 2v8.526a2 2 0 0 0 .212.897l1.068 2.127a1 1 0 0 1-.9 1.45H3.62a1 1 0 0 1-.9-1.45l1.068-2.127A2 2 0 0 0 4 15.526V7a2 2 0 0 1 2-2z"/><path d="M20.054 15.987H3.946"/></svg>')}`;
const OFFICIAL = 'https://useloop.sh';

export async function addComputer(root, ui, route, { asAdd }) {
  ui.back('Agents', '#agents');
  ui.title('Add a computer');
  const resume = route.params.get('resume_install') || ''; // an app that waits for this computer
  // making · wait · ended · full (no room) · plan (no plan) · problem · done · here (this is a Loop on a computer) · linked
  let at = { state: 'making' };
  let devices = null; // the answer of /api/connect/devices
  let timer = null;
  let waitSeq = 0;
  const panel = waitPanel({ logo: LAPTOP, name: 'a computer' });
  panel.el.classList.add('ag-pc');
  paint(root, sheet({ title: 'Add a computer', body: spotOf('computer') }));
  putIn(root, panel);

  const says = (title, text, end) => h`<b class="ag-say" role="status">${title}</b>${text ? h`<p class="ag-tell">${text}</p>` : ''}<div class="ct">${end}</div>`;
  const plans = btn('See the plans', { href: '#settings/plan' });
  function words() {
    if (at.state === 'done') {
      const overview = ui.peek('/api/overview');
      const brings = has(agentsOn(overview, at.device.id).length, appsOn(at.device.id, appsOf(overview)).length).join(' and ');
      return says(`${at.device.name} is in your Loop`, brings && `It brings ${brings}.`, h`${btn('Open', { href: `#agents/computer/${encodeURIComponent(at.device.id)}` })}${btn('Done', { href: '#agents', kind: 'g' })}`);
    }
    if (at.state === 'ended') return says('The code ended', 'A code works for 10 minutes.', btn('Make a new one', { act: 'again' }));
    if (at.state === 'full') return says(`Your plan has ${plural(at.max, 'computer')}`, 'Remove one, or get room for more.', at.sold ? plans : btn('Done', { href: '#agents' }));
    if (at.state === 'plan') return says('Computers come with a plan', at.sold ? 'Then your agents can use the apps on your computers.' : 'This copy of Loop has no plans.', at.sold ? plans : btn('Done', { href: '#agents' }));
    if (at.state === 'problem') return says('Loop could not make a code', at.text, btn('Try again', { act: 'again' }));
    if (at.state === 'linked') return says(`${at.name || HERE} is in your Loop`, `To add another one, open ${at.host}.`, btn('Done', { href: '#agents' }));
    if (at.state === 'here') return h`<b class="ag-say">${HERE} is not in your Loop</b><p class="ag-tell">Make a code in your Loop at useloop.sh. Then type it here.</p><form class="ag-code ${PRIVATE}">${field({ name: 'code', placeholder: 'LP-XXXX-XXXX', mono: true, required: true, max: 20 })}${btn('Join', { kind: 'o', type: 'submit' })}</form>`;
    const shownCommand = at.useShort ? at.short : at.command;
    return h`<p class="ag-tell big" role="status">Run this on the other computer. Loop waits here.</p><div class="ag-box ${PRIVATE}">${at.code ? command(shownCommand) : h`<div class="CM"><span class="Q">Loop makes a code</span></div>`}</div><p class="Q c">Pairs that computer so its local apps and agents can connect — after pairing, connect its agents in Loop or with <code>loop connect</code>. The code works for 10 minutes.</p>${at.code ? h`<p class="Q c">${at.useShort ? h`Need the full install command? ${lk('Show full command', 'short')}` : h`Is Loop on it already? ${lk('Copy a shorter command', 'short')}`}</p>` : ''}`;
  }
  const LOADER = { making: 'loading', wait: 'loading', done: 'done', linked: 'done', problem: 'error', here: '' };
  function to(next) {
    at = next;
    const room = typeof devices?.maxDevices === 'number' ? devices.maxDevices - devices.devices.length : 0;
    panel.draw({
      state: LOADER[at.state] ?? 'idle',
      body: words(),
      foot: room > 0 && ['making', 'wait', 'ended'].includes(at.state) ? h`<div class="PF"><span>You have room for ${plural(room, 'more computer')}.</span><a class="lk m z" href="#settings/plan">Plans</a></div>` : '',
    });
  }
  const hostOf = (cloudUrl) => { try { return new URL(cloudUrl).host; } catch { return 'useloop.sh'; } };

  async function start() {
    clearTimeout(timer);
    to({ state: 'making' });
    try {
      devices = await ui.fresh('/api/connect/devices');
    } catch (err) {
      if (err.status !== 404) { to({ state: 'problem', text: err.message }); return; }
      const here = await ui.fresh('/api/local/connect').catch(() => null); // this is a Loop on a computer
      if (!ui.isCurrent()) return;
      if (!here) { to({ state: 'problem', text: 'This Loop runs on one computer.' }); return; }
      to(here.linked ? { state: 'linked', name: here.deviceName, host: hostOf(here.cloudUrl) } : { state: 'here' });
      return;
    }
    if (!ui.isCurrent()) return;
    const max = devices.maxDevices;
    const noPlan = devices.loopConnectActive === false || devices.upgradeRequired || max === 0;
    if (noPlan || (typeof max === 'number' && devices.devices.length >= max)) {
      const billing = await ui.fresh('/api/billing').catch(() => null);
      if (ui.isCurrent()) to({ state: noPlan ? 'plan' : 'full', max, sold: billing?.billingEnabled !== false });
      return;
    }
    try {
      const got = await ui.send('POST', '/api/connect/pair-code', resume ? { pendingSetupId: resume } : {});
      if (!ui.isCurrent()) return;
      const code = String(got.code || '');
      const { origin } = location;
      const waitStartedAt = Date.now();
      const knownSeen = new Map(devices.devices.map((d) => [d.id, {
        lastSeenAt: d.lastSeenAt || null,
        online: Boolean(d.online),
        keyFingerprint: d.keyFingerprint || null,
      }]));
      to({
        state: 'wait',
        waitId: ++waitSeq,
        code,
        command: `curl -fsSL ${origin}/install.sh | sh -s -- pair ${code}`,
        short: `loop add --pair ${code}${origin === OFFICIAL ? '' : ` --cloud ${origin}`}`,
        until: Date.parse(got.expiresAt) || waitStartedAt + 600000,
        waitStartedAt,
        knownSeen,
      });
      timer = setTimeout(look, 3000);
    } catch (err) {
      if (err.status === 402) to({ state: 'plan', sold: true });
      else if (err.data?.code === 'DEVICE_LIMIT_REACHED') to({ state: 'full', max: err.data.maxDevices ?? devices.devices.length, sold: true });
      else to({ state: 'problem', text: err.message });
    }
  }

  function pairedDevice(list, waits) {
    if (!Array.isArray(list)) return null;
    return list.find((d) => {
      const prev = waits.knownSeen.get(d.id);
      if (!prev) return true;
      const prevSeen = Date.parse(prev.lastSeenAt || '') || 0;
      const currSeen = Date.parse(d.lastSeenAt || '') || 0;
      const seenAdvanced = currSeen > prevSeen && currSeen >= waits.waitStartedAt;
      const keyChanged = Boolean(d.keyFingerprint) && d.keyFingerprint !== prev.keyFingerprint;
      const cameOnline = Boolean(d.online) && !prev.online;
      return seenAdvanced || keyChanged || cameOnline;
    }) || null;
  }

  // Loop gives no sign when a computer joins: it is asked each 3 seconds while the page is on screen.
  async function look() {
    clearTimeout(timer);
    if (at.state !== 'wait' || !ui.isCurrent()) return;
    const waits = at;
    if (!document.hidden) {
      const got = await ui.fresh('/api/connect/devices').catch(() => null);
      if (at.state !== 'wait' || at.waitId !== waits.waitId || !ui.isCurrent()) return;
      const device = pairedDevice(got?.devices, waits);
      if (device) {
        devices = got;
        await ui.fresh('/api/overview').catch(() => {});
        if (at.state === 'wait' && at.waitId === waits.waitId && ui.isCurrent()) to({ state: 'done', device });
        return;
      }
      if (Date.now() >= waits.until) { to({ state: 'ended' }); return; }
    }
    timer = setTimeout(look, 3000);
  }

  acts(root, {
    again: start,
    copy: (hit) => ui.copy(hit.dataset.text, 'Copied. Run it on the other computer.'),
    short: () => {
      if (!at.code) return;
      at.useShort = !at.useShort;
      to(at);
      if (at.useShort) ui.copy(at.short, 'Copied. Run it on the other computer.');
    },
  });
  root.addEventListener('submit', (e) => {
    e.preventDefault();
    const code = e.target.elements.code.value.trim().toUpperCase();
    busy(e.target.querySelector('[type=submit]'), async () => {
      const got = await ui.send('POST', '/api/local/connect/link', { code });
      to({ state: 'linked', name: got.deviceName, host: hostOf(got.cloudUrl) });
    }).catch((err) => ui.toast(err.message, { kind: 'err' }));
  });
  to(at);
  start();
  return {
    shown() { asAdd(); panel.start(); },
    refresh(kinds) { if (kinds.has('all') || kinds.has('agents')) look(); },
    destroy() { clearTimeout(timer); },
  };
}
