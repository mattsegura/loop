// The question of a computer that wants to connect its agents: /?loop-device=<code>, or =1 when the person types the
// code. Anyone can ask with any name, so the code must be the one that the person sees on that computer.
// The same page asks when that computer wants to share a program on it (`loop share <cli>`, `shareCli` in the request):
// one yes shares the program and, for a computer that is not in the Loop yet, pairs it too.
//
// "You said no" stands only for a no that Loop took. When the answer did not get to Loop, the buttons work again; when
// the code is closed, the page says that. What the page says about rights is what the server does: a new agent gets
// the rights of a new agent, an agent that is connected keeps its own, and the computer itself is a third thing.
//
// An answer is for one code and one question. The page keeps both when it sends the answer. When the person goes on
// to another code before Loop answers, the late answer changes nothing of the new page: one message says what Loop
// did, with the code that the answer was for. While Loop has an answer, the choices of the question do not change.
import { PRIVATE, acts, btn, busy, checks, choices, field, h, kv, lk, names, paint, plural, sheet, tile, toggle } from './kit.js';
import { GENERAL, isGeneral } from './facts.js';
import { isOpenClaw, startProfile, useRow, yesBody } from './getin-agent.js';
import { state } from './getin-parts.js';

/** "MacBook Pro", from "Loop CLI (Alexs-MacBook-Pro.local)". */
export function computerNameOf(request) {
  const name = String(request?.clientName || '').replace(/[\p{Cc}\p{Cf}]/gu, '').replace(/^Loop CLI\s*\((.+)\)$/, '$1').replace(/\.(local|lan|home)$/i, '').trim();
  return !name || name === 'Loop CLI' ? 'this computer' : /\s/.test(name) ? name : name.replace(/-+/g, ' ');
}

/** Who can run a shared program: the values of the server (SHARE_REMOTE_ACCESS in lib/device-auth.mjs). */
const REMOTE_ACCESS = ['ask_approval', 'local_only', 'remote_auto'];

const SOON_MS = 400; // the second click of a double click on the page before this one is not a yes

export async function connectComputer(view, ctx, param) {
  const { api, toast } = ctx;
  const fromLink = param !== '1';

  let step = ''; // what is on screen
  let data = {}; // the request
  let overview = {};
  let profile = GENERAL;
  let picked = new Set(); // the agents to connect
  let open = false; // the list of profiles
  let joins = false; // the computer comes into the Loop too, so that the agents can use the apps on it
  let confirmReplace = false; // the person said yes: this computer takes the place of one that is in the Loop
  let remote = REMOTE_ACCESS[0]; // who can run the program that the computer shares
  let shared = false; // the yes shared the program
  let problem = '';
  let shownAt = 0;
  let answered = false; // Loop has the answer of this question, or the answer is on its way
  let turn = 0; // the question on screen: each code that the page reads, and each way out of a question, is a new one
  let clock = 0;

  const request = () => data.request || {};
  const name = () => computerNameOf(request());
  // A computer that names no agent asks for one, "other", with its own name.
  // Defense-in-depth: never hide requested agents when a CLI share is present.
  const agents = () => {
    const all = request().agents || [];
    if (share()) return all;
    return all.length === 1 && all[0].id === 'other' && all[0].name === request().clientName ? [] : all;
  };
  const chosen = () => agents().filter((a) => picked.has(a.id));
  const left = () => Math.ceil((request().expiresAt - Date.now()) / 60000);
  // The program that the computer wants to share, and the name of that computer as the Loop knows it.
  const share = () => data.shareCli || null;
  const shareOnly = () => Boolean(share()) && !(request().agents || []).length; // no agent comes with it
  const mustPairToShare = () => shareOnly() && !request().pairedDevice && Boolean(data.pairInfo?.requested);
  const device = () => String(data.pairedDeviceName || data.pairInfo?.deviceName || '').replace(/[\p{Cc}\p{Cf}]/gu, '').trim() || name();
  // Only a computer that asked for it can join, and only with all of the Loop (the server asks the same).
  const canJoin = () => Boolean(data.pairInfo?.requested && data.pairInfo.canPair && isGeneral(profile));
  const pairs = () => (joins || mustPairToShare()) && canJoin();
  // The computer of the Loop that this one takes the place of: { id, name } or null. The person says yes to that apart.
  const replaced = () => {
    const { existingDeviceId: id, existingDeviceName } = request().pairRequest || {};
    const called = String(existingDeviceName || '').replace(/[\p{Cc}\p{Cf}]/gu, '').trim();
    return id && called ? { id, name: called } : null;
  };
  const mustConfirm = () => Boolean(pairs() && replaced() && !confirmReplace);

  /** Reads the request of a code. */
  async function look(code) {
    const mine = (turn += 1);
    let got = null;
    let all = null;
    problem = '';
    try {
      [got, all] = await Promise.all([api(`/api/oauth/device/${encodeURIComponent(code)}`), api('/api/overview?schemas=0')]);
    } catch (err) {
      if (mine !== turn) return;
      problem = err?.status === 404 ? 'Loop does not know this code. Look at it again, or start again on that computer.' : err?.status ? err.message : 'Loop does not answer. Try again.';
      if (step === 'type') draw();
      else show('type');
      view.querySelector('input')?.select();
      return;
    }
    if (mine !== turn) return;
    data = got;
    overview = data.profileRecords ? { ...all, profileRecords: data.profileRecords } : all;
    profile = shareOnly() ? GENERAL : startProfile(data); // a share with no agent has no profile to choose
    picked = new Set(agents().map((a) => a.id));
    confirmReplace = false;
    joins = canJoin(); // on from the start: one yes pairs the computer and shares the program
    remote = REMOTE_ACCESS.includes(share()?.remoteAccess) ? share().remoteAccess : REMOTE_ACCESS[0];
    shared = false;
    answered = false;
    show('ask');
    tick();
  }
  /** The time that the request still has. */
  function tick() {
    clearTimeout(clock);
    if (step !== 'ask') return;
    if (left() <= 0 && !answered) { show('ended'); return; }
    draw();
    clock = setTimeout(tick, 5000);
  }

  /** The computer of an answer, for a message about it after the page went on: "MacBook Pro (ABCD-EFGH)". */
  const whoOf = (computer, code) => (computer === 'this computer' ? `the computer with the code ${code}` : `${computer} (${code})`);
  /** Loop took no yes: the person must first say that this computer takes the place of another one. The code still waits. */
  const wantsConfirm = (err) => err?.status === 409 && err.data?.code === 'CONFIRM_DEVICE_REPLACE';
  /** An answer came back for a question that is not on screen now. The page stays as it is; a message says what Loop did. */
  function late(sent, err) {
    if (!err) toast(sent.yes ? `Loop connected ${sent.who}.` : `You said no to ${sent.who}.`);
    else if (err.status === 404 || (err.status === 409 && !wantsConfirm(err))) toast(`Loop did not take your answer for ${sent.who}. Its code does not wait now.`, { kind: 'err' });
    else toast(`Loop did not get your answer for ${sent.who}.`, { kind: 'err' });
  }
  /** What an answer is for, read before it goes: the code, the question (`turn`) and the name. They do not change later. */
  const sentNow = (isYes) => ({ yes: isYes, turn, code: request().userCode, who: whoOf(name(), request().userCode) });
  const current = (sent) => sent.turn === turn;

  async function yes(hit) {
    if (answered || step !== 'ask' || Date.now() - shownAt < SOON_MS || (mustPairToShare() && !canJoin()) || mustConfirm()) return;
    const sent = sentNow(true);
    const choice = shareOnly() ? {} : yesBody({ agent: null, profile, memory: true, overview });
    const sharing = share() ? { approveShareCli: true, shareRemoteAccess: remote } : {};
    const body = JSON.stringify({ ...choice, ...(picked.size ? { agents: [...picked] } : {}), ...(pairs() ? { pairComputer: true, ...(replaced() && confirmReplace ? { confirmedDeviceId: replaced().id } : {}) } : {}), ...sharing });
    answered = true;
    draw(); // the no and the choices are off while Loop answers (askPage and draw read `answered`)
    let got;
    try {
      got = await busy(view.querySelector('[data-act=yes]') || hit, () => api(`/api/oauth/device/${encodeURIComponent(sent.code)}/approve`, { method: 'POST', body }));
    } catch (err) {
      if (!current(sent)) { late(sent, err); return; }
      if (wantsConfirm(err)) { askReplace(err.data.device); toast(err.message, { kind: 'err' }); return; }
      if (err?.status === 404 || err?.status === 409) { show('ended'); return; }
      answered = false;
      if (step === 'ask') draw(); // the buttons and the choices work again
      toast(err?.status ? err.message : 'That did not work. Try again.', { kind: 'err' });
      return;
    }
    if (!current(sent)) { late(sent); return; }
    picked = new Set((got?.agents || []).map((a) => a.id));
    joins = Boolean(got?.pairApproved);
    shared = Boolean(share() && got?.shareApproved);
    show('done');
  }
  /** The question stays, with one more line: the computer that this one takes the place of, and a switch that is off. */
  function askReplace(other) {
    const pairRequest = { ...request().pairRequest };
    if (other?.id) Object.assign(pairRequest, { existingDeviceId: other.id, existingDeviceName: other.name });
    pairRequest.existingDeviceName ||= 'a computer in your Loop';
    data = { ...data, request: { ...request(), pairRequest } };
    confirmReplace = false;
    answered = false;
    if (step === 'ask') draw();
  }
  /** A no. The page says "You said no" after Loop took it, and not before. */
  async function no(hit) {
    if (answered || step !== 'ask') return;
    const sent = sentNow(false);
    answered = true;
    draw(); // the yes and the choices are off while Loop answers (askPage and draw read `answered`)
    try {
      await busy(view.querySelector('[data-act=no]') || hit, () => api(`/api/oauth/device/${encodeURIComponent(sent.code)}/deny`, { method: 'POST' }));
    } catch (err) {
      if (!current(sent)) { late(sent, err); return; }
      // The code is closed: it ended, or it has its answer. Loop took no "no" from this page.
      if (err?.status === 404 || err?.status === 409) { show('closed'); return; }
      answered = false;
      if (step === 'ask') draw(); // both buttons work again
      toast(err?.status ? err.message : 'Loop did not get your answer. Try again.', { kind: 'err' });
      return;
    }
    if (!current(sent)) { late(sent); return; }
    show('no');
  }

  /* ---------- the pages ---------- */

  const card = (content, { title = '', sub = '' } = {}) => sheet({ size: 'card', title, sub, body: h`<div class="P gi-p ${PRIVATE}">${content}</div>` });
  const goHome = btn('Go to Home', { href: '/', size: 'sm' }); // not '#home': the code is in the address of this page

  function joinRow() {
    const info = data.pairInfo;
    if (!info?.requested) return '';
    if (!info.canPair) return kv('The apps on it', h`<b>${info.reason === 'device_limit_reached' ? 'Your plan has no room' : 'They come with a plan'}</b>`);
    if (!canJoin()) return kv('The apps on it', h`<b>Only with General</b>`);
    const label = `The apps on ${info.deviceName && info.deviceName !== request().clientName ? info.deviceName : 'it'}`;
    const row = mustPairToShare()
      ? kv(label, h`<b>Your agents can use them</b>`)
      : kv(label, h`<b>${joins ? 'Your agents can use them' : 'Only on that computer'}</b>${toggle(joins, 'joins', { label: 'The apps on that computer, for all your agents' })}`);
    return h`${row}${replaceRow()}`;
  }
  /** This computer takes the place of one that is in the Loop: the yes works after the person turns this on. */
  function replaceRow() {
    const other = pairs() ? replaced() : null;
    return other ? kv(`Replaces ${other.name}`, h`<b>${confirmReplace ? 'Confirmed' : 'Confirm first'}</b>${toggle(confirmReplace, 'confirm-replace', { label: `Replaces ${other.name}` })}`) : '';
  }
  /** The program that the computer shares: its name and file, the commands, and who can run it. */
  function shareRows(first) {
    const cli = share();
    if (!cli) return '';
    const allow = Array.isArray(cli.allow) ? cli.allow : [];
    const remoteLimit = REMOTE_ACCESS.includes(cli.remoteAccess) ? cli.remoteAccess : 'ask_approval';
    const who = [
      ['ask_approval', 'Ask me before other computers run it'],
      ['local_only', `Only agents on ${device()}`],
      ['remote_auto', 'Allow from any of my computers'],
    ].filter(([level]) => level === 'local_only' || remoteLimit === 'remote_auto' || level === remoteLimit);
    return h`${kv('It shares', h`<b>${cli.name && cli.name !== cli.program ? `${cli.name} (${cli.program})` : cli.program}</b>`, { first })}<div class="CM gi-cb"><code class="mo">${cli.resolvedPath}</code></div>${cli.description ? h`<p class="Q">${cli.description}</p>` : ''}${kv('It can run', h`<b>${allow.length ? `Only ${plural(allow.length, 'command')}` : `Every ${cli.program} command`}</b>`)}${allow.length ? h`<div class="CM gi-cb"><code class="mo">${allow.map((words, i) => h`${i ? h`<br>` : ''}${cli.program} ${words}`)}</code></div>` : ''}${kv('Who can run it', '')}<div class="L" id="shareRemoteAccess">${choices(who, remote, 'shareRemoteAccess')}</div>`;
  }
  /**
   * Who can change the Loop after this yes. The page sends no choice for it, so the server decides (lib/store.mjs,
   * newAgentRights; lib/routes/device-auth.mjs): a new agent can in General and cannot in a profile, a new OpenClaw
   * never can, and an agent that is connected already keeps what it has. The computer itself (joinRow) is apart.
   */
  function rightsRows() {
    const known = new Set(data.connectedAgents || []);
    const all = agents();
    if (!all.length) { // the computer named no agent: Loop cannot say here if its one agent is new
      return kv('If its agent is new', h`<b>${isGeneral(profile) && !isOpenClaw(request().clientName || '') ? 'It can change your Loop' : 'It cannot change your Loop'}</b>`);
    }
    const fresh = chosen().filter((a) => !known.has(a.id));
    const kept = chosen().filter((a) => known.has(a.id));
    const cannot = isGeneral(profile) ? fresh.filter((a) => isOpenClaw(a.name)) : fresh;
    const can = fresh.length - cannot.length;
    const say = !can ? 'Cannot change your Loop' : !cannot.length ? 'Can change your Loop' : `Can change your Loop, but not ${names(cannot.map((a) => a.name))}`;
    return h`${fresh.length ? kv(plural(fresh.length, 'new agent'), h`<b>${say}</b>`) : ''}${kept.length ? kv(plural(kept.length, 'connected agent'), h`<b>${kept.length === 1 ? 'Keeps' : 'Keep'} what you chose before</b>`) : ''}`;
  }
  function askPage() {
    const all = agents();
    const cli = share();
    const only = shareOnly();
    const pairRequired = mustPairToShare();
    const pairBlocked = pairRequired && !canJoin();
    const kept = chosen().filter((a) => (data.connectedAgents || []).includes(a.id)).map((a) => a.name);
    const joining = pairRequired || pairs();
    const keeps = kept.length ? `${names(kept)} ${kept.length === 1 ? 'keeps its' : 'keep their'} profile and rights. ` : all.length ? '' : 'An agent that is connected already keeps its profile and rights. ';
    const joinSay = joining ? 'The computer joins your Loop, too: that gives no agent more rights. ' : '';
    return card(h`<div class="in gi-pc">${tile('mac')}<p class="gi-code">${request().userCode}</p><div class="gi-kv">${all.length === 1 ? kv('It connects', h`<b>${all[0].name}</b>`, { first: true }) : all.length ? h`${kv('It connects', h`<b>${chosen().length === all.length ? plural(all.length, 'agent') : `${chosen().length} of ${all.length}`}</b>`, { first: true })}<div class="L">${checks(all.map((a) => [a.id, a.name]), picked, 'agent')}</div>` : ''}${only ? '' : h`${useRow({ profile, overview, open, first: !all.length })}${rightsRows()}`}${shareRows(only)}${joinRow()}</div>${only ? '' : h`<p class="Q c">${keeps}${joinSay}You change the rights of each agent in Agents, under More.</p>`}${pairBlocked ? h`<p class="Q c">Pairing this computer is required to share ${cli.program}.</p>` : ''}${pairs() && replaced() ? h`<p class="Q c">This computer takes the place of ${replaced().name} in your Loop.</p>` : ''}<p class="Q c">Say yes only if you started this on that computer.</p>${btn(cli ? (joining ? 'Yes, pair and share' : 'Yes, share it') : 'Yes, connect it', { act: 'yes', size: 'lg fw', disabled: answered || pairBlocked || mustConfirm() || (all.length > 0 && !picked.size) })}${btn('No', { act: 'no', kind: 'g', size: 'fw', disabled: answered })}</div><div class="PF"><span>This page ends in ${plural(left(), 'minute')}.</span>${fromLink ? '' : lk('Use another code', 'type', { kind: 'm z' })}</div>`, {
      title: cli ? (joining ? `Pair ${device()} and share ${cli.program}?` : `Share ${cli.program} from ${device()}?`) : `Connect ${name()}?`,
      sub: 'Is this the code that you see on it?',
    });
  }
  const PAGE = {
    type: () => card(h`<form class="in gi-pc" novalidate>${tile('mac')}${field({ name: 'code', placeholder: 'ABCD-EFGH', mono: true, max: 12, required: true })}<p class="er" role="alert">${problem}</p>${btn('Go on', { type: 'submit', size: 'lg fw' })}${btn('Cancel', { href: '/', kind: 'g', size: 'fw' })}</form>`, {
      title: 'Connect a computer',
      sub: 'Type the code that you see on it.',
    }),
    ask: askPage,
    done: () => card(state(shared ? {
      lead: tile('check', 'hg kb'),
      title: 'Approved',
      text: `Return to the terminal on ${device()} to see whether ${share().program} finished sharing.`,
      action: goHome,
    } : {
      lead: tile('check', 'hg kb'),
      title: `${name()[0].toUpperCase()}${name().slice(1)} is connected`,
      text: `${picked.size ? `${names(chosen().map((a) => a.name))} can use Loop. ` : ''}${joins ? 'Your agents can use the apps on it. ' : ''}You can close this page.`,
      action: goHome,
    })),
    ended: () => card(state({ lead: tile('clock', 'hg'), title: 'This code ended', text: 'Start again on that computer.', action: h`${btn('Type a new code', { act: 'type', size: 'sm' })}${btn('Go to Home', { href: '/', kind: 'g', size: 'sm' })}` })),
    no: () => card(state({ lead: tile('mac', 'hg'), title: 'You said no', text: shareOnly() ? `${share().program} is not shared.` : 'That computer cannot use your Loop.', action: goHome })),
    // Loop took no "no": the code was closed already (it ended, or it has its answer).
    closed: () => card(state({ lead: tile('clock', 'hg'), title: 'This code does not wait now', text: 'It ended, or it has its answer already. Loop did not get your no.', action: goHome })),
  };

  // The choices of a question: they are off from the moment that the answer goes to Loop.
  const CHOICES = '[data-act=open], [data-act=profile], [data-act=joins], [data-act=confirm-replace], [data-act=shareRemoteAccess], [data-act=agent]';
  function draw() {
    paint(view, PAGE[step]());
    if (step === 'ask') for (const control of view.querySelectorAll(CHOICES)) control.disabled = answered;
  }
  /** The page goes away from the question on screen: an answer that is still on its way is not for the next page. */
  function leave(next) {
    turn += 1;
    answered = false;
    problem = '';
    show(next);
  }
  function show(next) {
    clearTimeout(clock);
    step = next;
    shownAt = Date.now();
    document.title = `${next === 'done' ? (shared ? 'Approved' : 'Connected') : 'Connect a computer'} · Loop`;
    view.replaceChildren();
    draw();
    (view.querySelector('form input') || view.querySelector('.sh-h'))?.focus({ preventScroll: true });
  }

  acts(view, {
    yes,
    no,
    type: () => leave('type'),
    // No choice changes after the answer went to Loop: what the page shows is what Loop got.
    open: () => { if (answered) return; open = !open; draw(); },
    profile: (hit) => { if (answered) return; profile = hit.dataset.value; open = false; confirmReplace = false; draw(); },
    joins: () => { if (answered || mustPairToShare()) return; joins = !joins; confirmReplace = false; draw(); },
    'confirm-replace': () => { if (answered) return; confirmReplace = !confirmReplace; draw(); },
    shareRemoteAccess: (hit) => { if (answered) return; if (REMOTE_ACCESS.includes(hit.dataset.value)) remote = hit.dataset.value; draw(); },
    agent: (hit) => { if (answered) return; const id = hit.dataset.value; if (!picked.delete(id)) picked.add(id); draw(); },
  });
  view.addEventListener('submit', (e) => {
    e.preventDefault();
    const { code } = e.target.elements;
    if (!code.value.trim()) { code.focus(); return; }
    busy(e.target.querySelector('[type=submit]'), () => look(code.value.trim()));
  });
  window.addEventListener('pageshow', (e) => { if (e.persisted) location.reload(); });

  if (fromLink) await look(param);
  else show('type');
}
