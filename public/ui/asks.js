// The questions of agents. #approvals (or #approvals?id=apr_…) shows one question with all that the person must read
// before the yes (or before the PIN, for Guard), what became of it, and the next ones. Home shows the same things as
// rows: needsTitle, needRows, wireNeeds. A row has a yes only when the whole question fits on it.
import { PRIVATE, acts, btn, busy, confirmIn, empty, esc, face, field, h, icon, lk, logo, names, paint, personFace, pinField, plural, raw, row, sec, secAct, sheet, tile, toggle, wirePin } from './kit.js';
import { appName, knownLogo } from './facts.js';
import { toolWords } from './did.js';
import { agentOf, readAsk, shown } from './asks-read.js';
import { needsOf } from './needs.js';
import { holdPin, makePin, withPin, wrongPin } from './pin.js';
import { safeSignInUrl } from './signin.js';

const APPROVALS = '/api/approvals';
const OVERVIEW = '/api/overview';
const VAULT = '/api/vault';
const urlOf = (id, end = '') => `${APPROVALS}/${encodeURIComponent(id)}${end}`;
const pageOf = (id) => `#approvals?id=${encodeURIComponent(id)}`;
const keyed = (key, html) => raw(String(html).replace(/^<([a-z]+)/, `<$1 data-key="${esc(key)}"`));
const who = (r) => (r.ask.kind === 'run' ? `${r.agent.name}, with ${r.place}` : `${r.agent.name}, in your Loop`);
const picture = (r, cls = '') => (r.app.logo === 'loop' ? tile('loop', cls) : logo(r.app, cls));

function timeLeft(ask) {
  const ms = Date.parse(ask.expiresAt || '') - Date.now();
  if (!(ms > 0)) return 'No time left';
  return `${ms < 60000 ? plural(Math.ceil(ms / 1000), 'second') : plural(Math.floor(ms / 60000), 'minute')} left`;
}

// A list that moves under the pointer must not take a click that was meant for something else: a yes on a row works
// only when the rows stood still for a moment. Until then the person sees that it does not work: the button is off
// (`disabled`, with `data-moved`), and letYes() turns it on again. Each list has its own clock ('page': "Next" of the
// page of questions, 'home': the rows of Home), so that one list does not stop the yes of the other.
const STILL_MS = 600;
const lists = new Map(); // the place of a list → { ids, at, timer }
function listOf(place) {
  if (!lists.has(place)) lists.set(place, { ids: '', at: 0, timer: 0 });
  return lists.get(place);
}
function drew(place, ids) {
  const list = listOf(place);
  const now = ids.join(' ');
  if (now === list.ids) return;
  list.ids = now;
  list.at = Date.now();
  waitForStill(place);
}
const isStill = (place) => Date.now() - listOf(place).at > STILL_MS;
function waitForStill(place) {
  const list = listOf(place);
  clearTimeout(list.timer);
  list.timer = setTimeout(() => letYes(place), Math.max(0, STILL_MS - (Date.now() - list.at)) + 30);
  list.timer.unref?.(); // a test in Node does not wait for it
}
/** The rows stood still: the yes of each row that is in the list now works again. A row that left stays off. */
function letYes(place) {
  if (typeof document === 'undefined') return;
  if (!isStill(place)) { waitForStill(place); return; } // the rows moved again
  const ids = new Set(listOf(place).ids.split(' '));
  for (const yes of document.querySelectorAll(`button[data-moved="${place}"]`)) {
    if (!ids.has(yes.dataset.id)) continue;
    yes.removeAttribute('data-moved');
    if (!yes.hasAttribute('data-busy')) yes.disabled = false;
  }
}
/** A click got to a yes while the rows moved (the button was drawn before they did): it shows that it waits. */
function holdYes(hit, place) {
  if (!hit) return;
  hit.setAttribute('data-moved', place);
  hit.disabled = true;
  waitForStill(place);
}

/* ---------- the page ---------- */

export default async function asks(root, ui, route) {
  const s = { asks: null, overview: null, vault: ui.peek?.(VAULT) || null, id: route.params.get('id') || '', read: null, end: null, mine: null, always: false, all: false, values: {}, say: null, look: null, fail: null, next: [], checked: 0, box: null };
  const pending = () => s.asks?.pending || [];
  const read = (ask) => readAsk(ask, { overview: s.overview, otherComputers: s.asks?.otherComputersAllow === true, vaultSecrets: s.vault?.secrets || [] });
  const onHome = () => needsTitle(needsOf(s.overview, s.asks, { billing: ui.peek?.('/api/billing') }));
  ui.back(null);

  /** The question on screen: the one of the address, or the one that ends first. One that is answered says how. */
  function choose() {
    let ask = pending().find((a) => a.id === s.id);
    if (!ask && !s.id) {
      [ask] = [...pending()].sort((a, b) => Date.parse(a.expiresAt) - Date.parse(b.expiresAt));
      s.id = ask?.id || '';
    }
    if (ask?.id !== s.read?.id) Object.assign(s, { always: false, all: false, values: {}, say: null });
    s.read = ask ? read(ask) : null;
    if (ask) { s.end = null; s.fail = null; }
    else if (s.id && s.end?.id !== s.id && s.fail?.id !== s.id) lookUp(); // after a failure only "Try again" asks again
  }

  /* ----- one question ----- */

  const timeOf = (r) => h`<span class="E q ak-time">${icon('clock')}<span data-left="${r.ask.expiresAt}">${timeLeft(r.ask)}</span></span>`;
  const lineOf = ({ label, text }, i) => h`<div class="KV ak-kv ${i ? '' : 'nb'}"><s>${shown(label).html}</s><b>${text ? shown(text).html : h`<span class="q">Empty</span>`}</b></div>`;
  const warnOf = (text) => h`<div class="N ak-warn">${icon('alert', 'w')}<div class="T wr"><b>${shown(text).html}</b></div></div>`;
  function inputOf(i) {
    const value = s.values[i.name] ?? i.value;
    if (i.type === 'Toggle') return h`<div class="KV"><s>${i.label}</s>${toggle(value === true || value === 'true', 'input', { label: i.label, data: { name: i.name } })}</div>`;
    return field({ label: i.label, name: `in:${i.name}`, value: String(value), hint: i.hint, options: i.options.length ? i.options : null });
  }
  function bodyOf(r, lines) {
    const alone = r.texts.length === 1 && r.texts[0].main;
    const more = s.all ? [...(r.inQuestion ? r.facts : []), ...r.more.map(([label, text]) => ({ label, text }))] : [];
    const nothing = r.ask.kind === 'run' && !lines.length && !r.texts.length && !r.inputs.length && !r.inQuestion && !r.amount;
    return h`${r.warns.map(warnOf)}${lines.map(lineOf)}
      ${r.texts.map((t) => h`<div class="ak-t">${alone ? '' : h`<span class="ak-l">${shown(t.label).html}</span>`}<div class="ak-x" dir="auto">${shown(t.text).html}</div></div>`)}
      ${nothing ? h`<p class="Q ak-none">${r.agent.name} gives no details.</p>` : ''}${r.inputs.length ? h`<div class="ak-in">${r.inputs.map(inputOf)}</div>` : ''}
      ${more.length ? h`<div class="ak-more">${more.map(lineOf)}</div>` : ''}`;
  }

  /** Yes or no. The yes stands after everything. */
  function plainAsk(r) {
    const answers = r.careful ? h`${btn(r.yes, { act: 'yes', kind: 'g z' })}${btn(r.no, { act: 'no' })}` : h`${btn(r.no, { act: 'no', kind: 'o z' })}${btn(r.yes, { act: 'yes' })}`;
    return h`<div class="PH">${picture(r, r.app.logo === 'loop' ? 'ak-mb' : 'mb')}<div class="T wr"><b>${shown(r.question).html}</b><s>${who(r)}</s></div>${timeOf(r)}</div>
      <div class="ak-b">${bodyOf(r, r.lines)}${r.ask.inWindow ? h`<p class="Q ak-none">${r.agent.name} asks in its own window, too. You can answer there, or here.</p>` : ''}</div>
      <div class="PF ak-pf"><div class="ak-left">${r.always ? h`<button type="button" class="ak-always" role="checkbox" aria-checked="${String(s.always)}" data-act="always"><i class="CK" aria-hidden="true"></i><span>${r.always.text}</span></button>` : ''}${lk(s.all ? 'Show less' : 'Show everything', 'all', { kind: 'm' })}</div>${answers}</div>`;
  }

  /** Guard: the PIN is the yes. What it is for stands over it: in one line when that line says it all. */
  function pinAsk(r) {
    const parts = r.facts.map(inOneLine);
    const short = !r.texts.length && !r.warns.length && !r.inputs.length && parts.length <= 3 && parts.every(Boolean);
    const sub = short ? parts.join(', ') : '';
    const noPin = !ui.auth.vaultPinSet;
    const lines = short ? (s.all ? r.facts : []) : r.facts;
    return h`<div class="PH">${picture(r, r.app.logo === 'loop' ? 'ak-mb' : 'mb')}<div class="T wr"><b>${r.place}</b>${sub || s.all || !short ? h`<s>${short ? shown(sub).html : shown(r.question).html}</s>` : ''}</div>${timeOf(r)}</div>
      ${short && !s.all ? '' : h`<div class="ak-b">${bodyOf(r, lines)}</div>`}
      <div class="ak-pin">${r.amount ? h`<div class="ak-big">${shown(r.amount).html}</div>` : ''}${noPin
        ? h`<b class="ak-need">Guard needs a PIN</b><p class="Q">You do not have one yet.</p><div class="ct vt-go">${btn('Choose one', { act: 'make-pin' })}</div>`
        : h`${pinField(ui.auth.vaultPinDigits)}<p class="Q ${s.say?.bad ? 'n' : ''}" data-say role="status">${s.say?.text || 'Only your PIN can say yes to this.'}</p>`}</div>
      <div class="PF ak-pf">${lk(s.all ? 'Show less' : 'Show everything', 'all', { kind: 'm' })}${btn('No', { act: 'no', kind: 'o z' })}</div>`;
  }

  /* ----- what became of it ----- */

  const HOW = { approved: 'yes', consumed: 'yes', denied: 'no', expired: 'late' };
  // One look for one question. `s.look` is the look that counts: the answer of an older one (the person went to
  // another question, or asked again) changes nothing. `s.fail` is the look that failed, for its own question only.
  function lookUp() {
    if (s.look?.id !== s.id) {
      const look = { id: s.id };
      s.look = look;
      look.done = lookAt(look).finally(() => { if (s.look === look) s.look = null; });
    }
    return s.look.done;
  }
  const isLate = (look) => !ui.isCurrent() || s.look !== look || s.id !== look.id;
  /** Loop did not say what became of the question: the page says so, with a way to ask again. Only 404 is "gone". */
  function failed(look, err = null) {
    if (isLate(look)) return;
    s.fail = { id: look.id, offline: Boolean(err) && !err.status }; // no status: the request did not get to Loop
    draw();
  }
  async function lookAt(look) {
    const { id } = look;
    const mine = s.mine?.id === id ? s.mine : null;
    let ask = null;
    try { ask = (await ui.api(urlOf(id))).approval; } catch (err) { if (err?.status !== 404) { failed(look, err); return; } }
    if (isLate(look)) return;
    const end = { id, ask, how: HOW[ask?.status] || (ask ? '' : 'gone'), mine, via: '', call: null };
    if (!end.how) { // it waits, and the list on screen is an old one
      let got = null;
      await fresh(APPROVALS).catch((err) => { got = err || {}; }); // with the question in the new list, the page shows it
      if (got || !pending().some((a) => a.id === id)) failed(look, got);
      return;
    }
    if (end.how === 'yes' || end.how === 'no') {
      try {
        const { entries = [] } = await ui.api(`/api/activity?agent=${encodeURIComponent(ask.agentId || '')}&limit=40`);
        const after = Date.parse(ask.decidedAt || ask.createdAt) - 1000;
        end.call = ask.status === 'consumed' ? entries.filter((e) => e.method === 'tools/call' && e.connectionId === ask.detail?.connectionId && e.tool === ask.detail?.tool && Date.parse(e.at) >= after).at(-1) || null : null;
        if (!mine) end.via = (await ui.api(`/api/activity?q=${encodeURIComponent(id)}&limit=20`)).entries?.find((e) => /approve|deny|always-allow/.test(e.method) && e.via)?.via || '';
      } catch { /* the line says it without this */ }
    }
    if (isLate(look)) return;
    s.fail = null;
    s.end = end;
    draw();
  }
  const BY = { text: 'by text', app: 'in its own window' };
  // The yes stands, and the "always" that went with it does not: why (`alwaysReason` of the server).
  const NOT_SAVED = {
    agent_gone: 'the agent is not in Loop any more.',
    rule_refused: 'a Guard rule covers this. Change the rule in Settings.',
    not_offered: 'this question cannot have that rule.',
    secret_not_eligible: 'the key is gone, or an app signs in with it.',
    secret_limit: 'the key has too many places already.',
    account_unavailable: 'Loop could not change that account.',
  };
  const notSavedWords = (code) => `Loop did not save “always”: ${NOT_SAVED[code] || 'it asks you again the next time.'}`;
  function endWords({ ask, how, mine, via, call }) {
    const r = ask ? read(ask) : null;
    const agent = r?.agent.name || 'The agent';
    const by = BY[via] ? ` ${BY[via]}` : '';
    if (how === 'yes') {
      const past = r && call && call.ok !== false ? (r.inQuestion ? 'moved the event' : toolWords(call.tool, { app: r.app.name }).past.replace(/ an? /, ' the ')) : '';
      const failed = call && call.ok === false;
      const noRule = mine?.notSaved ? ` ${notSavedWords(mine.notSaved)}` : '';
      if (mine?.again && ask.status === 'approved') return { lead: tile('check', 'kb ak-mb'), title: `${agent} can try again`, text: 'Tell it to. It can do exactly this, one time, in the next 10 minutes.' };
      return {
        lead: tile(failed ? 'alert' : 'check', failed ? 'wb ak-mb' : 'kb ak-mb'),
        title: failed ? `${agent} could not ${r.act}` : past ? `${agent} ${past[0].toLowerCase()}${past.slice(1)}` : `${agent} can go on`,
        text: failed ? `You said yes, but ${r.place} did not do it.${noRule}` : mine?.always ? 'You said yes. Loop does not ask you again.' : mine ? `You said yes, one time.${noRule}` : `You said yes${by}. You have nothing to do here.`,
      };
    }
    if (how === 'no') return { lead: tile('ban', 'ak-mb'), title: mine ? 'You said no' : `You said no${by}`, text: `${agent} knows. It goes on without this.` };
    if (ask?.decidedAt) return { lead: tile('clock', 'ak-mb'), title: `${agent} did not use your yes`, text: 'A yes works for 10 minutes.' };
    if (how === 'late') return { lead: tile('clock', 'ak-mb'), title: `${agent} did not get an answer`, text: `It waited ${plural(Math.max(1, Math.round((Date.parse(ask.expiresAt) - Date.parse(ask.createdAt)) / 60000)), 'minute')}, then it stopped.` };
    return { lead: tile('clock', 'ak-mb'), title: 'This question is over', text: 'Loop does not have it any more.' };
  }
  function endOf(end) {
    const w = endWords(end);
    const r = end.ask ? read(end.ask) : null;
    const yes = end.how === 'yes';
    const what = r?.question.replace(/\?$/, '');
    if (r && !yes && !r.inputs.length) { // a yes after all: the whole question stands over it
      return h`<div class="PH">${w.lead}<div class="T wr"><b>${w.title}</b><s>${w.text}</s></div></div>
        <div class="ak-b">${bodyOf(r, [{ label: what, text: r.place }, ...r.lines])}</div>
        <div class="PF ak-pf">${lk(s.all ? 'Show less' : 'Show everything', 'all', { kind: 'm' })}${btn(end.how === 'no' ? 'Let it, after all' : 'Let it try again', { act: 'let', kind: end.how === 'no' ? 'o z' : 'z', size: 'sm' })}</div>`;
    }
    // The rule alone, after the yes (it never sends the yes again). Not where Loop said that the rule cannot be.
    const canAlways = yes && r.always?.value === 'agent' && !end.mine?.always && !['agent_gone', 'not_offered'].includes(end.mine?.notSaved);
    return h`<div class="PH">${w.lead}<div class="T wr"><b>${w.title}</b><s>${w.text}</s></div></div>
      ${r ? h`<div class="ak-b">${lineOf({ label: r.inQuestion ? 'App' : what, text: r.place }, 0)}${(r.inQuestion ? r.facts : r.lines).slice(0, 4).map((l) => lineOf(l, 1))}</div>` : ''}
      <div class="PF ak-pf">${end.call ? btn('Show it', { size: 'sm', href: `#activity?agent=${encodeURIComponent(r.agent.id || '')}` }) : btn('Go to Home', { size: 'sm', href: '#home' })}${canAlways ? btn('Always let it', { act: 'always-now', kind: 'g', size: 'sm' }) : ''}</div>`;
  }

  /* ----- the page ----- */

  function nextRow(ask) {
    const r = read(ask);
    return keyed(`next:${r.id}`, row({
      lead: picture(r),
      title: shown(r.question).html,
      sub: r.small && !r.inQuestion && r.facts.length ? h`${who(r)}. ${shown(factsOf(r)).html}` : who(r),
      end: answersOf(r, { yes: r.yes, quiet: 'o', place: 'page' }),
      href: pageOf(r.id),
      cls: PRIVATE,
      wrap: true,
    }));
  }
  function view() {
    const others = pending().filter((a) => a.id !== s.id);
    s.next = others.map((a) => a.id); // what "Say no to all" is about
    drew('page', s.next);
    const next = others.length ? h`${keyed('next-head', sec('Next', { note: `${others.length} more`, action: secAct('Say no to all', 'no-all') }))}${keyed('next', h`<div class="L">${others.map(nextRow)}</div>`)}` : '';
    const r = s.read;
    if (r) {
      return sheet({
        title: r.guard ? `${r.agent.name} wants to ${r.act.replace(/ something$/, '')}` : `${r.agent.name} waits for you`,
        body: h`<div class="P ak-p ${PRIVATE}" data-key="ask:${r.id}">${r.guard ? pinAsk(r) : plainAsk(r)}</div>${next}`,
      });
    }
    if (s.end) return sheet({ title: (others.length ? needsTitle(others.map((ask) => ({ kind: 'ask', ask }))) : onHome()) || 'Nothing waits for you', body: h`<div class="P ak-p ${PRIVATE}" data-key="end:${s.end.id}">${endOf(s.end)}</div>${next}` });
    if (s.id && s.fail?.id === s.id) {
      return sheet({
        title: 'Loop cannot show this question',
        body: h`<div class="P ak-p" data-key="fail:${s.id}" role="alert">${empty({ icon: 'alert', title: s.fail.offline ? 'Loop does not answer' : 'Loop could not read the question', text: s.fail.offline ? 'Look at your connection, then try again.' : 'The problem is in Loop. You did nothing wrong.', action: h`<span class="BS">${btn('Try again', { act: 'look-again' })}${btn('Go to Home', { href: '#home', kind: 'g' })}</span>` })}</div>${next}`,
      });
    }
    if (s.id) return sheet({ title: 'One moment', body: '' });
    const title = onHome();
    const action = btn('Go to Home', { href: '#home' });
    return sheet({ title: title || 'Nothing waits for you', body: title ? empty({ icon: 'home', title: 'Home shows what to do', action }) : empty({ icon: 'check', title: 'No agent asks you anything', text: 'When one does, you see it here and on Home.', action }) });
  }
  function draw() {
    if (!s.asks || !s.overview) return;
    choose();
    paint(root, view());
    ui.title(root.querySelector('.sh-h').textContent);
    const box = root.querySelector('.ak-pin .pb');
    if (box && box !== s.box) wire(box);
    s.box = box;
  }

  /* ----- the answer ----- */

  /** The server took the answer (or somebody else gave it first): the page says what became of the question. */
  async function over(mine = null) {
    if (mine) s.mine = mine;
    s.read = null;
    await fresh(APPROVALS).catch(() => {});
    await lookUp();
    root.querySelector('.sh-h')?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }
  const isOver = (err) => [404, 409, 410].includes(err?.status) && !/^guard_/.test(err?.data?.code || '');

  const yesTo = (r, password) => ui.send('POST', urlOf(r.id, r.inputs.length ? '/decide' : '/approve'), {
    ...(r.inputs.length ? { decision: 'approve', values: Object.fromEntries(r.inputs.map((i) => [i.name, s.values[i.name] ?? i.value])) } : {}),
    ...(s.always && r.always ? { alwaysAllow: r.always.value } : {}),
    ...(password ? { password } : {}),
  });
  async function answer(hit, yes) {
    const r = s.read;
    const always = yes && s.always && Boolean(r.always);
    try {
      const done = await busy(hit, () => (yes ? withPin(root.querySelector('.ak-p'), ui, (pin) => yesTo(r, pin)) : ui.send('POST', urlOf(r.id, '/deny'))));
      if (!done) return;
      // The yes went through. The rule is a second result: Loop says if it saved it, and why not. The page never
      // sends the yes again for the rule.
      const saved = always && done.value?.alwaysAllowed === true;
      const notSaved = always && !saved ? String(done.value?.alwaysReason || 'unknown') : '';
      await over({ id: r.id, yes, always: saved, ...(notSaved ? { notSaved } : {}) });
      if (notSaved) ui.toast(`You said yes, one time. ${notSavedWords(notSaved)}`, { kind: 'err' });
    } catch (err) {
      if (isOver(err)) await over(); else ui.toast(err?.message || 'Loop did not get your answer. Try again.', { kind: 'err' });
    }
  }
  function wire(box) {
    const say = (text, bad = false) => { s.say = { text, bad }; draw(); };
    wirePin(box, {
      async onDone(pin, api) {
        const r = s.read;
        if (!r) return;
        api.lock(true);
        try {
          await yesTo(r, pin);
          await over({ id: r.id, yes: true, always: false });
        } catch (err) {
          api.lock(false);
          const code = err?.data?.code || '';
          if (code === 'guard_password') { api.wrong(); say(wrongPin(err), true); }
          else if (code === 'guard_no_password') { ui.auth.vaultPinSet = false; draw(); }
          else if (err?.status === 429) holdPin(box, api, err, say);
          else if (isOver(err)) await over();
          else { api.clear(); api.focus(); say(err?.message || 'Loop did not get your answer. Try again.', true); }
        }
      },
    });
    if (!root.hidden) box.querySelector('input').focus({ preventScroll: true });
  }

  acts(root, {
    yes: (hit) => answer(hit, true),
    no: (hit) => answer(hit, false),
    always: () => { s.always = !s.always; draw(); },
    all: () => { s.all = !s.all; draw(); },
    input: (hit) => { s.values[hit.dataset.name] = hit.getAttribute('aria-checked') !== 'true'; draw(); },
    'make-pin': async () => {
      try { if (await makePin(root.querySelector('.ak-p'), ui)) { draw(); root.querySelector('.ak-pin .pb input')?.focus(); } } catch (err) { ui.toast(err?.message || 'Loop could not save the PIN.', { kind: 'err' }); }
    },
    let: async (hit) => {
      try {
        const done = await busy(hit, () => withPin(hit.closest('.P'), ui, (password) => ui.send('POST', urlOf(s.end.id, '/let'), password ? { password } : {})));
        if (!done) return;
        s.id = done.value.approval.id; // the yes is a question of its own, that has its answer
        history.replaceState(null, '', pageOf(s.id));
        await over({ id: s.id, yes: true, again: true });
      } catch (err) {
        if (isOver(err)) await over(); else ui.toast(err?.message || 'Loop did not get your answer. Try again.', { kind: 'err' });
      }
    },
    'always-now': async (hit) => {
      const r = read(s.end.ask);
      if (!(await confirmIn(hit.closest('.P'), { text: `${r.agent.name} can ${r.act} ${r.by} ${r.place}, and Loop does not ask you again.`, yes: 'Always let it', no: 'Cancel', red: false }))) return;
      try {
        await ui.send('PATCH', '/api/policies', { agentTools: { [`${r.ask.agentId}/${r.ask.target}`]: 'auto' } });
        s.end.mine = { ...s.end.mine, id: s.end.id, always: true, notSaved: '' };
        s.mine = s.end.mine; // a later look at the question keeps it
        draw();
        ui.toast('Loop does not ask you about this again');
      } catch (err) { ui.toast(err?.message || 'Loop could not save this.', { kind: 'err' }); }
    },
    // Only the questions under "Next", as the page shows them: never the one that is open.
    'no-all': (hit) => noToAll(hit, ui, s.next.filter((id) => id !== s.id), () => fresh(APPROVALS).catch(() => {})),
    'look-again': (hit) => busy(hit, () => { s.fail = null; s.look = null; draw(); return s.look?.done; }),
    'need-yes': (hit) => sayYes(hit, ui, pending().find((a) => a.id === hit.dataset.id), { overview: s.overview, asks: s.asks, place: 'page' }, () => fresh(APPROVALS)),
    'need-no': (hit) => sayNo(hit, ui, hit.dataset.id, () => fresh(APPROVALS)),
  });
  root.addEventListener('change', (e) => { const name = /^in:(.+)$/.exec(e.target.name || '')?.[1]; if (name) s.values[name] = e.target.value; });

  const took = { [APPROVALS]: (v) => { s.asks = v; }, [OVERVIEW]: (v) => { s.overview = v; }, [VAULT]: (v) => { s.vault = v; } };
  const take = (url) => (value) => {
    took[url](value);
    draw();
    // A yes that the agent did not use yet: look again what it did.
    if (url === APPROVALS && s.end?.ask?.status === 'approved') lookUp();
  };
  async function fresh(url) { const value = await ui.fresh(url); if (ui.isCurrent()) take(url)(value); }
  await Promise.all([ui.load(APPROVALS, take(APPROVALS)), ui.load(OVERVIEW, take(OVERVIEW)), ui.load(VAULT, take(VAULT)).catch(() => {})]);

  const tick = setInterval(() => {
    for (const t of root.querySelectorAll('[data-left]')) {
      const text = timeLeft({ expiresAt: t.dataset.left });
      if (t.textContent !== text) t.textContent = text;
    }
    if (s.read && Date.parse(s.read.ask.expiresAt) <= Date.now() && Date.now() - s.checked > 5000) { // it ended while the person looked
      s.checked = Date.now();
      fresh(APPROVALS).catch(() => {});
    }
  }, 1000);
  ui.onLeave(() => clearInterval(tick));

  return {
    refresh(kinds) {
      const has = (...list) => list.some((k) => kinds.has(k) || kinds.has('all'));
      return Promise.all([has('approvals', 'activity') && APPROVALS, has('agents', 'apps') && OVERVIEW, has('vault', 'approvals') && VAULT].filter(Boolean).map((url) => fresh(url).catch(() => {})));
    },
    route(next) {
      s.id = next.params.get('id') || '';
      s.read = null;
      s.end = null;
      s.fail = null;
      s.look = null; // the answer of a look for the page before this one comes too late
      draw();
      return true;
    },
    busy: () => Boolean(root.querySelector('.ak-pin .pb > .on') || Object.keys(s.values).length),
    shown() { root.querySelector('.ak-pin .pb input')?.focus({ preventScroll: true }); },
    destroy() {},
  };
}

/** "Order 1042", "to sam@example.com": a value that needs no label, for the one line of J2; '' when it needs one. */
function inOneLine({ label, text }) {
  if (!text || text.length > 60 || !/\p{L}/u.test(text)) return '';
  if (/^(ID|Order|Item|Title|Name|Domain|Product|Plan|Invoice|Subscription)$/i.test(label)) return text;
  if (/^(To|From|For)$/i.test(label)) return `${label.toLowerCase()} ${text}`;
  return /^It uses the secret/.test(label) ? `with ${text}` : '';
}

/* ---------- the answers on a row ---------- */

const capital = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);
/** "Event: Demo with Priya, Start: Today, 4 PM" */
const factsOf = (r) => r.facts.map((l) => `${l.label}: ${l.text || 'empty'}`).join(', ');
/** No and yes; or, when the row does not show the whole question, No and the way to it. */
/** The yes of a row is off while the rows of its list move (drew() runs before the rows are made). */
function answersOf(r, { yes, quiet = 'g', place }) {
  const moved = !isStill(place);
  const go = r.small ? btn(yes, { act: 'need-yes', size: 'sm', disabled: moved, data: { id: r.id, ...(moved ? { moved: place } : {}) } }) : btn(r.guard ? 'Enter PIN' : 'Look', { size: 'sm', href: pageOf(r.id) });
  return h`<span class="BS">${btn(r.no, { act: 'need-no', kind: quiet, size: 'sm', data: { id: r.id } })}${go}</span>`;
}

async function sayYes(hit, ui, ask, { overview, asks: all, place } = {}, done) {
  if (!ask) return;
  if (!isStill(place)) { holdYes(hit, place); return; }
  const r = readAsk(ask, { overview, otherComputers: all?.otherComputersAllow === true });
  if (!r.small) { ui.go(pageOf(ask.id)); return; } // it changed while the row was on screen
  try {
    await busy(hit, () => ui.send('POST', urlOf(r.id, '/approve')));
    ui.toast(`${r.agent.name} can go on`);
  } catch (err) { ui.toast(err?.message || 'Loop did not get your answer. Try again.', { kind: 'err' }); }
  await done();
}
async function sayNo(hit, ui, id, done) {
  try {
    await busy(hit, () => ui.send('POST', urlOf(id, '/deny')));
    ui.toast('You said no');
  } catch (err) { ui.toast(err?.message || 'Loop did not get your answer. Try again.', { kind: 'err' }); }
  await done();
}
/** How many of the questions that the person sent got the no, from the answer of the server (not from what was sent). */
export function deniedOf(got, asked) {
  if (Array.isArray(got?.decidedIds)) return got.decidedIds.filter((id) => asked.includes(id)).length;
  return Number.isInteger(got?.count) ? Math.max(0, Math.min(got.count, asked.length)) : asked.length;
}
/** "You said no to 2 questions. 1 had an answer already." */
export function deniedWords(n, sent) {
  const rest = sent - n;
  if (!n) return sent === 1 ? 'This question had an answer already' : 'These questions had an answer already';
  const said = n === 1 && !rest ? 'You said no' : `You said no to ${plural(n, 'question')}`;
  return rest > 0 ? `${said}. ${rest} had an answer already.` : said;
}
/** A no to exactly `ids`: the questions that the list showed at the click. An empty list sends nothing. */
async function noToAll(hit, ui, ids, done) {
  const asked = [...new Set(ids.filter(Boolean))]; // a copy: the list on screen can change while Loop answers
  if (!asked.length) return;
  try {
    const got = await busy(hit, () => ui.send('POST', `${APPROVALS}/decide-all`, { decision: 'deny', ids: asked }));
    if (!got) return; // a second click
    ui.toast(deniedWords(deniedOf(got, asked), asked.length));
  } catch (err) { ui.toast(err?.message || 'Loop did not get your answer. Try again.', { kind: 'err' }); }
  await done();
}

/* ---------- what needs the person, for Home ---------- */

const NUMBER = ['', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight', 'Nine', 'Ten'];
const agentIn = (need) => need.ask || (need.request?.agentId ? need.request : null) || need.choice || need.stopped || null; // a profile that is added can need a key, too

/** "Codex waits for you", "One app needs you", "Five things need you"; '' for none. `all` = needsOf() of ui/needs.js. */
export function needsTitle(all) {
  const needs = all.filter((n) => n.kind !== 'link'); // another person must do those
  if (!needs.length) return all.length ? waitsFor(all) : '';
  const many = NUMBER[needs.length] || String(needs.length);
  if (needs.every((n) => ['app', 'signin', 'notes'].includes(n.kind))) return needs.length === 1 ? 'One app needs you' : `${many} apps need you`;
  if (needs.every(agentIn)) {
    const agents = new Set(needs.map((n) => agentIn(n).agentName || 'An agent'));
    return agents.size === 1 ? `${[...agents][0]} waits for you` : `${NUMBER[agents.size] || agents.size} agents wait for you`;
  }
  return needs.length === 1 ? 'One thing needs you' : `${many} things need you`;
}
/** "Loop waits for Sam": the links that nobody signed in with yet. */
function waitsFor(links) {
  const people = [...new Set(links.map((n) => n.link.accountLabel || ''))];
  return `Loop waits for ${people.length > 1 ? `${people.length} people` : people[0] || 'a sign-in'}`;
}

const THING = { api_key: ['key', /\b(key|token|secret)$/i], login: ['login', /\b(login|password)$/i], card: ['card', /\bcard\b/i], note: ['note', /\bnote$/i] };
const an = (words) => `${/^[aeiou]/i.test(words) ? 'an' : 'a'} ${words}`;

const ROWS = {
  plan(need) {
    return { lead: tile('zap', 'wb ak-36'), title: need.why, sub: 'Your agents cannot use Loop on the web.', end: btn('See the plans', { size: 'sm', href: '#settings/plan' }) };
  },
  ask(need, overview) {
    const r = readAsk(need.ask, { overview });
    const pays = r.amount && /\bpay/.test(r.act); // the amount is in the title then
    const to = r.facts.find((l) => /^(to|recipients?|email|channel)$/i.test(l.label))?.text;
    const some = r.facts.filter((l) => l.text && !l.isSecret).slice(0, 2).map((l) => inOneLine(l) || l.text);
    const parts = r.small ? [factsOf(r), `${r.by} ${r.place}`]
      : r.guard ? [pays ? '' : r.amount, ...some, r.secrets.length ? `with ${names(r.secrets)}` : `${r.by} ${r.place}`]
        : [pays ? '' : r.amount, ...(to ? [`to ${to}`, `from ${r.place}`] : [`with ${r.place}`])];
    const sub = capital(parts.filter(Boolean).join(', '));
    return { lead: face(r.agent, 'mb'), title: `${r.agent.name} wants to ${pays ? `pay ${r.amount}` : r.act.replace(/ something$/, '')}`, sub: shown(r.guard ? `${sub}. It needs your PIN.` : sub).html, end: answersOf(r, { yes: 'Allow once', place: 'home' }), href: pageOf(r.id), cls: `ak-row ${PRIVATE}` };
  },
  key(need, overview) {
    const q = need.request;
    const [word, has] = THING[q.kind] || THING.api_key;
    const label = String(q.key || '').trim().replace(/ API key$/, ' key');
    const it = label ? an(has.test(label) ? label : `${label} ${word}`) : an(word);
    const said = String(q.purpose || '').trim();
    const [, does, what] = (q.setup && /^(Connect|Update|Use a saved key with|Key for) (.+?)( with an API key)?$/.exec(said)) || []; // Loop's own words
    const why = does ? `${{ Connect: 'To connect', Update: 'To change' }[does] || 'For'} ${what}` : said || (q.destination ? `For ${q.destination}` : '');
    const isNew = q.setup === 'rebind'; // a key of the Vault, to a site that it never went to
    const asks = q.agentId ? q.agentName || 'An agent' : 'Loop';
    return {
      lead: q.agentId ? face(agentOf(q, overview), 'mb') : tile('key', 'ak-36'),
      title: shown(isNew ? `${asks} wants to send a key to a new site` : / keys$/.test(label) ? `${asks} needs keys for ${label.replace(/ keys$/, '')}` : `${asks} needs ${it}`).html,
      sub: shown(why).html,
      cls: 'ak-row',
      end: h`<span class="BS">${btn('Not now', { act: 'need-key-no', kind: 'g', size: 'sm', data: { id: need.id } })}${btn(isNew ? 'Look' : q.kind === 'api_key' ? 'Add key' : `Add ${word}`, { act: 'need-key', size: 'sm', data: { id: need.id } })}</span>`,
    };
  },
  account(need, overview) {
    const c = need.choice;
    return {
      lead: face(agentOf(c, overview), 'mb'),
      title: `Which ${c.service || 'account'} should ${c.agentName || 'the agent'} use?`,
      sub: 'It keeps the one that you choose',
      cls: 'ak-row',
      end: h`<span class="BS ak-wrap">${(c.options || []).map((o) => btn(o.label || 'Main', { act: 'need-account', kind: 'o', size: 'sm', data: { id: need.id, conn: o.connId } }))}<button type="button" class="J close" data-act="need-account-no" data-id="${need.id}" aria-label="Not now"></button></span>`,
    };
  },
  stopped(need, overview) {
    const s = need.stopped;
    return {
      lead: face(agentOf(s, overview), 'mb'),
      title: `Loop stopped ${s.agentName}`,
      sub: 'It did the same thing 200 times in one minute.',
      cls: 'ak-row',
      end: h`<span class="BS">${btn('Turn it off', { act: 'need-stopped-off', kind: 'g', size: 'sm', data: { id: need.id } })}${btn('Let it go on', { act: 'need-stopped', size: 'sm', data: { id: need.id } })}</span>`,
    };
  },
  computer(need) {
    const d = need.computer;
    const agents = (d.agents || []).filter(Boolean);
    return {
      lead: tile('laptop', 'ak-36'),
      title: `${d.name || 'A computer'} is off`,
      sub: `${agents.length ? names(agents) : 'An agent'} could not use it. Turn it on.`,
      end: btn('OK', { act: 'need-computer', kind: 'o', size: 'sm', data: { id: need.id } }),
    };
  },
  app(need) {
    const name = appName(need.account);
    return {
      lead: logo({ name, logo: need.account.logo }, 'ak-36'),
      title: need.state === 'key' ? `The key of ${name} does not work` : `${name} is signed out`,
      sub: `${need.use?.agentName || 'Your agent'} cannot use it now`,
      end: btn(need.do || 'Sign in', { act: 'need-app', size: 'sm', data: { id: need.id } }),
    };
  },
  notes(need, overview) {
    const account = overview.mcps.find((m) => m.id === need.connectionId);
    const name = account ? appName(account) : need.connectionId;
    return {
      lead: logo({ name, logo: account?.logo }, 'ak-36'),
      title: `${name} does not answer`,
      sub: 'New notes wait in Loop until it does.',
      cls: 'ak-row',
      end: h`<span class="BS">${btn('Use Loop', { act: 'need-notes-loop', kind: 'g', size: 'sm', data: { id: need.id } })}${btn('Test it', { act: 'need-notes', size: 'sm', data: { id: need.id, name } })}</span>`,
    };
  },
  offer({ id, giver, item }) {
    const data = { id };
    return {
      lead: personFace({ name: giver.owner }, 'mb'),
      title: shown(`${giver.owner} wants to ${item.mode === 'mine' ? 'lend' : 'give'} you ${item.name}`).html,
      sub: shown(item.problem || (item.mode === 'own' ? 'You sign in with your own account.' : 'Your agents can use it when you say yes.')).html,
      cls: 'ak-row',
      end: h`<span class="BS">${btn('No', { act: 'need-offer-no', kind: 'g', size: 'sm', data })}${btn('Yes', { act: 'need-offer', size: 'sm', data })}</span>`,
    };
  },
  lent(need) {
    const { app, by, agents } = need.lent;
    return {
      lead: logo({ name: app, logo: knownLogo(app) }, 'ak-36'),
      title: shown(`${by} stopped lending you ${app}`).html,
      sub: shown(`${names(agents)} used it`).html,
      cls: 'ak-row',
      end: h`<span class="BS">${btn('OK', { act: 'need-end', kind: 'g', size: 'sm', data: { id: need.id } })}${btn('Add your own', { kind: 'o', size: 'sm', href: `#add?q=${encodeURIComponent(app)}` })}</span>`,
    };
  },
  signin(need) {
    const { app, accountLabel, host, message, askedBy } = need.signIn;
    const from = appName(need.account);
    const it = app && accountLabel ? `${app} (${accountLabel})` : app;
    const lead = logo(it ? { name: app, logo: knownLogo(app) } : { name: from, logo: need.account.logo }, 'ak-36');
    if (need.ended) {
      const again = it && need.account.isHubParent && need.account.hubProvider === 'composio'; // Loop can get a new link there
      return {
        lead,
        title: shown(`The sign-in link of ${it || from} ended`).html,
        sub: shown(again ? `${askedBy || 'Your agent'} still waits for it` : `Tell ${askedBy || 'your agent'} to try again`).html,
        cls: again ? 'ak-row' : '',
        end: again
          ? h`<span class="BS">${btn('Not now', { act: 'need-sign-in-no', kind: 'g', size: 'sm', data: { id: need.id } })}${btn('Ask again', { act: 'need-sign-in', kind: 'o', size: 'sm', data: { id: need.id } })}</span>`
          : btn('Remove', { act: 'need-sign-in-no', kind: 'o', size: 'sm', data: { id: need.id } }),
      };
    }
    const sub = [it || !message ? '' : `it says “${message}”`, `opens ${host}`, askedBy ? `for ${askedBy}` : ''];
    return {
      lead,
      title: shown(`${from} asks you to sign in${it ? ` to ${it}` : ''}`).html,
      sub: shown(capital(sub.filter(Boolean).join(', '))).html,
      cls: 'ak-row',
      end: h`<span class="BS">${btn('Not now', { act: 'need-sign-in-no', kind: 'g', size: 'sm', data: { id: need.id } })}${btn('Sign in', { act: 'need-sign-in', size: 'sm', data: { id: need.id } })}</span>`,
    };
  },
  link(need, overview) {
    const { connectionId, serviceName, accountLabel, expiresAt } = need.link;
    const account = overview?.mcps?.find((m) => m.id === connectionId);
    const name = account ? appName(account) : serviceName || 'an app';
    const left = Math.max(1, Math.ceil((Date.parse(expiresAt) - Date.now()) / 60000));
    return {
      lead: logo({ name, logo: account?.logo || knownLogo(name) }, 'ak-36'),
      title: shown(`${accountLabel || 'Another person'} has your link to sign in to ${name}`).html,
      sub: `It works for ${left > 90 ? plural(Math.round(left / 60), 'hour') : plural(left, 'minute')} more`,
      cls: 'ak-row',
      end: h`<span class="BS">${btn('Cancel', { act: 'need-link-no', kind: 'g', size: 'sm', data: { id: need.id } })}${btn('Copy the link', { act: 'need-link', kind: 'o', size: 'sm', data: { id: need.id } })}</span>`,
    };
  },
};
ROWS.guard = ROWS.ask;

/** The rows of what needs the person, one for each need. Home puts them in a list, and gives the clicks to wireNeeds(). */
export function needRows(needs, overview) {
  drew('home', needs.map((n) => n.id));
  return needs.map((need) => keyed(`need:${need.id}`, row({ wrap: true, ...ROWS[need.kind](need, overview) })));
}

/** Every click of these rows, but not "need-app": Home signs in itself. `changed()` runs after an answer. */
export function wireNeeds(root, ui, { needs, overview, changed = () => {} }) {
  const done = async () => { await ui.fresh(APPROVALS).catch(() => {}); await changed(); };
  const run = async (hit, call, text = '') => {
    try {
      const got = await busy(hit, call);
      if (text) ui.toast(typeof text === 'function' ? text(got) : text);
    } catch (err) { ui.toast(err?.message || 'Loop could not do this. Try again.', { kind: 'err' }); }
    await done();
  };
  const api = (kind, id, end = '') => `${APPROVALS}/${kind}/${encodeURIComponent(id)}${end}`;
  const find = (hit) => needs().find((n) => n.id === hit.dataset.id);
  const offerOf = (hit) => `/api/people/from/${hit.dataset.id.split(':').map(encodeURIComponent).join('/items/')}`;
  const signInOf = ({ account, signIn }) => `/api/mcps/${encodeURIComponent(account.id)}/app-sign-ins/${encodeURIComponent(signIn.id)}`;
  return acts(root, {
    'need-yes': (hit) => sayYes(hit, ui, find(hit)?.ask, { overview: overview(), place: 'home' }, done),
    'need-no': (hit) => sayNo(hit, ui, hit.dataset.id, done),
    'need-no-all': (hit) => noToAll(hit, ui, needs().filter((n) => n.ask).map((n) => n.ask.id), done),
    'need-key': async (hit) => {
      try {
        const { captureHash } = await busy(hit, () => ui.send('POST', api('key-requests', hit.dataset.id, '/open')));
        if (/^#vault\?capture=[0-9a-f]+$/.test(captureHash || '')) ui.go(captureHash);
      } catch (err) {
        ui.toast(err?.status === 410 ? 'This request ended. Ask your agent again.' : err?.message || 'Loop could not open this. Try again.', { kind: 'err' });
        await done();
      }
    },
    'need-key-no': (hit) => run(hit, () => ui.send('DELETE', api('key-requests', hit.dataset.id)), 'You said not now'),
    'need-account': (hit) => run(hit, () => ui.send('POST', api('account-choices', hit.dataset.id), { connId: hit.dataset.conn }), () => `${find(hit)?.choice?.agentName || 'The agent'} uses ${hit.textContent.trim()}`),
    'need-account-no': (hit) => run(hit, () => ui.send('DELETE', api('account-choices', hit.dataset.id)), 'You said not now'),
    'need-stopped': (hit) => run(hit, () => ui.send('DELETE', api('needs', hit.dataset.id)), () => `${find(hit)?.stopped.agentName || 'The agent'} can go on`),
    'need-stopped-off': (hit) => {
      const { agentId, agentName } = find(hit)?.stopped || {};
      return agentId && run(hit, () => ui.send('PATCH', `/api/agents/${encodeURIComponent(agentId)}`, { enabled: false }), `${agentName} is off`);
    },
    'need-computer': (hit) => run(hit, () => ui.send('DELETE', api('offline-computers', hit.dataset.id))),
    'need-offer': (hit) => run(hit, async () => (await ui.send('POST', offerOf(hit), {})).item, (item) => (item?.state === 'signin' ? `Now sign in to ${item.name}` : `Your agents can use ${item?.name || 'it'}`)),
    'need-offer-no': (hit) => run(hit, () => ui.send('DELETE', offerOf(hit)), 'You said no'),
    'need-end': (hit) => run(hit, () => ui.send('DELETE', api('needs', hit.dataset.id))),
    'need-notes': (hit) => run(hit, async () => {
      const [scope] = find(hit)?.scopes || [];
      if (!(await ui.send('POST', '/api/memory/test', { scope })).ok) throw new Error(`${hit.dataset.name} still does not answer`);
    }, `${hit.dataset.name} works again`),
    'need-notes-loop': (hit) => run(hit, async () => {
      for (const scope of find(hit)?.scopes || []) await ui.send('POST', '/api/memory/provider', { scope, connectionId: '' });
    }, 'New notes live in Loop now'),
    'need-sign-in': async (hit) => {
      const need = find(hit);
      if (!need) return;
      const tab = window.open('', '_blank'); // now: after an await the browser stops it
      try {
        const { url } = await busy(hit, () => ui.send('POST', `${signInOf(need)}/open`, {}));
        const safe = safeSignInUrl(url);
        if (tab) { tab.opener = null; tab.location.replace(safe); } else location.assign(safe);
        ui.toast(`Sign in there, then tell ${need.signIn.askedBy || 'your agent'}`);
      } catch (err) {
        tab?.close();
        ui.toast(err?.message || 'Loop could not open this. Try again.', { kind: 'err' });
      }
      await done();
    },
    'need-sign-in-no': (hit) => { const need = find(hit); return need && run(hit, () => ui.send('DELETE', signInOf(need)), need.ended ? '' : 'You said not now'); },
    'need-link': async (hit) => {
      const link = find(hit)?.link;
      if (!link) return;
      const url = link.connectUrl || (await busy(hit, () => ui.api(`/api/mcps/${encodeURIComponent(link.connectionId)}/connect-links`)).catch(() => null))?.links?.find((l) => l.id === link.linkId)?.connectUrl;
      if (url) ui.copy(url, 'The link is copied');
      else ui.toast('Loop does not have this link now. Make a new one.', { kind: 'err' });
    },
    'need-link-no': (hit) => run(hit, () => ui.send('DELETE', `/api/connect-links/${encodeURIComponent(hit.dataset.id)}`), 'The link does not work now'),
  });
}
