// One secret, open in place under its row (the Vault is unlocked): its value for 30 seconds, who can use it, what an
// agent must do before, where it may go, the last use, and Replace, Rename, Delete.
import { say, toolWords } from './did.js';
import { appName, lastUseOf } from './facts.js';
import { acts, btn, busy, choices, confirmIn, field, h, icon, lk, names, paint, plural, segment, when } from './kit.js';
import { withPin } from './pin.js';
import { cardFields, cardFrom, codeField, NO_MANAGER, peek, readCard, secretField, valuesIn } from './vault-forms.js';
import { isOpen, lockVault, useVault, vaultPin } from './vault-lock.js';
import { PAYMENT, money } from './vault-payment.js';
import { pick, saveWho, whoRows } from './vault-who.js';
import { appOfSecret, capital, inWords, isOfApp, isSite, keptFor, kindOf, modeOf, sinksFrom, siteOf, sitesOf, stepsUp, titleOf, UNKNOWN_MODE, usersOf, whoText } from './vault-words.js';

const SHOW_MS = 30000;
const DOTS = '••••••••••••••••';
const MODES = [['auto', 'Allow'], ['always_ask', 'Ask me'], ['guard', 'Guard']];
const SAME = 'Empty: it stays the same';
const PAY = { guard: 'Your PIN', always_ask: 'Loop asks you', auto: 'Nothing' };
const seconds = (ms) => Math.max(1, Math.ceil(ms / 1000));
const soft = (t) => (/^(Now|Yesterday)/.test(t) ? t.toLowerCase() : t);

/** Copies a value that the server gives in a moment. (Safari wants the copy to start inside the click.) */
async function copyWhenHere(ui, value) {
  if (globalThis.ClipboardItem && navigator.clipboard?.write) {
    try {
      await navigator.clipboard.write([new ClipboardItem({ 'text/plain': value.then((t) => { if (!t) throw new Error('none'); return new Blob([t], { type: 'text/plain' }); }) })]);
      ui.toast('Copied', { kind: 'copy' });
      return;
    } catch { /* this browser copies it the plain way */ }
  }
  const t = await value;
  if (t) await ui.copy(t);
}

/**
 * secretPanel(ui, key, { facts, changed, gone, value }) → { el, draw, busy, destroy }.
 *   facts()    { secrets, overview, policies, uses }
 *   changed()  asks the server again and draws the page; gone() = the secret was deleted
 *   value      what the PIN just gave: a key is on screen at once
 */
export function secretPanel(ui, key, { facts, changed, gone, value = '' }) {
  const el = document.createElement('div');
  el.className = 'OP vt-op ph-no-record ph-no-capture';
  const url = `/api/vault/${encodeURIComponent(key)}`;
  const secret = () => facts().secrets.find((s) => s.key === key);
  const agents = () => facts().overview?.agentKeys || [];
  const p = { value: '', until: 0, open: '', form: '', text: '', error: '', mode: '', ids: null, did: '', code: null, card: null };
  let kept = ''; // what the PIN gave, until it hides: a login, a card and a note show it only after a click
  let timer = null;
  let dead = false;

  /* ----- the value ----- */

  /**
   * A secret on Guard: each look at it wants the PIN, typed now. The PIN of the open Vault is not enough. When the
   * page does not have the rules of the kinds, the secret can be on Guard, so the page asks for the PIN too.
   */
  const guarded = () => {
    const s = secret();
    const mode = s ? modeOf(s, facts().policies) : '';
    return mode === 'guard' || (mode === UNKNOWN_MODE && ui.auth.vaultPinSet === true);
  };
  /**
   * Asks for the PIN, and then the server for what it opens. → the answer, or null when the person closed the PIN.
   * `use` gets a promise of the answer inside the last key press: Safari copies only there.
   */
  async function withLivePin(what, read, text, use = null) {
    const done = await withPin(el, ui, (pin) => {
      const answer = ui.send('POST', `${url}/${what}`, { password: pin }).then((got) => ({ ...read(got), pin }));
      use?.(answer).catch(() => { /* the PIN was wrong, and the boxes say it */ });
      return answer;
    }, { ask: true, text });
    if (!done) return null;
    useVault();
    return done.value;
  }
  const liveValue = (use) => withLivePin('reveal', (got) => ({ value: String(got.value ?? '') }), `Type your PIN to ${use ? 'copy' : 'see'} it`, use);

  /** The value from the server. '' = the Vault locked again, or the person closed the PIN. */
  async function reveal() {
    if (kept) return kept;
    if (guarded()) return (await liveValue())?.value || '';
    if (!isOpen()) { lockVault(); return ''; }
    const pin = vaultPin();
    try {
      const got = await ui.send('POST', `${url}/reveal`, withPass({}, pin));
      useVault();
      return String(got.value ?? '');
    } catch (err) {
      if (/^guard_/.test(err?.data?.code || '')) { lockVault(); return ''; } // the PIN is another one now
      throw err;
    }
  }
  const main = (v) => (kindOf(secret()) === 'card' ? readCard(v)?.number || v : v);
  function show(v) {
    p.value = v;
    p.until = Date.now() + SHOW_MS;
    run();
    draw();
  }
  function hide() { p.value = ''; kept = ''; }

  /** The one-time code of a login. It is a new one each 30 seconds; the old one stays on screen until Loop has it. */
  let asking = false;
  let asked = false; // Loop was asked for a code: a panel that opened before the rules came asks when it has them
  const codeFrom = (got) => ({ text: String(got.code || ''), until: Date.now() + (Number(got.secondsLeft) || 30) * 1000 });
  function showCode(code) {
    p.code = code;
    if (dead) return;
    run();
    draw();
  }
  async function getCode() {
    if (asking || !secret()?.hasCode || guarded() || !isOpen() || document.hidden) return;
    const pin = vaultPin();
    asking = true;
    asked = true;
    let code = null;
    try { code = codeFrom(await ui.send('POST', `${url}/code`, withPass({}, pin))); } catch { /* no code on screen */ }
    asking = false;
    showCode(code);
  }
  /** On Guard: one code for one PIN. */
  async function liveCode() {
    const got = await withLivePin('code', codeFrom, 'Type your PIN to see the code');
    if (got) showCode({ text: got.text, until: got.until });
  }

  const run = () => { clearInterval(timer); timer = setInterval(tick, 500); };
  function tick() {
    const now = Date.now();
    if (kept && !p.value && now >= p.until) kept = '';
    if (p.value && now >= p.until) { hide(); draw(); }
    if (p.code && now >= p.code.until) { if (guarded()) showCode(null); else getCode(); }
    const left = el.querySelector('[data-left]');
    if (left) left.textContent = p.value ? left.dataset.left === 'long' ? `Hides in ${plural(seconds(p.until - now), 'second')}` : `${seconds(p.until - now)} s` : '';
    const code = el.querySelector('[data-code]');
    if (code && p.code) code.textContent = p.code.until > now ? `${seconds(p.code.until - now)} s` : '';
    if (!p.value && !p.code && !kept) clearInterval(timer);
  }

  /* ----- how it looks ----- */

  const showAndCopy = () => h`<button type="button" class="J copy" data-act="copy" aria-label="Copy it"></button>${lk('Show', 'show')}`;
  const shown = () => h`<span class="E q" data-left="">30 s</span>${lk('Copy', 'copy')}`;

  function valueOf(s) {
    const kind = kindOf(s);
    if (kind === 'login') {
      return h`<div class="KV nb"><s>${/@/.test(s.username || '') ? 'Email' : 'User name'}</s><b>${s.username || 'None'}</b></div>
        <div class="KV"><s>Password</s>${p.value ? h`<b class="mo">${p.value}</b>${shown()}` : h`<b>••••••••</b>${showAndCopy()}`}</div>
        ${p.code ? h`<div class="KV"><s>One-time code</s><button type="button" class="vt-code" data-act="copy-code" title="Copy it">${p.code.text.replace(/^(\d{3})(\d{3})$/, '$1 $2')}</button><span class="E q" data-code></span></div>` : s.hasCode && guarded() ? h`<div class="KV"><s>One-time code</s><b>••• •••</b>${lk('Show', 'show-code')}</div>` : ''}`;
    }
    if (kind === 'card') {
      const card = p.value ? readCard(p.value) : null;
      const end = /(\d{4})$/.exec(s.description || '')?.[1] || '';
      return h`<div class="KV nb"><s>Number</s>${p.value ? h`<b class="mo">${card ? card.said : p.value}</b>${shown()}` : h`<b>•••• ${end}</b>${showAndCopy()}`}</div>
        ${card ? h`<div class="KV"><s>Ends</s><b>${card.ends || 'Not known'}</b></div><div class="KV"><s>Code</s><b class="mo">${card.cvv || 'Not known'}</b></div>${card.zip ? h`<div class="KV"><s>ZIP</s><b>${card.zip}</b></div>` : ''}` : ''}`;
    }
    if (kind === 'note') {
      return h`<div class="IN ta vt-text">${p.value || '••••••••••••'}</div>
        <div class="KV nb"><s>Text</s>${p.value ? h`<span class="Q" data-left="long">Hides in 30 seconds</span>${lk('Copy', 'copy')}` : h`<b>Hidden</b>${lk('Show', 'show')}`}</div>`;
    }
    return h`<div class="CM vt-cm">${p.value ? h`<code class="vt-val">${p.value}</code><span class="Q vt-left" data-left="long">Hides in 30 seconds</span>` : h`<span class="vt-val"><span aria-hidden="true">${DOTS}</span><span class="sr-only">The key is hidden</span></span>${lk('Show', 'show', { kind: 'vt-left' })}`}${btn('Copy', { act: 'copy', size: 'sm' })}</div>
      ${isOfApp(s) ? '' : h`<div class="KV nb vt-call"><s>Agents call it</s><b class="mo">${s.key}</b><button type="button" class="J copy" data-act="copy-name" aria-label="Copy the name"></button></div>`}`;
  }

  function whoOf(s) {
    if (isOfApp(s)) {
      const app = appOfSecret(s, facts().overview);
      return h`<div class="KV"><s>Who can use it</s>${app ? h`<a class="vt-pick" href="#home?app=${encodeURIComponent(app.id)}"><b>The agents with ${appName(app)}</b>${icon('chev')}</a>` : h`<b>The app that it is for</b>`}</div>`;
    }
    const ids = p.ids || new Set(usersOf(s, facts().overview).map((a) => a.id));
    // A rule from before comes off with one click: then each agent has a check of its own.
    if (keptFor(s)) return h`<div class="KV"><s>Who can use it</s><b>${whoText(ids, agents())}</b>${lk('Choose again', 'all-again')}</div>`;
    return h`<div class="KV"><s>Who can use it</s><button type="button" class="vt-pick" data-act="open" data-part="who" aria-expanded="${String(p.open === 'who')}"><b>${whoText(ids, agents())}</b>${icon('down')}</button></div>
      ${p.open === 'who' ? h`<div class="vt-rows" data-key="who">${whoRows(agents(), ids, 'who')}</div>` : ''}`;
  }

  function beforeOf(s) {
    const mode = p.mode || modeOf(s, facts().policies);
    if (kindOf(s) === 'card') {
      return h`<div class="KV"><s>Before each payment</s><button type="button" class="vt-pick" data-act="open" data-part="before" aria-expanded="${String(p.open === 'before')}"><b>${PAY[mode]}</b>${icon('down')}</button></div>
        ${p.open === 'before' ? h`<div class="vt-rows" data-key="before">${choices([['guard', PAY.guard, 'Only you can say yes'], ['always_ask', PAY.always_ask, 'A yes is enough'], ['auto', PAY.auto, 'Agents pay with it by themselves']], mode, 'mode')}</div>` : ''}`;
    }
    return h`<div class="KV"><s><span class="vt-w">Before an agent uses it</span><span class="vt-n">Before a use</span></s>${segment(MODES, mode, 'mode', { label: 'Before an agent uses it' })}</div>`;
  }

  /** A card: how much agents can pay with it each day. */
  function limitOf(s) {
    if (p.form === 'limit') return h`<form class="KV vt-line" data-form="limit"><s>Each day, up to</s><span class="IN"><span aria-hidden="true">$</span><input name="limit" value="${s.dayLimit || ''}" placeholder="No limit" aria-label="Each day, up to, in dollars" autocomplete="off" inputmode="numeric" data-focus></span>${btn('Save', { type: 'submit', size: 'sm' })}</form><p class="Q vt-why">Loop counts what an agent says that it pays. When it does not say, Loop asks you.</p>`;
    return h`<div class="KV"><s>Each day, up to</s><b>${s.dayLimit ? money(s.dayLimit) : 'No limit'}</b>${s.paidToday ? h`<span class="E q">${money(s.paidToday)} paid today</span>` : ''}<button type="button" class="J edit" data-act="form" data-form-name="limit" aria-label="Change how much agents can pay each day"></button></div>`;
  }

  /** A card for one payment: up to how much, and what Privacy.com says about it. */
  const onceOf = (s) => h`<div class="KV"><s>One payment, up to</s><b>${money(s.once)}</b>${p.card?.closed ? h`<span class="E q">The card is closed</span>` : ''}</div>`;

  function sitesOfIt(s) {
    const kind = kindOf(s);
    const some = p.form === 'sites' || sitesOf(s).length > 0;
    const label = kind === 'key' ? `Loop sends it ${some ? 'only ' : ''}to` : some ? 'Only for' : 'Where it works';
    const every = kind === 'card' ? 'Every shop' : 'Every site';
    if (p.form === 'sites') return h`<form class="KV vt-line" data-form="sites"><s>${label}</s><span class="IN"><input name="sites" value="${sitesOf(s).join(', ')}" placeholder="${every}" aria-label="${label}" autocomplete="off" autocapitalize="off" spellcheck="false" inputmode="url" data-focus></span>${btn('Save', { type: 'submit', size: 'sm' })}</form>`;
    return h`<div class="KV"><s>${label}</s><b>${sitesOf(s).join(', ') || every}</b><button type="button" class="J edit" data-act="form" data-form-name="sites" aria-label="Change where Loop sends it"></button></div>`;
  }

  /** Where agents put it with no question: a yes with "Always" to the question on Home. */
  function placeOf(b) {
    const app = facts().overview?.mcps?.find((m) => m.id === b.connectionId);
    const name = app ? appName(app) : siteOf(b.sink);
    const did = toolWords(b.tool, { app: name });
    return b.requestPath ? `${b.method} ${b.requestPath}, with ${name}` : capital(`${did.base} ${did.by || 'in'} ${name}`);
  }
  const placesOf = (s) => [...new Set((s.argBindings || []).map(placeOf))].map((what, i) => h`<div class="KV" data-key="place:${what}"><s>${i ? '' : 'Always allowed'}</s><b>${what}</b><button type="button" class="J close" data-act="place" data-value="${what}" aria-label="Ask me again: ${what}"></button></div>`);

  function lastOf(s) {
    const { overview, uses } = facts();
    const label = s.once ? 'The payment' : kindOf(s) === 'card' ? 'The last payment' : 'The last use';
    const [paid] = p.card?.paid || [];
    if (paid) return h`<div class="KV"><s>${label}</s><b>${money(paid.dollars)}${paid.shop ? `, ${paid.shop}` : ''}</b></div>`;
    const use = isOfApp(s) ? lastUseOf(s.generatedFor, overview) : uses.get(key);
    if (!use) return h`<div class="KV"><s>${label}</s><b>Not used yet</b></div>`;
    const who = use.agentName || 'An agent';
    const at = soft(when(use.at));
    const to = isOfApp(s) ? `#activity?connection=${encodeURIComponent(s.generatedFor)}` : `#activity?q=${encodeURIComponent(key)}`;
    return h`<div class="KV"><s>${label}</s><a class="vt-pick" href="${to}"><b><span class="vt-w">${who}${p.did ? ` ${p.did}` : ''}, ${at}</span><span class="vt-n">${who}, ${at}</span></b>${icon('chev')}</a></div>`;
  }

  function footOf(s) {
    const kind = kindOf(s);
    const buttons = h`<div class="BS vt-go">${btn('Save', { type: 'submit', size: 'sm' })}${btn('Cancel', { act: 'cancel', kind: 'g', size: 'sm' })}</div>`;
    const wrong = p.error ? h`<p class="er" role="alert">${p.error}</p>` : '';
    if (p.form === 'rename') return h`<form class="vt-form" data-form="rename" data-key="form">${field({ label: 'Name', name: 'name', value: s.description || titleOf(s, facts().overview), max: 120, data: { focus: '' } })}${wrong}${buttons}</form>`;
    if (p.form === 'replace') {
      return h`<form class="vt-form" data-form="replace" data-key="form" autocomplete="off">${
        kind === 'card' ? cardFields()
          : kind === 'note' ? field({ label: 'Text', name: 'value', area: true, value: p.text, data: { focus: '' } })
            : kind === 'login' ? h`${field({ label: 'Email or user name', name: 'username', value: s.username || '', data: NO_MANAGER })}${secretField({ label: 'The new password', placeholder: SAME, focus: true })}${codeField({ placeholder: s.hasCode ? SAME : undefined })}${s.hasCode ? h`<div class="vt-under">${lk('Take its one-time code away', 'code-off', { kind: 'm' })}</div>` : ''}`
              : secretField({ label: 'The new key', placeholder: 'Paste it here', focus: true })}${wrong}${buttons}</form>`;
    }
    if (s.once) return h`<div class="KV vt-foot">${lk(p.card?.closed ? 'Delete' : 'Close the card', 'delete', { kind: 'rd z' })}</div>`;
    return h`<div class="KV vt-foot">${s.heldBy ? '' : h`${s.source ? '' : lk(kind === 'note' ? 'Edit' : 'Replace', 'form', { kind: 'm', data: { 'form-name': 'replace' } })}${lk('Rename', 'form', { kind: 'm', data: { 'form-name': 'rename' } })}`}${lk(s.source ? 'Take it from your agents' : 'Delete', 'delete', { kind: 'rd z' })}</div>`;
  }
  const sourceOf = (s) => (s.source === '1password' ? h`<div class="KV"><s>Where it is</s><a class="vt-pick" href="#vault/add/1password"><b>1Password</b>${icon('chev')}</a></div>` : '');

  /** The lines of each kind, in the order of its drawing. */
  function linesOf(s) {
    switch (kindOf(s)) {
      case 'login': return [valueOf(s), sitesOfIt(s), whoOf(s), beforeOf(s), placesOf(s)];
      case 'card': return s.once ? [valueOf(s), onceOf(s), p.card?.closed ? '' : [sitesOfIt(s), whoOf(s)]] : [valueOf(s), beforeOf(s), limitOf(s), sitesOfIt(s), whoOf(s), placesOf(s)];
      case 'note': return [valueOf(s), whoOf(s), usersOf(s, facts().overview).length ? beforeOf(s) : '', placesOf(s)];
      default: return [valueOf(s), whoOf(s), beforeOf(s), placesOf(s), sitesOfIt(s)];
    }
  }
  function draw() {
    const s = secret();
    if (!s || dead) return;
    paint(el, s.heldBy
      ? h`<div class="KV nb"><s>Who has it</s><b>${s.heldBy.name || 'Another person'}</b></div>${footOf(s)}`
      : h`${linesOf(s)}${lastOf(s)}${sourceOf(s)}${footOf(s)}`);
    tick();
  }
  const focus = () => {
    const f = el.querySelector('[data-focus]');
    f?.focus({ preventScroll: true });
    f?.select?.();
    f?.form?.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  };

  /* ----- what a click does ----- */

  const fail = (err) => ui.toast(err?.message || 'Loop could not save this.', { kind: 'err' });
  const withPass = (body, pin) => (pin ? { ...body, password: pin } : body);
  /** The PIN of the open Vault, for what the person changes here. A secret on Guard wants it typed. */
  const known = () => (guarded() ? '' : vaultPin());

  async function setMode(to) {
    const s = secret();
    if (to === (p.mode || modeOf(s, facts().policies))) return;
    const rule = facts().policies?.vaultTypes?.[s.type] || 'auto';
    const leaves = modeOf(s, facts().policies) === 'guard';
    if (!leaves && (to !== 'guard' || ui.auth.vaultPinSet)) p.mode = to; // with a PIN to type first, the old one stays on screen
    p.open = '';
    draw();
    try {
      const done = await withPin(el, ui, (pin) => ui.send('PATCH', url, withPass({ approval: to === rule ? 'inherit' : to, ...(stepsUp(s) ? { credential: 'org_shared' } : {}) }, pin)), { text: leaves ? 'Type your PIN to take Guard off' : 'Type your PIN' });
      if (done) await changed();
    } catch (err) { fail(err); }
    p.mode = '';
    draw();
  }

  let saving = Promise.resolve();
  function setWho(value) {
    const s = secret();
    p.ids = pick(p.ids || new Set(usersOf(s, facts().overview).map((a) => a.id)), value, agents());
    draw();
    const want = p.ids;
    saving = saving.then(async () => {
      if (want !== p.ids) return; // a newer click comes after this one
      try {
        const done = await saveWho(ui, el, [{ key, profiles: s.profiles }], want);
        await changed();
        if (want === p.ids || !done) p.ids = null;
      } catch (err) { p.ids = null; fail(err); }
      draw();
    });
  }

  async function send(form) {
    const s = secret();
    const got = valuesIn(form);
    const name = form.dataset.form;
    let call = null;
    let typedNow = ''; // the PIN of Guard that the person types for the first part of it
    if (name === 'rename') {
      if (!got.name.trim()) { p.error = 'It needs a name.'; draw(); return; }
      call = (pin) => ui.send('PATCH', url, withPass({ description: got.name.trim() }, pin));
    } else if (name === 'sites') {
      const was = s.allowedSinks || []; // one site can have more than one line, each with a limit of its own
      const sinks = sinksFrom(got.sites).flatMap((site) => { const old = was.filter((sink) => siteOf(sink) === siteOf(site)); return old.length ? old : [site]; });
      const bad = sinks.find((sink) => !s.allowedSinks?.includes(sink) && !isSite(sink));
      if (bad) { ui.toast(`“${bad.replace(/^https:\/\//, '')}” is not a site.`, { kind: 'err' }); return; }
      call = (pin) => ui.send('PATCH', url, withPass({ allowedSinks: sinks }, pin));
    } else if (name === 'limit') {
      const dollars = got.limit.replace(/[$,\s]/g, '');
      if (!/^\d*$/.test(dollars)) { ui.toast('Type a whole number of dollars.', { kind: 'err' }); return; }
      call = (pin) => ui.send('PATCH', url, withPass({ dayLimit: Number(dollars) || null }, pin));
    } else {
      const kind = kindOf(s);
      const username = kind === 'login' ? got.username.trim() : '';
      const otp = String(got.otp || '').trim();
      let body = { value: got.value };
      if (kind === 'card') {
        try { body = cardFrom(got); } catch (err) { p.error = err.message; draw(); return; }
      } else if (kind === 'login' && username && username !== s.username && !got.value) {
        try { // the same password, for a new user name
          if (guarded()) ({ value: body.value = '', pin: typedNow = '' } = await liveValue() || {});
          else body.value = await reveal();
        } catch (err) { fail(err); return; }
        if (!body.value) return; // the person closed the PIN, or the Vault locked
      }
      if (otp) body.otp = otp;
      if (username) body.username = username;
      const full = Boolean(String(body.value || '').trim());
      if (!full && !otp) { p.error = kind === 'note' ? 'The note is empty.' : kind === 'login' ? 'Type the new password first.' : 'Paste the new one first.'; draw(); return; }
      call = (pin) => (full ? ui.send('POST', '/api/vault', withPass({ key, type: s.type, overwrite: true, ...body }, pin)) : ui.send('PATCH', url, withPass({ otp }, pin)));
    }
    try {
      const done = await busy(form.querySelector('[type=submit]'), () => withPin(el, ui, call, { known: typedNow || known() }));
      if (!done) return;
      p.form = '';
      p.error = '';
      p.text = '';
      hide();
      await changed();
      ui.toast(name === 'replace' && (got.value || got.number) ? `${capital(inWords(secret() || s, facts().overview))} is new now` : 'Saved');
      if (got.otp) getCode();
    } catch (err) {
      if (name === 'sites' || name === 'limit') fail(err); else p.error = err?.message || 'Loop could not save this.';
    }
    draw();
  }

  async function del(hit) {
    const s = secret();
    const { overview, uses } = facts();
    const said = inWords(s, overview);
    const app = isOfApp(s) ? appOfSecret(s, overview) : null;
    const users = agents().filter((a) => uses.get(key)?.agents.includes(a.id) || usersOf(s, overview).includes(a));
    if (s.once) { await closeCard(hit, said, users); return; }
    const stops = app ? `${appName(app)} uses it. It stops.` : users.length === 1 ? `${users[0].name} uses it. It stops.` : users.length ? `${names(users.map((a) => a.name))} use it. They stop.` : 'No agent uses it.';
    const ask = s.source ? { text: `Take ${said} from your agents? It stays in 1Password. ${stops}`, yes: 'Take it' } : { text: `Delete ${said}? ${stops}`, yes: 'Delete' };
    if (!(await confirmIn(el, { ...ask, no: 'Cancel' }))) return;
    try {
      await busy(hit, async () => {
        const current = known();
        const done = await withPin(el, ui, (pin) => ui.send('DELETE', url, withPass({}, pin)), {
          text: 'Type your PIN to delete it',
          known: current,
          ask: Boolean(ui.auth.vaultPinSet) && !current,
        });
        if (!done) return;
        const { undo } = done.value || {};
        ui.toast(`${capital(said)} is gone`, undo ? { undo: () => bringBack(undo) } : {});
        await gone();
      });
    } catch (err) { fail(err); }
  }

  /** A card for one payment closes at Privacy.com, and goes out of the Vault. */
  async function closeCard(hit, said, users) {
    const whose = users.length ? `${names(users.map((a) => a.name))} cannot pay with it any more.` : 'No agent uses it.';
    const over = p.card?.closed === true;
    if (!over && !(await confirmIn(el, { text: `Close ${said}? ${whose}`, yes: 'Close it', no: 'Cancel' }))) return;
    try {
      await busy(hit, async () => {
        const current = known();
        const done = await withPin(el, ui, (pin) => ui.send('DELETE', `${PAYMENT}/cards`, withPass({ key }, pin)), {
          text: over ? 'Type your PIN to delete it' : 'Type your PIN to close the card',
          known: current,
        });
        if (!done) return;
        const { closed } = done.value || {};
        ui.toast(over ? `${capital(said)} is gone` : closed ? `${capital(said)} is closed` : `${capital(said)} is out of your Vault. Close it at Privacy.com, too.`);
        await gone();
      });
    } catch (err) { fail(err); }
  }

  /** Undo. A secret on Guard comes back with the PIN only, on the page where the person is then. */
  async function bringBack(id) {
    const page = document.querySelector('.view:not([hidden]) .sh-b') || document.querySelector('.view:not([hidden])') || document.body;
    try {
      const done = await withPin(page, ui, (pin) => ui.send('POST', `/api/removed/${encodeURIComponent(id)}/restore`, withPass({}, pin)), { text: 'Type your PIN to bring it back' });
      if (!done) return;
      ui.toast(done.value?.say || 'It is back');
      await gone();
    } catch (err) { fail(err); }
  }

  acts(el, {
    show: async (hit) => { try { const v = await busy(hit, reveal); if (v) show(v); } catch (err) { fail(err); } },
    copy: async (hit) => {
      if (!p.value && !kept && guarded()) {
        const take = (answer) => copyWhenHere(ui, answer.then(({ value: v }) => (v ? main(v) : '')));
        try { await busy(hit, () => liveValue(take)); } catch (err) { fail(err); }
        return;
      }
      const got = p.value ? Promise.resolve(p.value) : reveal();
      try { await busy(hit, () => copyWhenHere(ui, got.then((v) => (v ? main(v) : '')))); } catch (err) { fail(err); }
    },
    'copy-name': () => ui.copy(key),
    'copy-code': () => ui.copy(p.code?.text || ''),
    'show-code': async (hit) => { try { await busy(hit, liveCode); } catch (err) { fail(err); } },
    'code-off': async (hit) => {
      try {
        if (!(await busy(hit, () => withPin(el, ui, (pin) => ui.send('PATCH', url, withPass({ otp: '' }, pin)), { known: known() })))) return;
        Object.assign(p, { form: '', code: null });
        await changed();
        ui.toast('The one-time code is gone');
      } catch (err) { fail(err); }
      draw();
    },
    open: (hit) => { const part = hit.dataset.part; p.open = p.open === part ? '' : part; draw(); },
    who: (hit) => setWho(hit.dataset.value),
    'all-again': async (hit) => {
      try {
        if (!(await busy(hit, () => withPin(el, ui, (pin) => ui.send('PATCH', url, withPass({ credential: 'org_shared' }, pin)), { known: known() })))) return;
        p.open = 'who';
        await changed();
      } catch (err) { fail(err); }
      draw();
    },
    place: async (hit) => {
      const apps = facts().overview?.mcps || [];
      const argBindings = secret().argBindings.filter((b) => placeOf(b) !== hit.dataset.value && apps.some((m) => m.id === b.connectionId));
      try {
        if (!(await busy(hit, () => withPin(el, ui, (pin) => ui.send('PATCH', url, withPass({ argBindings, ...(argBindings.length ? {} : { kind: null }) }, pin)), { known: known() })))) return;
        await changed();
        ui.toast('Loop asks you again');
      } catch (err) { fail(err); }
      draw();
    },
    mode: (hit) => setMode(hit.dataset.value),
    form: async (hit) => {
      const name = hit.dataset.formName;
      p.error = '';
      if (name === 'replace' && kindOf(secret()) === 'note') {
        try { p.text = p.value || await busy(hit, reveal); } catch (err) { fail(err); return; }
        if (!p.text) return;
      }
      p.form = name;
      draw();
      focus();
    },
    cancel: () => { p.form = ''; p.error = ''; p.text = ''; draw(); },
    delete: del,
    peek,
  });
  el.addEventListener('submit', (e) => { e.preventDefault(); e.stopPropagation(); send(e.target); });
  el.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || !p.form || e.defaultPrevented) return;
    e.preventDefault();
    p.form = '';
    p.text = '';
    draw();
  });

  // The words for what the agent did with it: the call of the app at the same moment, from the log.
  (async () => {
    const use = facts().uses.get(key);
    if (!use?.agentId) return;
    const at = Date.parse(use.at);
    const gap = (e) => Math.abs(Date.parse(e.at) - at);
    try {
      const { entries = [] } = await ui.api(`/api/activity?agent=${encodeURIComponent(use.agentId)}&limit=200`);
      const call = entries.filter((e) => e.method === 'tools/call' && e.connectionId && e.ok !== false && gap(e) < 60000).sort((a, b) => gap(a) - gap(b))[0];
      if (!call || dead) return;
      const did = say(call, facts().overview).text;
      p.did = did[0].toLowerCase() + did.slice(1);
      draw();
    } catch { /* the line has the agent and the time */ }
  })();

  if (secret()?.once) ui.api(`${PAYMENT}?key=${encodeURIComponent(key)}`).then((card) => { p.card = card; draw(); }, () => { /* the panel shows what Loop knows */ });
  kept = value;
  if (value && kindOf(secret()) === 'key') show(value);
  else { p.until = Date.now() + SHOW_MS; if (kept) run(); draw(); }
  getCode();

  return {
    el,
    draw() { draw(); if (!asked) getCode(); },
    /** The person is in the middle of something here. */
    busy: () => Boolean(p.value || p.form),
    destroy() {
      if (dead) return;
      hide();
      Object.assign(p, { form: '', text: '', code: null });
      if (secret()) draw(); else el.replaceChildren(); // the value goes now, the rest when the row is closed
      dead = true;
      clearInterval(timer);
    },
  };
}
