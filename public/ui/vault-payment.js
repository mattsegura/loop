// A card for one payment (#vault/add/payment): the person's own account at Privacy.com makes it, one agent pays with it
// one time, and then it closes (lib/card-maker.mjs). The first time, Loop asks for the key of that account.
import { agentsOf } from './facts.js';
import { acts, btn, busy, choices, confirmIn, empty, face, field, h, icon, lk, paint, sheet } from './kit.js';
import { withPin } from './pin.js';
import { NO_MANAGER, peek, secretField, valuesIn } from './vault-forms.js';
import { openVault, vaultPin } from './vault-lock.js';
import { saveWho } from './vault-who.js';
import { isSite, sinksFrom } from './vault-words.js';

export const PAYMENT = '/api/vault/sources/privacy';
const ITS_KEY = 'https://app.privacy.com/account#privacy-api';
const dollarsOf = (text) => Number(String(text).replace(/[$,\s]/g, '')) || 0;
export const money = (n) => `$${n.toLocaleString('en-US', n % 1 ? { minimumFractionDigits: 2 } : {})}`;

/** paymentView(root, ui, { facts, saved }) → { draw, busy, leave }, as addView() of ui/vault-add.js. */
export function paymentView(root, ui, { facts, saved }) {
  const v = { state: '', payer: '', site: '', dollars: '', open: false, error: '' };
  let dead = false;
  const agents = () => agentsOf(facts().overview).filter((a) => a.enabled !== false);
  const payer = () => agents().find((a) => a.id === v.payer) || agents()[0];

  /* ----- how it looks ----- */

  const picture = () => h`<div class="vt-card" aria-hidden="true"><div><i>Loop</i><b>${dollarsOf(v.dollars) ? money(dollarsOf(v.dollars)) : ''}</b></div><p>•••• •••• •••• ••••</p><div><span>${payer() ? `For ${payer().name}` : ''}</span><span>One payment</span></div></div>`;
  const card = (fields, foot) => h`<div class="P vt-cap" data-key="${v.state}"><div class="vt-once">${picture()}<div>${fields}${v.error ? h`<p class="er" role="alert">${v.error}</p>` : ''}</div></div><div class="PF">${foot}</div></div>`;

  function keyForm() {
    return card(h`${secretField({ label: 'Your key from Privacy.com', placeholder: 'Paste it here', focus: true })}
        <p class="Q vt-mt">Privacy.com makes the card, and the money comes from your account there. Its key is in your account, under “Privacy API”. It needs a paid plan.</p>
        <p class="vt-mt"><a class="lk" href="${ITS_KEY}" target="_blank" rel="noopener noreferrer">Open Privacy.com</a></p>`,
    h`<span>Loop makes a card only when you say so.</span>${btn('Connect', { act: 'connect', kind: 'z' })}`);
  }
  const noAgents = () => empty({ icon: 'card', title: 'You have no agents yet', text: 'Add the agent that pays with the card.', action: btn('Add an agent', { href: '#agents/add' }) });
  function cardForm() {
    const who = payer();
    return h`${card(h`<div class="FD"><s>Who pays with it</s><button type="button" class="IN vt-by" data-act="payer" aria-label="Who pays with it: ${who.name}" aria-expanded="${String(v.open)}">${face(who)}<span>${who.name}</span>${icon('down')}</button></div>
        ${v.open ? h`<div class="vt-rows vt-by-rows" data-key="payer">${choices(agents().map((a) => [a.id, a.name, '', face(a)]), who.id, 'pick')}</div>` : ''}
        ${field({ label: 'Where', name: 'site', value: v.site, placeholder: 'Every shop', mode: 'url', data: NO_MANAGER })}
        <div class="FD"><label><span>Up to</span><span class="IN"><span aria-hidden="true">$</span><input name="dollars" value="${v.dollars}" placeholder="50" inputmode="numeric" autocomplete="off" maxlength="6" data-focus></span></label></div>`,
    h`<span>The money comes from your account at Privacy.com. Then the card closes.</span>${btn('Make the card', { act: 'make', kind: 'z' })}`)}
      <p class="Q c">${lk('Disconnect Privacy.com', 'disconnect', { kind: 'm' })}</p>`;
  }
  function draw() {
    if (dead || !v.state) return;
    paint(root, sheet({ title: 'A card for one payment', sub: 'An agent pays with it, and never gets the number of your own card.', body: !payer() ? noAgents() : v.state === 'key' ? keyForm() : cardForm() }));
  }
  function turn(state, error = '') {
    if (dead) return;
    Object.assign(v, { state, error, open: false });
    root.replaceChildren();
    draw();
    root.querySelector('[data-focus]')?.focus({ preventScroll: true });
  }

  /* ----- what it does ----- */

  function wrong(err) {
    if (['card_bad_key', 'card_no_key'].includes(err?.data?.code)) turn('key', err.message);
    else { v.error = err?.message || 'Loop could not make the card.'; draw(); }
  }
  async function connect(hit) {
    const apiKey = valuesIn(root).value.trim();
    v.error = apiKey ? '' : 'Paste the key first.';
    draw();
    if (!apiKey) return;
    try {
      await busy(hit, () => ui.send('POST', PAYMENT, { apiKey }));
      turn('card');
    } catch (err) { wrong(err); }
  }
  async function make(hit) {
    const who = payer();
    const dollars = dollarsOf(v.dollars);
    const sites = sinksFrom(v.site);
    const bad = sites.find((site) => !isSite(site));
    v.error = !Number.isInteger(dollars) || dollars < 1 ? 'Type how much the agent can pay, in whole dollars.' : bad ? `“${bad.replace(/^https:\/\//, '')}” is not a site.` : '';
    draw();
    if (v.error) return;
    const host = root.querySelector('.P');
    try {
      await busy(hit, async () => {
        const currentPin = vaultPin();
        const done = await withPin(host, ui, async (pin) => {
          const got = await ui.send('POST', `${PAYMENT}/cards`, { dollars, allowedSinks: sites, memo: `${who.name}, from Loop`, ...(pin ? { password: pin } : {}) });
          if (pin) openVault(ui, pin); // the Vault is open now, as after each PIN
          return got.secret;
        }, { text: 'Type your PIN to make the card', known: currentPin, ask: Boolean(ui.auth.vaultPinSet) && !currentPin });
        if (!done) return;
        const problem = await saveWho(ui, host, [done.value], new Set([who.id])).then(() => null, (err) => err);
        await saved(done.value.key, { open: true });
        if (problem) ui.toast(`The card is in your Vault, but ${who.name} cannot use it yet. ${problem.message || ''}`, { kind: 'err' });
        else ui.toast(`${who.name} can pay with it one time, up to ${money(dollars)}`);
      });
    } catch (err) { wrong(err); }
  }

  const off = [acts(root, {
    connect,
    make,
    peek,
    payer: () => { v.open = !v.open; draw(); },
    pick: (hit) => { v.payer = hit.dataset.value; v.open = false; draw(); root.querySelector('[data-act=payer]').focus({ preventScroll: true }); },
    disconnect: async (hit) => {
      if (!(await confirmIn(root.querySelector('.P'), { text: 'Disconnect Privacy.com? The cards that Loop made still work.', yes: 'Disconnect', no: 'Cancel' }))) return;
      try { await busy(hit, () => ui.send('DELETE', PAYMENT)); turn('key'); } catch (err) { wrong(err); }
    },
  })];
  const on = (type, fn) => { root.addEventListener(type, fn); off.push(() => root.removeEventListener(type, fn)); };
  on('input', (e) => {
    const { name, value } = e.target;
    if (name === 'site') v.site = value;
    if (name === 'dollars') { v.dollars = value; draw(); }
  });
  on('keydown', (e) => {
    if (e.key !== 'Enter' || e.isComposing || e.target.nodeName !== 'INPUT' || e.target.closest('.PS')) return;
    e.preventDefault();
    root.querySelector('[data-act=make], [data-act=connect]')?.click();
  });

  ui.api(PAYMENT).then((got) => turn(got.connected ? 'card' : 'key'), (err) => { if (!dead) ui.toast(err?.message || 'Loop does not answer. Try again.', { kind: 'err' }); });
  return {
    draw,
    busy: () => Boolean([...root.querySelectorAll('input[name]')].some((i) => i.value) || root.querySelector('[data-strip], [data-busy]')),
    leave() {
      dead = true;
      for (const stop of off) stop();
      for (const i of root.querySelectorAll('input')) i.value = '';
    },
  };
}
