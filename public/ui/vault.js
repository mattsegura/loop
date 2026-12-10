// The Vault: names of secrets, never values. A click on one asks for the PIN, then opens it in place (ui/vault-secret.js).
// #vault the list · #vault/<key> that secret open · #vault?key=<key>&agent=<id> let this agent use it · #vault/add a new
// one (ui/vault-add.js) · #vault?capture=… an agent asks for a key (ui/vault-capture.js).
import { PIN_DIGITS, acts, askField, btn, busy, chip, closeOpen, empty, esc, face, faces, h, need, note, openIn, openRow, paint, pinField, plural, raw, row, sec, secAct, sheet, tile, when, wirePin } from './kit.js';
import { lastUseOf } from './facts.js';
import { holdPin, wrongPin } from './pin.js';
import { frame } from './shell.js';
import { addView } from './vault-add.js';
import { capturePage } from './vault-capture.js';
import { isOpen, lockVault, minutesLeft, minutesText, onVault, openVault, useVault } from './vault-lock.js';
import { onePasswordView } from './vault-1password.js';
import { paymentView } from './vault-payment.js';
import { secretPanel } from './vault-secret.js';
import { saveWho } from './vault-who.js';
import { RULES, UNKNOWN_MODE, inWords, isOfApp, kindOf, logoOf, mayUse, modeOf, rulesOf, subOf, titleOf, usersOf, usesOf } from './vault-words.js';

const LIST = '/api/vault';
const OVERVIEW = '/api/overview';
const POLICIES = '/api/policies';
const USES = '/api/activity?filter=vault&limit=500';
const SECTIONS = [['key', 'Keys'], ['login', 'Logins'], ['card', 'Cards'], ['note', 'Notes']];
const SHORT = 4; // a longer section shows 3 and a "Show more"

const keyed = (key, html) => raw(String(html).replace(/^<([a-z]+)/, `<$1 data-key="${esc(key)}"`));
const addressOf = (key) => `#vault/${encodeURIComponent(key)}`;

let handed = null; // what another page gives the form of a new secret: never in the address
/** Opens the form of a new secret (key, login, card, note), with these values in its fields. */
export function startSecret(ui, part, fields) {
  handed = { fields };
  ui.go(`#vault/add/${part}`);
}

export default async function vault(root, ui, route) {
  if (route.params.get('capture')) return capturePage(root, ui, route.params.get('capture'));

  // `rules` says how the page has `policies` (the rules of the kinds): RULES.loading, .known or .failed. With no
  // rules, a secret that takes the rule of its kind is never shown as open: the page says that it does not know.
  const facts = { secrets: null, overview: null, policies: null, rules: RULES.loading, uses: new Map() };
  const at = { view: '', key: '', part: '' };
  const more = new Set();
  let here = route;
  let panel = null; // the secret that is open: { key, … } of secretPanel()
  let given = null; // the value that the PIN just gave: { key, value }
  let add = null; // the page for a new secret
  let newest = ''; // the secret that the person just added
  let typed = handed; // what the person typed or pasted in the field of the list, or on another page
  handed = null;

  /* ----- the list ----- */

  const useOf = (s) => {
    if (!isOfApp(s)) return facts.uses.get(s.key);
    const use = lastUseOf(s.generatedFor, facts.overview);
    return use && { at: use.at, agents: [use.agentId] };
  };
  const timeOf = (s) => (s.key === newest ? Infinity : Date.parse(useOf(s)?.at || '') || 0);
  const inOrder = (list) => [...list].sort((a, b) => timeOf(b) - timeOf(a) || (Date.parse(b.updatedAt || '') || 0) - (Date.parse(a.updatedAt || '') || 0));

  function rowOf(s) {
    const { overview, policies } = facts;
    const use = useOf(s);
    const agents = (use?.agents || []).map((id) => overview?.agentKeys?.find((a) => a.id === id)).filter(Boolean);
    const mode = modeOf(s, policies); // Guard of the secret itself always shows; the rule of its kind needs `policies`
    return keyed(s.key, row({
      lead: logoOf(s, overview),
      title: titleOf(s, overview),
      sub: subOf(s, { overview, policies, users: usersOf(s, overview) }),
      end: h`${faces(agents)}${mode === 'guard' ? chip('Guard', 'w') : mode === UNKNOWN_MODE ? chip('Rule unknown') : ''}${note(use ? when(use.at) : s.heldBy ? '' : 'Not used yet')}`,
      act: 'secret',
      data: { id: s.key },
      expanded: panel?.key === s.key,
      chev: true,
    }));
  }
  function sectionOf(id, title, list) {
    const all = inOrder(list);
    const cut = all.length > SHORT && !more.has(id) && !all.slice(3).some((s) => s.key === at.key);
    const rows = (cut ? all.slice(0, 3) : all).map(rowOf);
    if (cut) rows.push(keyed(`more:${id}`, row({ lead: tile('more'), title: `Show ${all.length - 3} more`, act: 'more', data: { id }, cls: 'sm', strong: false })));
    return { id, title, count: all.length, rows };
  }
  function sections() {
    const groups = new Map();
    for (const [id, title] of SECTIONS) groups.set(id, { title, list: [] });
    for (const s of facts.secrets) {
      const own = String(s.category || '').trim();
      const id = own ? `group:${own.toLowerCase()}` : kindOf(s);
      if (!groups.has(id)) groups.set(id, { title: own, list: [] });
      groups.get(id).list.push(s);
    }
    return [...groups].filter(([, g]) => g.list.length).map(([id, g]) => sectionOf(id, g.title, g.list));
  }
  /** A link that an agent gave: "Let Codex use the Stripe key?" → { agent, secret }, or null. */
  function askedFor() {
    const id = here.params.get('agent');
    const agent = id && facts.overview?.agentKeys?.find((a) => a.id === id);
    const secret = agent && facts.secrets.find((s) => s.key === here.params.get('key'));
    return secret && !secret.heldBy && !isOfApp(secret) && !mayUse(agent, secret) ? { agent, secret } : null;
  }
  const allowBar = ({ agent, secret }) => keyed('allow', need({
    lead: face(agent, 'mb'),
    title: `Let ${agent.name} use ${inWords(secret, facts.overview)}?`,
    sub: 'It uses the secret by its name. It never sees it.',
    end: h`<span class="BS">${btn('Not now', { kind: 'g', size: 'sm', href: '#vault' })}${btn('Allow', { act: 'allow', size: 'sm' })}</span>`,
  }));
  /** The rules of the kinds are not here, and a secret needs them: the page says so, and reads only them again. */
  function rulesBar() {
    if (facts.rules === RULES.known || !facts.secrets.some((s) => modeOf(s, facts.policies) === UNKNOWN_MODE)) return '';
    const reads = facts.rules === RULES.loading;
    return keyed('rules', need({
      lead: tile('lock'),
      title: reads ? 'Loop reads the rules of your Vault' : 'Loop could not read the rules of your Vault',
      sub: 'A secret can be on Guard and not show it here.',
      end: reads ? '' : btn('Try again', { act: 'rules', size: 'sm' }),
    }));
  }
  function drawList() {
    const noPin = ui.auth.vaultPinOff;
    const open = isOpen();
    const n = facts.secrets.length;
    const asked = askedFor();
    const lockNow = open && !noPin ? secAct('Lock it now', 'lock', { title: `It locks again in ${plural(minutesLeft(), 'minute')}` }) : '';
    paint(root, !n
      ? sheet({ title: 'Your Vault', body: empty({ icon: 'lock', title: 'No secrets yet', text: 'Save a key one time. All your agents can use it.', action: btn('Add the first one', { href: '#vault/add' }) }) })
      : sheet({
        title: `${plural(n, 'secret')}${noPin ? '' : open ? ', unlocked' : ', locked'}`,
        body: h`<div data-key="field">${askField({ placeholder: 'Add a secret, or find one' })}</div>
          ${asked ? allowBar(asked) : ''}
          ${rulesBar()}
          ${sections().map((s, i) => h`${keyed(`head:${s.id}`, sec(s.title, { note: s.count, action: i ? '' : lockNow }))}${keyed(`list:${s.id}`, h`<div class="L">${s.rows}</div>`)}`)}`,
      }));
    panel?.draw();
  }

  /* ----- the secret that is open ----- */

  function openSecret(key) {
    if (panel?.key === key) return;
    const hit = [...root.querySelectorAll('.hit[data-id]')].find((b) => b.dataset.id === key);
    if (!hit) return;
    const value = given?.key === key ? given.value : '';
    given = null;
    const mine = secretPanel(ui, key, {
      facts: () => facts,
      value,
      changed: () => Promise.all([fresh(LIST), fresh(OVERVIEW)]),
      gone: async () => { if (at.key === key) ui.go('#vault'); await fresh(LIST); },
    });
    openRow(hit, () => mine.el, {
      onClose() {
        mine.destroy();
        if (panel?.key !== key) return;
        panel = null;
        if (at.key === key && at.view === 'list') ui.go('#vault'); // Escape closed it
      },
    });
    panel = { ...mine, key };
  }
  const closeSecret = () => { const scope = root.querySelector('.sh-b'); if (scope && openIn(scope)) closeOpen(scope); };

  /* ----- the PIN ----- */

  function drawPin() {
    // The PIN is off and this secret is on Guard: a new PIN needs a fresh sign-in, and Settings asks for it.
    if (ui.auth.vaultPinOff) {
      paint(root, sheet({ title: 'The PIN is off', body: empty({ icon: 'lock', title: 'This secret is on Guard', text: 'Guard needs a PIN. Choose a new one in Settings.', action: btn('Choose a PIN', { href: '#settings/pin' }) }) }));
      return;
    }
    const isNew = !ui.auth.vaultPinSet;
    const say = (text, bad = false) => { const p = root.querySelector('[data-say]'); if (p) { p.textContent = text; p.classList.toggle('n', bad); } };
    paint(root, sheet({
      title: isNew ? 'Choose a PIN' : 'Type your PIN',
      body: h`<div class="P vt-pin"><div class="vt-mid">${pinField(isNew ? PIN_DIGITS : ui.auth.vaultPinDigits)}<p class="Q" data-say role="status">${isNew ? 'Four digits. It opens the Vault and approves Guard.' : `The Vault locks again after ${minutesText()}.`}</p></div><div class="PF"><span>Your agents use a secret by its name. They never see it.</span>${isNew ? '' : h`<a class="lk m z" href="#settings/pin">I forgot my PIN</a>`}</div></div>`,
    }));
    const key = at.key;
    let first = '';
    const reveal = async (pin) => {
      const got = await ui.send('POST', `${LIST}/${encodeURIComponent(key)}/reveal`, pin ? { password: pin } : {}).catch((err) => {
        if (err?.data?.code !== 'vault_source') throw err;
        ui.toast(err.message, { kind: 'err' }); // the PIN is right, but 1Password is locked
      });
      given = got ? { key, value: String(got.value ?? '') } : null;
      openVault(ui, pin);
      show(here);
    };
    const box = wirePin(root, {
      async onDone(pin, api) {
        if (isNew && !first) { first = pin; say('Type it one more time.'); api.clear(); api.focus(); return; }
        if (isNew && pin !== first) { first = ''; api.wrong(); say('The two were not the same. Choose a PIN.', true); return; }
        api.lock(true);
        try {
          if (isNew) {
            await ui.send('POST', '/api/auth/vault-pin', { next: pin });
            Object.assign(ui.auth, { vaultPinSet: true, vaultPinDigits: PIN_DIGITS, vaultPinOff: false });
          }
          await reveal(pin);
        } catch (err) {
          api.lock(false);
          const code = err?.data?.code || '';
          if (code === 'guard_password') { api.wrong(); say(wrongPin(err), true); }
          else if (code === 'guard_no_password') { ui.auth.vaultPinSet = false; root.replaceChildren(); drawPin(); }
          else if (err?.status === 429) holdPin(root.querySelector('.pb'), api, err, say);
          else if (err?.status === 404) { ui.toast('This secret is not in your Vault now.', { kind: 'err' }); ui.go('#vault'); fresh(LIST); }
          else { api.clear(); api.focus(); say(err?.message || 'Loop does not answer. Try again.', true); }
        }
      },
    });
    box.focus();
  }
  /* ----- which of the three is on screen ----- */

  /** Does this secret open with no PIN now? The Vault is unlocked, or the owner has no PIN and it is not on Guard. */
  function opensNow(key) {
    if (!ui.auth.vaultPinOff) return isOpen();
    // With no rules of the kinds the page does not say "on Guard" for what it does not know. Loop itself still
    // refuses to show a secret on Guard with no PIN.
    if (modeOf(facts.secrets.find((s) => s.key === key), facts.policies) === 'guard') return false;
    if (!isOpen()) openVault(ui);
    return true;
  }
  function show(next) {
    here = next;
    const isAdd = next.sub === 'add';
    const key = isAdd || next.params.get('agent') ? '' : next.sub || next.params.get('key') || '';
    const there = !key || facts.secrets.some((s) => s.key === key);
    if (!there) {
      ui.toast('This secret is not in your Vault now.', { kind: 'err' });
      history.replaceState(null, '', '#vault');
    }
    const view = isAdd ? 'add' : key && there && !opensNow(key) ? 'pin' : 'list';
    const part = isAdd ? next.path[1] || 'key' : '';
    const turns = view !== at.view || part !== at.part || (view === 'pin' && key !== at.key);
    const was = at.key;
    Object.assign(at, { view, part, key: there ? key : '' });
    if (turns) {
      closeSecret();
      panel = null;
      add?.leave();
      add = null;
      root.replaceChildren();
      window.scrollTo(0, 0);
    } else if (was !== at.key) closeSecret();
    if (view === 'add') {
      ui.back('Vault', '#vault');
      const saved = async (k, { open = false } = {}) => { newest = k; await Promise.all([fresh(LIST), fresh(OVERVIEW)]); ui.go(open && isOpen() ? addressOf(k) : '#vault'); };
      if (!add && part === '1password') add = onePasswordView(root, ui, { facts: () => facts, changed: () => Promise.all([fresh(LIST), fresh(OVERVIEW)]) });
      else if (!add && part === 'payment') add = paymentView(root, ui, { facts: () => facts, saved });
      else if (!add) add = addView(root, ui, {
        facts: () => facts,
        part,
        typed,
        saved,
        turn: (to, text) => { typed = text; ui.go(`#vault/add/${to}`); },
      });
      typed = null;
    } else ui.back(null);
    dock();
    draw();
    if (view === 'list' && at.key) openSecret(at.key);
  }
  /** The menu: the + is an X while a secret is added, and goes back to the Vault. */
  function dock() {
    const isAdd = at.view === 'add';
    if (root.hidden) return; // not on screen yet: shown() does it
    frame({ nav: isAdd ? 'add' : 'vault', back: isAdd ? { label: 'Vault', href: '#vault' } : null, close: '#vault' });
  }
  function draw() {
    if (!facts.secrets) return;
    if (at.view === 'list') drawList();
    else if (at.view === 'add') add.draw();
    else if (!root.childElementCount) drawPin();
  }

  /* ----- what the page knows ----- */

  const took = {
    [LIST]: (v) => { facts.secrets = v.secrets || []; },
    [OVERVIEW]: (v) => { facts.overview = v; },
    [POLICIES]: (v) => { const got = rulesOf(v, facts.policies); facts.policies = got.policies; facts.rules = got.read; },
    [USES]: (v) => { facts.uses = usesOf(v.entries); },
  };
  const take = (url) => (value) => { took[url](value); if (at.view) draw(); };
  const fresh = async (url) => { const value = await ui.fresh(url); if (ui.isCurrent()) take(url)(value); };
  /**
   * Reads only the rules of the kinds. A read that fails is not "no rules": the page keeps the rules that it had, or
   * it says that it does not know them. → true when the page has the rules.
   */
  async function readRules(read) {
    if (!facts.policies) { facts.rules = RULES.loading; if (at.view) draw(); }
    try { await read(); } catch { took[POLICIES](null); }
    if (ui.isCurrent() && at.view) draw();
    return facts.rules === RULES.known;
  }
  const rest = [OVERVIEW, USES].map((url) => ui.load(url, take(url)).catch(() => {}));
  await Promise.all([ui.load(LIST, take(LIST)), ...rest, readRules(() => ui.load(POLICIES, take(POLICIES)))]);
  if (!ui.isCurrent()) return null;
  show(route);

  ui.onLeave(onVault(() => {
    if (!ui.isCurrent()) return;
    if (!isOpen() && at.view === 'list' && at.key) show(here); // it locked: the secret that was open asks for the PIN
    else if (at.view === 'list') drawList();
  }));
  ui.onLeave(() => { panel?.destroy(); add?.leave(); if (!ui.auth.signedIn) lockVault(); });
  for (const type of ['pointerdown', 'keydown']) root.addEventListener(type, useVault, { passive: true });

  acts(root, {
    secret: (hit) => ui.go(panel?.key === hit.dataset.id ? '#vault' : addressOf(hit.dataset.id)),
    more: (hit) => { more.add(hit.dataset.id); draw(); },
    allow: async (hit) => {
      const { agent, secret } = askedFor() || {};
      if (!agent) return;
      const ids = new Set(usersOf(secret, facts.overview).map((a) => a.id)).add(agent.id);
      try {
        if (!(await busy(hit, () => saveWho(ui, hit.closest('.sh-b'), [{ ...secret }], ids)))) return;
        ui.toast(`${agent.name} can use ${inWords(secret, facts.overview)}`);
        await Promise.all([fresh(LIST), fresh(OVERVIEW)]);
        if (ui.isCurrent() && askedFor() === null) ui.go('#vault');
      } catch (err) { ui.toast(err?.message || 'Loop could not save this.', { kind: 'err' }); }
    },
    rules: async (hit) => { if ((await busy(hit, () => readRules(() => fresh(POLICIES)))) === false) ui.toast('Loop does not answer. Try again.', { kind: 'err' }); },
    lock: () => { if (at.key) { history.replaceState(null, '', '#vault'); here = { ...here, sub: '', params: new URLSearchParams(), hash: '#vault' }; at.key = ''; closeSecret(); } lockVault(); drawList(); },
  });
  // The field of the list is the door to a new secret: there it finds and adds. What was typed or pasted goes along
  // (never in the address: it can be a secret).
  const isField = (e) => at.view === 'list' && e.target instanceof Element && e.target.closest('.af');
  root.addEventListener('click', (e) => { if (isField(e)) ui.go('#vault/add'); });
  root.addEventListener('paste', (e) => {
    if (!isField(e)) return;
    e.preventDefault();
    typed = { text: e.clipboardData.getData('text'), pasted: true };
    ui.go('#vault/add');
  });
  root.addEventListener('input', (e) => {
    if (!isField(e)) return;
    typed = { text: e.target.value };
    e.target.value = '';
    ui.go('#vault/add');
  });

  return {
    refresh(kinds) {
      const has = (...names) => names.some((name) => kinds.has(name) || kinds.has('all'));
      // The rules of the kinds are read again when they changed, and also when the page does not have them yet.
      const rules = has('policies') || (facts.rules === RULES.failed && has('vault')) ? [readRules(() => fresh(POLICIES))] : [];
      return Promise.all([...[has('vault') && LIST, has('vault', 'agents', 'apps') && OVERVIEW, has('vault', 'activity') && USES].filter(Boolean).map(fresh), ...rules]);
    },
    route(next) {
      if (next.params.get('capture') || !facts.secrets) return false;
      show(next);
      return true;
    },
    busy: () => Boolean(panel?.busy() || add?.busy() || root.querySelector('.pb > .on')),
    shown() {
      dock();
      root.querySelector('.pb input')?.focus({ preventScroll: true });
    },
    destroy() {},
  };
}
