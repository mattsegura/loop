// Settings, Security: the PIN of the Vault, the passkeys and the two-factor sign-in of an account, what Loop does before an
// agent acts, where you are signed in, and the switch that stops all agents.
import { PIN_DIGITS, attrs, btn, confirmIn, field, h, kv, lk, names, pinField, plural, PRIVATE, tile, toggle, when, wirePin } from './kit.js';
import { askPin, makePin, withPin, wrongPin } from './pin.js';
import { editLine, foot, keyed, opened, pick, say, short, thisPlace } from './settings-parts.js';
import { authProblem } from './settings-you.js';
import { MINUTES, lockVault, minutesText, setVaultMinutes, vaultMinutes } from './vault-lock.js';

/* ---------- the PIN ---------- */

const FRESH_MS = 10 * 60 * 1000; // Loop wants a sign-in younger than this before a forgotten PIN can be replaced

const PIN_STEPS = {
  current: { text: 'Type your PIN', sub: 'The one that you have now.' },
  next: { text: 'Choose a new PIN', sub: 'Four digits. It opens the Vault, and it says yes to Guard.' },
  again: { text: 'Type it one more time', sub: '' },
};

export function pinRow(app) {
  const { ui } = app;
  let step = null; // { at: 'current' | 'password' | 'next' | 'again' | 'fresh', forgot, current, password, next, line, bad }
  const show = (next) => {
    step = next;
    app.draw();
    if (!step) app.root.querySelector('[data-act="pin-change"], [data-act="pin-make"]')?.focus({ preventScroll: true });
  };
  const again = (line) => show({ ...step, at: 'next', next: '', line, bad: true });
  const fresh = () => {
    const signedIn = Date.parse(ui.getAuthClient()?.session?.createdAt) || Number(ui.getAuthClient()?.session?.createdAt) || 0;
    show({ forgot: true, at: ui.inAccount() ? (Date.now() - signedIn > FRESH_MS ? 'fresh' : 'next') : 'password' });
  };

  async function typed(pin, box) {
    if (step.at === 'current') { show({ ...step, at: 'next', current: pin, line: '', bad: false }); return; }
    if (step.at === 'next') { show({ ...step, at: 'again', next: pin, line: '', bad: false }); return; }
    if (pin !== step.next) { again('The two were not the same.'); return; }
    box.lock(true);
    try {
      const done = step.forgot
        ? await ui.send('POST', '/api/auth/vault-pin/reset', { next: pin, ...(step.password ? { password: step.password } : {}) })
        : await ui.send('POST', '/api/auth/vault-pin', { current: step.current, next: pin });
      Object.assign(ui.auth, { vaultPinSet: true, vaultPinDigits: PIN_DIGITS, vaultPinOff: false });
      lockVault();
      show(null);
      const ended = Number(done?.cancelledGuardRequests) || 0;
      ui.toast(ended ? `You have a new PIN. ${plural(ended, 'question')} of your agents ended.` : 'You have a new PIN');
    } catch (err) {
      if (err.data?.code === 'fresh_sign_in') show(ui.inAccount() ? { at: 'fresh', forgot: true } : { at: 'password', forgot: true, line: 'That is not your password.', bad: true });
      else if (!step.forgot && (err.status === 401 || err.status === 429)) show({ at: 'current', line: err.status === 401 ? wrongPin(err) : err.message, bad: true });
      else again(err.message);
    }
  }

  const stepLine = () => {
    if (step.at === 'fresh') {
      return h`<div class="KV nb set-tall" data-key="pin:fresh">${say({ icon: 'key', title: "Confirm it's you", text: 'Sign in again, and Loop brings you back here. Then you have 10 minutes to choose a new PIN.', end: h`${btn('Sign in again', { act: 'pin-fresh', size: 'sm' })}${btn('Cancel', { act: 'pin-close', kind: 'g', size: 'sm' })}` })}</div>`;
    }
    if (step.at === 'password') {
      return h`<div class="KV nb set-tall" data-key="pin:password"><form class="set-fm ${PRIVATE}" data-form="pin-password" novalidate>
        ${field({ label: 'Your password', name: 'password', type: 'password', hint: 'The one that opens this Loop.', error: step.bad ? step.line : '', data: { focus: true } })}
        <div class="BS">${btn('Go on', { type: 'submit', size: 'sm' })}${btn('Cancel', { act: 'pin-close', kind: 'g', size: 'sm' })}</div></form></div>`;
    }
    const { text, sub } = PIN_STEPS[step.at];
    return h`<div class="PS set-ps ${PRIVATE}" role="group" aria-label="${text}" data-key="pin:${step.at}"><div class="PS-t"><b>${text}</b><s class="${step.bad ? 'n' : ''}" role="status">${step.line || sub}</s></div>${pinField(step.at === 'current' ? ui.auth.vaultPinDigits : PIN_DIGITS, text)}<div class="PS-e"><button type="button" class="J close" data-act="pin-close" aria-label="Close"></button></div></div>`;
  };

  return {
    name: 'pin',
    row: () => ({ lead: tile('key'), title: 'Vault PIN', value: ui.auth.vaultPinSet ? short(`Asks again after ${minutesText()}`, minutesText()) : ui.auth.vaultPinOff ? 'Off' : 'Not chosen yet' }),
    panel: () => opened(h`
      ${step ? stepLine()
        : ui.auth.vaultPinSet ? kv('Your PIN', h`<b>${plural(ui.auth.vaultPinDigits, 'digit')}</b>${lk('Change it', 'pin-change')}`, { first: true })
          : kv(ui.auth.vaultPinOff ? 'The PIN is off' : 'You have no PIN yet', lk('Choose one', 'pin-make'), { first: true })}
      ${ui.auth.vaultPinOff ? '' : kv('Loop asks again after', pick('Loop asks again after', 'vault-minutes', MINUTES, vaultMinutes()))}
      ${ui.auth.vaultPinSet && !step?.forgot ? foot(lk('I forgot my PIN', 'pin-forgot', { kind: 'm' }), step ? '' : lk('Turn the PIN off', 'pin-off', { kind: 'm' })) : ''}`),
    drawn: (host) => {
      const boxes = host.querySelector('.set-ps .pb:not([data-on])');
      if (!boxes) return;
      boxes.dataset.on = '';
      const box = wirePin(boxes, { onDone: typed });
      box.focus();
      if (step?.bad) boxes.classList.add('er');
    },
    closed: () => { step = null; },
    acts: {
      'pin-change': () => show({ at: 'current' }),
      'pin-make': async () => {
        if (ui.auth.vaultPinOff) { fresh(); return; }
        if (await makePin(app.panel(), ui)) ui.toast('You have a PIN');
        app.draw();
      },
      'pin-forgot': fresh,
      'pin-off': async () => {
        if (!(await confirmIn(app.panel(), { text: 'Turn the PIN off? Then anybody at your computer can open the Vault.', yes: 'Turn it off', no: 'Cancel' }))) return;
        try {
          if (!(await askPin(app.panel(), ui, { onPin: (pin) => ui.send('POST', '/api/auth/vault-pin/off', { password: pin }) }))) return;
          Object.assign(ui.auth, { vaultPinSet: false, vaultPinOff: true });
          lockVault();
          ui.toast('The PIN is off');
        } catch (err) { ui.toast(err.message, { kind: 'err' }); }
        app.draw();
      },
      'pin-close': () => show(null),
      'pin-fresh': (hit) => {
        ui.signOut(hit);
        try { sessionStorage.setItem('loop_post_login_hash', '#settings/pin'); } catch { /* then Loop opens Home */ }
      },
    },
    forms: {
      'pin-password': (form) => {
        const password = form.elements.password.value;
        if (password) show({ forgot: true, at: 'next', password });
        else show({ ...step, line: 'Type your password.', bad: true });
      },
    },
    changes: {
      'vault-minutes': (select) => { setVaultMinutes(select.value); app.draw(); },
    },
  };
}

/* ---------- passkeys ---------- */

const PASSKEY_NAME_MAX = 60;
const PASSKEY_ADD = 'Sign in with your face, your fingerprint or your screen lock';
const NO_PASSKEYS = 'This browser cannot make a passkey. Try a newer one.';
const NOT_SAVED = 'This did not work. Try again.';

/** The account that is signed in (Better Auth). A Loop of a computer has none. */
const accountOf = (ui) => (ui.inAccount() ? ui.getAuthClient()?.user || null : null);

/**
 * What a problem with a passkey is, from the sign-in service (Better Auth) or from the browser:
 * quiet (the person closed the question), fresh (the service wants a new sign-in first), line (words for the panel), other.
 */
function passkeyProblem(err) {
  const body = err?.data || err?.body || err?.error || {};
  const code = String(err?.code || body.code || '').toUpperCase();
  const kinds = [String(err?.name || ''), String(err?.cause?.name || '')];
  const is = (...names) => names.some((name) => kinds.includes(name));
  if (/SESSION_(?:IS_)?NOT_FRESH|FRESH_SESSION|REVERIFICATION/.test(code)) return { kind: 'fresh' };
  if (is('AbortError', 'NotAllowedError') || /CANCEL|ABORT/.test(code)) return { kind: 'quiet' };
  if (is('NotSupportedError') || /NOT_SUPPORTED/.test(code)) return { kind: 'line', text: NO_PASSKEYS };
  if (is('InvalidStateError') || /PREVIOUSLY_REGISTERED|ALREADY_(EXISTS|REGISTERED)/.test(code)) return { kind: 'line', text: 'This device has a passkey for Loop already.' };
  return { kind: 'other', text: authProblem(err, NOT_SAVED) };
}

/** "Added 3 days ago", or only "3 days ago" on a phone. */
function passkeyAdded(passkey) {
  const text = when(+new Date(passkey.createdAt));
  if (!text) return '';
  return short(`Added ${text === 'Now' || text === 'Yesterday' ? text.toLowerCase() : text}`, text);
}

export function passkeysRow(app) {
  const { ui } = app;
  const NONE = { edit: '', bad: '', fresh: false, line: '' };
  let state = NONE; // edit: the id of the passkey that gets a name, bad: why the name did not work, fresh: the service wants a new sign-in, line: why Loop added none
  const user = () => accountOf(ui);
  const madeAt = (p) => +new Date(p.createdAt) || 0;
  const all = () => [...(user()?.passkeys || [])].sort((a, b) => madeAt(b) - madeAt(a));
  const one = (id) => all().find((p) => p.id === id) || null;
  const nameOf = (p) => p.name || 'Passkey';
  const can = () => typeof window.PublicKeyCredential !== 'undefined' && typeof user()?.createPasskey === 'function';
  const reload = async () => { try { await user()?.reload?.(); } catch { /* the list that the page has stays */ } };
  if (user() && typeof user().loadPasskeys === 'function') {
    user().loadPasskeys().then(() => { if (ui.isCurrent()) app.draw(); }).catch(() => {});
  }
  const show = (next = {}) => { state = { ...NONE, ...next }; app.draw(); };
  const focus = (selector) => (app.panel()?.querySelector(selector) || app.root.querySelector('.hit[data-row="passkeys"]'))?.focus({ preventScroll: true });
  const focusAdd = () => focus('[data-act="passkey-add"]');

  /** What a change that did not work shows: a new sign-in, a line in the panel, or a toast. Nothing when the person closed the question. */
  function failed(err) {
    const why = passkeyProblem(err);
    if (why.kind === 'fresh') show({ fresh: true });
    else if (why.kind === 'line') show({ line: why.text });
    else {
      show();
      if (why.kind === 'other') ui.toast(why.text, { kind: 'err' });
    }
  }

  const link = (label, act, p, kind = '') => h`<button type="button" class="lk ${kind}" data-act="${act}" data-id="${p.id}" aria-label="${label} ${nameOf(p)}">${label}</button>`;
  const passkeyLine = (p, first) => (state.edit === p.id
    ? editLine({ name: 'passkey-name', label: 'Name', value: nameOf(p), start: p.name || '', open: true, first, max: PASSKEY_NAME_MAX, placeholder: 'My Mac', bad: state.bad })
    : h`<div class="KV ${first ? 'nb' : ''}" data-key="passkey:${p.id}"><s>${nameOf(p)}</s><b>${passkeyAdded(p)}</b>${link('Rename', 'passkey-rename', p)}${link('Remove', 'passkey-remove', p, 'm')}</div>`);
  const addLine = (first) => h`<div class="KV ${first ? 'nb' : ''}" data-key="passkeys:add"><s role="status">${can() ? state.line || PASSKEY_ADD : NO_PASSKEYS}</s>${can() ? lk('Add a passkey', 'passkey-add') : ''}</div>`;
  const freshLine = () => h`<div class="KV nb set-tall" data-key="passkeys:fresh">${say({ icon: 'lock', title: "Confirm it's you", text: 'Sign in again, and Loop brings you back here to change your passkeys.', end: h`${btn('Sign in again', { act: 'passkey-fresh', size: 'sm' })}${btn('Cancel', { act: 'passkey-close', kind: 'g', size: 'sm' })}` })}</div>`;

  return {
    name: 'passkeys',
    row: () => {
      if (!user()) return null; // a Loop of a computer has no passkeys
      const count = all().length;
      return { lead: tile('lock'), title: 'Passkeys', value: count ? plural(count, 'passkey') : 'None yet' };
    },
    panel: () => {
      const list = all();
      return opened(h`
        ${state.fresh ? freshLine() : ''}
        ${list.map((p, i) => passkeyLine(p, !i && !state.fresh))}
        ${addLine(!list.length && !state.fresh)}
        <p class="Q set-note">A passkey signs you in with no password.</p>`);
    },
    opened: async () => {
      if (typeof user()?.reload !== 'function') return;
      await reload();
      if (ui.isCurrent()) app.draw();
    },
    closed: () => { state = NONE; },
    edit: (what) => { // Escape, or the cross of the field
      if (what) return;
      const id = state.edit;
      show();
      focus(`[data-act="passkey-rename"][data-id="${CSS.escape(id)}"]`);
    },
    acts: {
      'passkey-add': (hit) => app.busy(hit, async () => {
        const account = user();
        if (!account || !can()) { show(); return; } // the panel says that this browser has none
        try {
          await account.createPasskey();
          await reload();
          show();
          ui.toast('Passkey added');
        } catch (err) { failed(err); }
      }),
      'passkey-rename': (hit) => show({ edit: hit.dataset.id }),
      'passkey-remove': async (hit) => {
        const passkey = one(hit.dataset.id);
        if (!passkey || !await confirmIn(app.panel(), { text: `Remove ${passkey.name ? `the passkey ${passkey.name}` : 'this passkey'}? You cannot sign in with it then.` })) return;
        await app.busy(hit, async () => {
          try {
            await user().deletePasskey(passkey.id);
            show();
            ui.toast('Passkey removed');
          } catch (err) { failed(err); }
        });
        if (!app.panel()?.contains(document.activeElement)) focusAdd(); // the line that had the focus is gone
      },
      'passkey-close': () => { show(); focusAdd(); },
      'passkey-fresh': (hit) => {
        ui.signOut(hit);
        try { sessionStorage.setItem('loop_post_login_hash', '#settings/passkeys'); } catch { /* then Loop opens Home */ }
      },
    },
    forms: {
      'passkey-name': async (form) => {
        const id = state.edit;
        const passkey = one(id);
        const name = form.elements.value.value.trim();
        if (!passkey) { show(); return; }
        if (!name) { show({ edit: id, bad: 'Type a name.' }); return; }
        try {
          if (name !== passkey.name) {
            await app.busy(form.querySelector('[type=submit]'), () => user().updatePasskey(passkey.id, name));
            ui.toast('Passkey renamed');
          }
          show();
          focus(`[data-act="passkey-rename"][data-id="${CSS.escape(id)}"]`);
        } catch (err) {
          const why = passkeyProblem(err);
          if (why.kind === 'fresh') show({ fresh: true });
          else show({ edit: id, bad: why.text || NOT_SAVED });
        }
      },
    },
  };
}

/* ---------- two-factor sign-in ---------- */

const TOTP_DIGITS = 6; // the code that an authenticator app shows
const TWO_ABOUT = 'Use an authenticator app (like 1Password, Apple Passwords, or Google Authenticator) for an extra check when signing in.';

/** The setup key in the address that an authenticator app reads ("otpauth://totp/Loop:you?secret=ABCD…"). '' when it has none. */
function setupKeyOf(totpURI) {
  try { return new URL(totpURI).searchParams.get('secret') || ''; } catch { return ''; }
}
/** Why the code of the app did not work. The service answers a wrong code with 401, the same as "you are signed out". */
const totpProblem = (err) => (Number(err?.status || err?.statusCode) === 401 && !/SESSION|COOKIE/i.test(String(err?.code || '')) ? 'This is not the code.' : authProblem(err));
/** "ABCD EFGH IJKL": a long key in groups, for a person who types it. */
const inFours = (key) => String(key).replace(/(.{4})(?=.)/g, '$1 ');

export function twoFactorRow(app) {
  const { ui } = app;
  const NONE = { at: '', key: '', codes: [], bad: '', line: '' };
  let state = NONE; // at: setup (the key and the first code) or codes (new backup codes), bad: why the code did not work, line: why a step did not start
  const user = () => accountOf(ui);
  const on = () => Boolean(user()?.twoFactorEnabled);
  const reload = async () => { try { await user()?.reload?.(); } catch { /* what the page has stays */ } };
  const show = (next = {}) => { state = { ...NONE, ...next }; app.draw(); };
  const codesOf = (answer) => (Array.isArray(answer?.backupCodes) ? answer.backupCodes : []).map((code) => String(code)).filter(Boolean);

  const problem = () => (state.line ? h`<p class="er set-note" role="alert">${state.line}</p>` : '');
  const copyCodes = () => btn('Copy backup codes', { act: 'copy', kind: 'o', size: 'sm', data: { text: state.codes.join('\n') } });
  const codeList = () => h`<code class="${PRIVATE} mo GR tt c5 m2">${state.codes.map((code) => h`<span>${code}</span>`)}</code>`;

  const offView = () => h`
    <div class="KV nb set-tall" data-key="two:off">${say({ icon: 'key', title: 'Two-factor sign-in is off', text: TWO_ABOUT, end: btn('Turn on two-factor', { act: 'two-on', size: 'sm' }) })}${problem()}</div>`;

  const setupView = () => h`
    <div class="KV nb set-tall" data-key="two:setup">${say({ icon: 'key', title: 'Add Loop to your authenticator app', text: 'Type or paste this setup key in the app.' })}</div>
    <div class="KV ${PRIVATE}" data-key="two:key"><s>Setup key</s><b class="mo">${inFours(state.key)}</b>${btn('Copy', { act: 'copy', kind: 'o', size: 'sm', data: { text: state.key } })}</div>
    ${state.codes.length ? h`<div class="KV set-tall" data-key="two:backup">${say({ icon: 'lock', title: 'Keep your backup codes', text: 'Each code signs you in one time when you do not have the app.', end: copyCodes() })}${codeList()}</div>` : ''}
    <div class="KV set-tall" data-key="two:check">${say({ icon: 'shield', title: 'Type the code from the app', text: `The app shows ${TOTP_DIGITS} digits for Loop.` })}
      <form class="set-ed set-ed-l ${PRIVATE}" data-form="two-code" novalidate><span class="IN ${state.bad ? 'er' : ''}"><input name="value" type="text" inputmode="numeric" pattern="[0-9 ]*" maxlength="8" placeholder="The code" autocomplete="one-time-code" aria-label="The code from your authenticator app"${attrs({ 'data-focus': state.bad ? '' : null })}></span>${btn('Turn it on', { type: 'submit', size: 'sm' })}${btn('Cancel', { act: 'edit-close', kind: 'g', size: 'sm' })}${state.bad ? h`<p class="er" role="alert">${state.bad}</p>` : ''}</form></div>`;

  const onView = () => h`
    ${kv('Two-factor sign-in', h`<b>On</b>`, { first: true })}
    ${state.at === 'codes'
      ? h`<div class="KV set-tall" data-key="two:new">${say({ icon: 'lock', title: 'Your new backup codes', text: 'The old codes do not work now. Keep these in a safe place.', end: h`${copyCodes()}${btn('Done', { act: 'two-done', kind: 'g', size: 'sm' })}` })}${codeList()}</div>`
      : keyed('two:codes', kv('Backup codes', lk('New backup codes', 'two-codes')))}
    ${problem()}
    ${foot(lk('Turn off', 'two-off', { kind: 'rd' }))}`;

  return {
    name: 'twoFactor',
    row: () => (user() ? { lead: tile('key'), title: 'Two-factor sign-in', value: on() ? 'On' : 'Off' } : null), // a Loop of a computer has none
    panel: () => opened(on() ? onView() : state.at === 'setup' ? setupView() : offView()),
    opened: async () => {
      if (typeof user()?.reload !== 'function') return;
      await reload();
      if (ui.isCurrent()) app.draw();
    },
    closed: () => { state = NONE; },
    edit: (what) => { if (!what) show(); }, // Escape, or Cancel: the key that Loop made is not used
    acts: {
      'two-on': (hit) => app.busy(hit, async () => {
        const account = user();
        if (!account) return;
        try {
          const made = await account.enableTwoFactor({ method: 'totp' });
          const key = setupKeyOf(made?.totpURI);
          if (!key) throw new Error(NOT_SAVED);
          show({ at: 'setup', key, codes: codesOf(made) });
        } catch (err) { show({ line: authProblem(err) }); }
      }),
      'two-codes': (hit) => app.busy(hit, async () => {
        const account = user();
        if (!account) return;
        try {
          const codes = codesOf(await account.generateBackupCodes());
          if (!codes.length) throw new Error(NOT_SAVED);
          show({ at: 'codes', codes });
        } catch (err) { show({ line: authProblem(err) }); }
      }),
      'two-done': () => show(),
      'two-off': async (hit) => {
        if (!user() || !await confirmIn(app.panel(), { text: 'Turn two-factor sign-in off? Loop does not ask for a code from the app then.', yes: 'Turn it off', no: 'Cancel' })) return;
        await app.busy(hit, async () => {
          try {
            await user().disableTwoFactor();
            if (on()) await reload();
            show();
            ui.toast('Two-factor sign-in is off');
          } catch (err) { show({ line: authProblem(err) }); }
        });
      },
    },
    forms: {
      'two-code': async (form) => {
        const code = form.elements.value.value.replace(/\D/g, '');
        if (!user() || state.at !== 'setup') { show(); return; }
        if (code.length !== TOTP_DIGITS) { show({ ...state, bad: code ? `The code has ${TOTP_DIGITS} digits.` : 'Type the code.' }); return; }
        try {
          await app.busy(form.querySelector('[type=submit]'), async () => {
            await user().verifyTotp(code);
            if (!on()) await reload();
          });
          show();
          ui.toast('Two-factor sign-in is on');
        } catch (err) { show({ ...state, bad: totpProblem(err) }); }
      },
    },
  };
}

/* ---------- before an agent acts ---------- */

const MODES = [['auto', 'Allow'], ['always_ask', 'Ask me'], ['guard', 'Guard']];
const RANK = { auto: 0, always_ask: 1, guard: 2 };
const stricter = (a, b) => (RANK[a] >= RANK[b] ? a : b);

const RULES = [
  { id: 'look', label: 'Look at things', patch: (m) => ({ default: m }) },
  { id: 'change', label: 'Add and change things', kinds: ['write', 'unmarked'] },
  { id: 'delete', label: 'Delete things', kinds: ['destructive'] },
  { id: 'pay', label: 'Spend money', kinds: ['payment'] },
  { id: 'loop', label: 'Change Loop', patch: (m) => ({ actions: { delete: m, add_local: m === 'guard' ? m : null, repoint: m === 'guard' ? m : null } }) },
];
const patchOf = (rule, mode) => rule.patch?.(mode) || { toolKinds: Object.fromEntries(rule.kinds.map((k) => [k, mode])) };

/** What each rule does now. A rule is never softer than "Look at things", which counts for everything. */
function modesOf(policies) {
  const base = RANK[policies?.default] === undefined ? 'auto' : policies.default;
  const out = {};
  for (const { id, kinds = [] } of RULES) out[id] = kinds.reduce((mode, kind) => stricter(mode, policies?.toolKinds?.[kind] || 'auto'), base);
  out.loop = base === 'guard' ? base : policies?.actions?.delete || base;
  return out;
}
/** The softest choice that a rule has. */
const floorOf = (id, modes) => (id === 'look' ? 'auto' : id === 'loop' ? (modes.look === 'guard' ? 'guard' : 'auto') : modes.look);

function rulesText(modes) {
  if (modes.look !== 'auto') return short('Loop asks you about everything', 'Everything');
  const about = [['change', 'changes'], ['delete', 'deletes'], ['pay', 'money']].filter(([id]) => modes[id] !== 'auto').map(([, word]) => word);
  if (!about.length) return short('Agents do not ask you', 'No questions');
  const text = names(about, 3);
  return short(`Loop asks you about ${text}`, text[0].toUpperCase() + text.slice(1));
}

export function rulesRow(app) {
  const { ui } = app;
  let trying = null; // a change that Loop does not have yet
  const modes = () => {
    const now = app.get('policies').policies;
    if (!trying) return modesOf(now);
    return modesOf({ ...now, ...trying, toolKinds: { ...now.toolKinds, ...trying.toolKinds }, actions: { ...now.actions, ...trying.actions } });
  };
  return {
    name: 'rules',
    row: () => (app.get('policies') ? { lead: tile('shield'), title: 'Before an agent acts', value: rulesText(modes()) } : null),
    panel: () => {
      const now = modes();
      return opened(h`
        ${RULES.map((rule, i) => kv(rule.label, h`<span class="SG" role="radiogroup" aria-label="${rule.label}">${MODES.map(([mode, text]) => {
          const off = RANK[mode] < RANK[floorOf(rule.id, now)];
          return h`<button type="button" role="radio" data-act="rule" data-rule="${rule.id}" data-value="${mode}"${attrs({ 'aria-checked': String(mode === now[rule.id]), 'aria-disabled': off ? 'true' : null, title: off ? 'Look at things is stricter' : null })}>${text}</button>`;
        })}</span>`, { first: !i }))}
        ${RULES.some((rule) => now[rule.id] === 'guard') && !ui.auth.vaultPinSet
          ? h`<div class="KV nb set-tall" data-key="rules:nopin">${say({ icon: 'key', title: 'Guard asks for your Vault PIN, and you have none yet', text: 'Until you choose one, an agent that needs Guard waits for you.', end: btn('Choose a PIN', { act: 'rule-pin', size: 'sm' }) })}</div>`
          : h`<p class="Q set-note">Guard asks for your PIN. One app or one secret can have its own rule.</p>`}`);
    },
    acts: {
      'rule-pin': async () => {
        try { await makePin(app.panel(), ui, { text: 'Choose a PIN' }); } catch (err) { ui.toast(err.message, { kind: 'err' }); }
        app.draw();
      },
      rule: async (hit) => {
        const rule = RULES.find((r) => r.id === hit.dataset.rule);
        const mode = hit.dataset.value;
        const was = modes()[rule.id];
        if (was === mode) return;
        const patch = patchOf(rule, mode);
        trying = patch;
        app.draw();
        try {
          const done = await withPin(app.panel(), ui, (pin) => ui.send('PATCH', '/api/policies', pin ? { ...patch, password: pin } : patch), { sub: was === 'guard' ? 'It takes this off Guard.' : '' });
          if (done) app.set('policies', { policies: done.value.policies });
        } catch (err) { ui.toast(err.message, { kind: 'err' }); }
        if (trying === patch) trying = null; // a later click has its own answer
        app.draw();
      },
    },
  };
}

/* ---------- where you are signed in ---------- */

const DEVICES = [[/iPhone|iPod/, 'iPhone'], [/iPad/, 'iPad'], [/Android/, 'Android'], [/Macintosh|Mac OS X/, 'Mac'], [/Windows/, 'Windows'], [/CrOS/, 'Chromebook'], [/Linux|X11/, 'Linux']];
// The order counts: Edge and Opera say Chrome too, and each of them says Safari.
const BROWSERS = [[/Edg(?:e|A|iOS)?\//, 'Edge'], [/OPR\/|Opera/, 'Opera'], [/Firefox\/|FxiOS\//, 'Firefox'], [/Chrome\/|Chromium\/|CriOS\//, 'Chrome'], [/Safari\//, 'Safari']];

/** "Mac, Safari" for a session of an account, from what its browser said (the User-Agent). */
function sessionName(session) {
  const ua = String(session?.userAgent || '');
  const found = (list) => list.find(([re]) => re.test(ua))?.[1] || '';
  const browser = found(BROWSERS);
  const device = found(DEVICES) || (browser && /Mobile/.test(ua) ? 'A phone' : '');
  return [device || (browser ? 'A computer' : ''), browser].filter(Boolean).join(', ') || 'A computer';
}

export function placesRow(app) {
  const { ui } = app;
  let sessions = null; // the places of an account
  let needsFresh = false;
  const isNotFresh = (err) => {
    const code = String(err?.code || err?.data?.code || err?.body?.code || '').toUpperCase();
    return /SESSION_(?:IS_)?NOT_FRESH|FRESH_SESSION|REVERIFICATION/.test(code);
  };
  const read = async () => {
    if (!ui.inAccount()) { await app.read('places'); return; }
    const user = ui.getAuthClient()?.user;
    if (typeof user?.getSessions !== 'function') return;
    try {
      sessions = await user.getSessions();
      needsFresh = false;
    } catch (err) {
      if (isNotFresh(err)) {
        sessions = null;
        needsFresh = true;
      } else {
        return;
      }
    }
    if (ui.isCurrent()) app.draw();
  };
  if (ui.inAccount()) read();

  const places = () => {
    if (!ui.inAccount()) return app.get('places')?.places || null;
    if (!Array.isArray(sessions)) return null;
    const now = ui.getAuthClient()?.session?.id;
    return sessions.map((s) => ({ id: s.id, name: sessionName(s), at: s.updatedAt || s.createdAt, now: Boolean(now) && s.id === now, revoke: () => s.revoke() }));
  };
  const ordered = () => [...(places() || [])].sort((a, b) => Boolean(b.now) - Boolean(a.now) || new Date(b.at) - new Date(a.at));

  return {
    name: 'places',
    row: () => {
      if (ui.inAccount() && needsFresh) {
        return { lead: tile('mon'), title: 'Where you are signed in', value: "Confirm it's you" };
      }
      const all = places();
      return all?.length ? { lead: tile('mon'), title: 'Where you are signed in', value: plural(all.length, 'place') } : null;
    },
    panel: () => {
      if (ui.inAccount() && needsFresh) {
        return opened(h`<div class="KV nb set-tall" data-key="places:fresh">${say({ icon: 'mon', title: "Confirm it's you", text: 'Loop shows your sessions only right after you sign in. Sign in again, and Loop brings you back here.', end: h`${btn('Sign in again', { act: 'places-fresh', size: 'sm' })}${btn('Cancel', { act: 'places-close', kind: 'g', size: 'sm' })}` })}</div>`);
      }
      const all = ordered();
      return opened(h`
        ${all.map((p, i) => h`<div class="KV ${i ? '' : 'nb'}" data-key="place:${p.id}"><s>${p.now ? thisPlace() : p.name || 'A computer'}</s><b>${p.now ? 'Now' : when(+new Date(p.at)) || 'Some time ago'}</b>${p.now ? '' : lk('Sign out', 'place-out', { data: { id: p.id } })}</div>`)}
        ${ui.inAccount() ? '' : kv('Loop signs you out after', h`<b>30 days</b>`)}
        ${all.some((p) => !p.now) ? foot(lk('Sign out of all other places', 'places-out', { kind: 'rd' })) : ''}`);
    },
    opened: () => { if (ui.inAccount()) read(); }, // a place that signed in or out since the page opened
    acts: {
      'place-out': (hit) => app.busy(hit, async () => {
        const place = places()?.find((p) => p.id === hit.dataset.id);
        if (!place) return;
        try {
          if (place.revoke) await place.revoke();
          else await ui.send('DELETE', `/api/auth/places/${encodeURIComponent(place.id)}`);
          ui.toast(`${place.name || 'The other place'} is signed out`);
        } catch (err) {
          if (ui.inAccount() && isNotFresh(err)) {
            sessions = null;
            needsFresh = true;
            app.draw();
            return;
          }
          ui.toast(ui.inAccount() ? authProblem(err) : err.message, { kind: 'err' });
        }
        await read();
      }),
      'places-out': async () => {
        if (!await confirmIn(app.panel(), { text: 'Sign out of all other places? You stay signed in here.', yes: 'Sign out', no: 'Cancel' })) return;
        try {
          if (ui.inAccount()) await ui.getAuthClient().user.revokeOtherSessions();
          else await ui.send('POST', '/api/auth/places/sign-out-others');
          ui.toast('You are signed in only here');
        } catch (err) {
          if (ui.inAccount() && isNotFresh(err)) {
            sessions = null;
            needsFresh = true;
            app.draw();
            return;
          }
          ui.toast(ui.inAccount() ? authProblem(err) : err.message, { kind: 'err' });
        }
        await read();
      },
      // The row's own button opens and closes its panel.
      'places-close': (hit) => hit.closest('.set, .sh')?.querySelector('.hit[data-row="places"]')?.click(),
      'places-fresh': (hit) => {
        ui.signOut(hit);
        try { sessionStorage.setItem('loop_post_login_hash', '#settings/places'); } catch { /* then Loop opens Home */ }
      },
    },
  };
}

/* ---------- stop all agents ---------- */

export function stopRow(app) {
  const { ui } = app;
  const paused = () => Boolean(app.get('settings')?.settings?.paused);
  return {
    name: 'stop',
    row: () => (app.get('settings') ? (paused()
      ? { lead: tile('power', 'wb'), title: 'All agents are stopped', sub: 'They cannot use Loop.', strong: true, end: btn('Let them work', { act: 'stop', size: 'sm' }) }
      : { lead: tile('power'), title: 'Stop all agents', end: toggle(false, 'stop', { label: 'Stop all agents' }) }) : null),
    acts: {
      stop: async () => {
        const was = app.get('settings');
        const next = !paused();
        app.set('settings', { ...was, settings: { ...was.settings, paused: next } });
        app.draw();
        app.root.querySelector('[data-act="stop"]')?.focus({ preventScroll: true });
        try { await ui.send('PATCH', '/api/settings', { paused: next }); } catch (err) {
          app.set('settings', was);
          app.draw();
          ui.toast(err.message, { kind: 'err' });
        }
      },
    },
  };
}
