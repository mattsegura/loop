// Settings: who you are, the Look of Loop, and the number that you text your agents at.
import { attrs, btn, field, h, kv, lk, names, personFace, PRIVATE, tile, toggle } from './kit.js';
import { deleteLoop } from './settings-delete.js';
import { editLine, keyed, opened, say } from './settings-parts.js';

/* ---------- you ---------- */

const CODE_DIGITS = 6; // the code that Loop sends to a new email
const PICTURE_MAX = 64 * 1024; // the picture of a person is a data: address, not longer than this
const PICTURE_FILE_MAX = 25 * 1024 * 1024; // a file larger than this is not a picture of a person
const PICTURE_SIDES = [256, 192, 128, 96, 64];
const PICTURE_QUALITIES = [0.86, 0.7, 0.5];
const NOT_READ = 'Loop cannot read this picture. Choose another one.';

/**
 * The words of a problem that the sign-in service (Better Auth) gives. The problem has a code ("INVALID_OTP"), a status
 * and a message; where they are depends on what threw it.
 */
export function authProblem(err, fallback = 'This did not work. Try again.') {
  const body = err?.data || err?.body || err?.error || {};
  const code = String(err?.code || body.code || '').toUpperCase();
  const status = Number(err?.status || err?.statusCode || body.status) || 0;
  const message = String(body.message || err?.message || '');
  const has = (re) => re.test(code) || re.test(message);
  if (status === 429 || has(/RATE_LIMIT|TOO_MANY_REQUESTS|too many requests/i)) return 'Too many tries. Wait a minute, then try again.';
  if (has(/SESSION_NOT_FRESH|FRESH_SESSION|REVERIFICATION|session is not fresh/i)) return 'Sign out and sign in again, then change it.';
  if (has(/TOO_MANY_ATTEMPTS|too many attempts/i)) return 'Too many tries. Use a new code.';
  if (has(/EXPIRED/i) && has(/OTP|CODE/i)) return 'This code ended. Send it again.';
  if (has(/INVALID_(OTP|CODE|TOTP|BACKUP_CODE)|INCORRECT_CODE|invalid (otp|code)/i)) return 'This is not the code.';
  if (has(/EMAIL_IS_THE_SAME|SAME_EMAIL/i)) return 'This is your email already.';
  if (has(/ALREADY_EXISTS|EMAIL_(ALREADY_)?(IN_USE|TAKEN|EXISTS)|already (exists|in use)/i)) return 'Another Loop has this email.';
  if (has(/DISPOSABLE|BLOCKED_EMAIL|EMAIL_(NOT_ALLOWED|BLOCKED)/i)) return 'Loop cannot use this email. Try another one.';
  if (has(/INVALID_EMAIL|invalid email/i)) return 'This is not an email.';
  if (status === 401 || has(/UNAUTHORIZED|SESSION_EXPIRED|NO_SESSION/i)) return 'You are signed out. Sign in again.';
  if (err instanceof TypeError || has(/Failed to fetch|NetworkError|Load failed/i)) return 'Loop did not answer. Try again.';
  return message && message.length <= 140 && !/^[A-Z0-9_]+$/.test(message) ? message : fallback;
}

const PROVIDERS = { google: 'Google', github: 'GitHub', apple: 'Apple', microsoft: 'Microsoft', gitlab: 'GitLab', discord: 'Discord' };
const NOT_SOCIAL = new Set(['credential', 'email', 'email-otp', 'passkey', 'anonymous']);

/** "Google, GitHub, Passkeys and Email code": each way that signs this person in. */
function waysIn(user) {
  const ways = (user?.accounts || []).map((a) => String(a?.providerId || '').toLowerCase())
    .filter((id) => id && !NOT_SOCIAL.has(id))
    .map((id) => PROVIDERS[id] || id[0].toUpperCase() + id.slice(1));
  if (user?.passkeys?.length) ways.push('Passkeys');
  ways.push('Email code');
  return names([...new Set(ways)], 4);
}

/** The address of a picture, if this page can show it ('' = it cannot). */
const pictureSrc = (src) => (/^(https:\/\/|data:image\/|\/(?!\/))/.test(String(src || '')) ? String(src) : '');
const BROKEN = new Set(); // pictures that did not load
const TRIED = new Set();

/** The picture in a file as a small square JPEG, in a data: address that the account can keep. */
async function smallPicture(file) {
  if (file.size > PICTURE_FILE_MAX) throw new Error('This picture is too large. Choose another one.');
  const address = URL.createObjectURL(file);
  try {
    const img = await new Promise((resolve, reject) => {
      const one = new Image();
      one.onload = () => resolve(one);
      one.onerror = () => reject(new Error(NOT_READ));
      one.src = address;
    });
    const from = Math.min(img.naturalWidth, img.naturalHeight); // the square in the middle
    const canvas = document.createElement('canvas');
    const pen = canvas.getContext('2d');
    if (!from || !pen) throw new Error(NOT_READ);
    for (const most of PICTURE_SIDES) {
      const side = Math.min(most, from);
      canvas.width = side;
      canvas.height = side;
      pen.fillStyle = '#fff'; // a JPEG has no clear parts
      pen.fillRect(0, 0, side, side);
      pen.imageSmoothingQuality = 'high';
      pen.drawImage(img, (img.naturalWidth - from) / 2, (img.naturalHeight - from) / 2, from, from, 0, 0, side, side);
      for (const quality of PICTURE_QUALITIES) {
        const made = canvas.toDataURL('image/jpeg', quality);
        if (made.startsWith('data:image/jpeg') && made.length <= PICTURE_MAX) return made;
      }
    }
    throw new Error('This picture is too large. Choose another one.');
  } finally { URL.revokeObjectURL(address); }
}

export function youRow(app) {
  const { ui } = app;
  let edit = ''; // what is open for a change: name, email, code, password
  let bad = '';
  let pendingEmail = ''; // an account: the new email, until its code is here
  const gone = deleteLoop(app);
  const user = () => (ui.inAccount() ? ui.getAuthClient()?.user || null : null);
  if (user()) {
    Promise.all([user().loadAccounts?.(), user().loadPasskeys?.()])
      .then(() => { if (ui.isCurrent()) app.draw(); })
      .catch(() => {});
  }
  const name = () => app.get('settings')?.ownerName || ui.auth.name || '';
  const email = () => user()?.email || ui.auth.email || '';
  const show = (what, problem = '') => { if (what) gone.stop(); edit = what; bad = problem; app.draw(); };
  /** The picture of the account, if it loads. A picture that does not load gives the letter back. */
  const picture = () => {
    const src = pictureSrc(user()?.image);
    if (!src || BROKEN.has(src)) return '';
    if (!TRIED.has(src)) {
      TRIED.add(src);
      const probe = new Image();
      probe.onerror = () => { BROKEN.add(src); if (ui.isCurrent()) app.draw(); };
      probe.src = src;
    }
    return src;
  };
  const face = () => (picture() ? h`<i class="F p is-full set-f" aria-hidden="true"><img src="${picture()}" alt=""></i>` : personFace({ name: name(), email: email() }, 'set-f'));

  const emailLines = () => {
    if (!user()) return '';
    if (edit === 'code' && pendingEmail) {
      return h`<div class="KV set-tall" data-key="edit:code">${say({ icon: 'mail', title: 'Is the new email yours?', text: `Type the ${CODE_DIGITS}-digit code that Loop sent to ${pendingEmail}.` })}
        <form class="set-ed set-ed-l" data-form="code" novalidate><span class="IN ${bad ? 'er' : ''}"><input name="value" type="text" inputmode="numeric" pattern="[0-9 ]*" maxlength="8" placeholder="The code" autocomplete="one-time-code" aria-label="The code" data-focus></span>${btn('Check it', { type: 'submit', size: 'sm' })}${btn('Send it again', { act: 'you-code-again', kind: 'g', size: 'sm' })}<button type="button" class="J close" data-act="edit-close" aria-label="Close"></button>${bad ? h`<p class="er" role="alert">${bad}</p>` : ''}</form></div>`;
    }
    return editLine({ name: 'email', label: 'Email', value: email(), type: 'email', max: 254, auto: 'email', open: edit === 'email', bad, start: '', placeholder: 'Your new email', save: 'Go on', pencil: 'Change your email' });
  };

  const pictureLine = () => {
    if (!user()) return '';
    const has = Boolean(user().image);
    return keyed('picture', kv('Picture', h`${picture() ? h`<i class="F p is-full" aria-hidden="true"><img src="${picture()}" alt=""></i>` : ''}${has ? lk('Remove it', 'you-picture-off', { kind: 'm' }) : ''}${lk(has ? 'Change it' : 'Choose one', 'you-picture')}<input type="file" accept="image/png,image/jpeg,image/webp,image/gif" data-change="you-picture" hidden>`));
  };

  const passwordLines = () => {
    if (ui.inAccount()) return kv('You sign in with', h`<b>${waysIn(user())}</b>`);
    if (edit !== 'password') return kv('You sign in with', h`<b>A password</b>${lk('Change it', 'edit', { data: { name: 'password' } })}`);
    return h`<div class="KV set-tall" data-key="edit:password"><form class="set-fm ${PRIVATE}" data-form="password" novalidate>
      ${say({ icon: 'key', title: 'A new password', text: 'It opens this Loop.' })}
      <input class="sr-only" type="text" name="username" value="${name()}" autocomplete="username" tabindex="-1" aria-hidden="true">
      ${field({ label: 'The password that you have now', name: 'current', type: 'password', data: { focus: true } })}
      ${field({ label: 'The new password', name: 'next', type: 'password', hint: 'At least 8 letters or numbers.', error: bad })}
      <div class="BS">${btn('Change it', { type: 'submit', size: 'sm' })}${btn('Cancel', { act: 'edit-close', kind: 'g', size: 'sm' })}</div></form></div>`;
  };

  return {
    name: 'you',
    row: () => ({ lead: face(), title: name() || email() || 'You', sub: name() ? email() : '', strong: true }),
    panel: () => opened(h`
      ${editLine({ name: 'name', label: 'Name', value: name() || 'No name yet', start: name(), first: true, auto: 'name', open: edit === 'name', bad, pencil: 'Change your name' })}
      ${emailLines()}
      ${pictureLine()}
      ${passwordLines()}
      ${gone.view()}`),
    closed: () => { edit = ''; bad = ''; pendingEmail = ''; gone.stop(); },
    edit: (what) => { if (!what && gone.open()) gone.close(); else show(what); }, // Escape closes what is open
    acts: {
      'you-code-again': (hit) => app.busy(hit, async () => {
        if (!user() || !pendingEmail) { show('email'); return; }
        try {
          await user().requestEmailChange(pendingEmail);
          ui.toast('Loop sent the code again');
        } catch (err) { show('code', authProblem(err)); }
      }),
      'you-picture': () => app.panel()?.querySelector('input[data-change=you-picture]')?.click(),
      'you-picture-off': (hit) => withUser(hit, () => user().update({ image: '' })),
      ...gone.acts,
    },
    changes: {
      'you-picture': async (input) => {
        const file = input.files?.[0];
        input.value = '';
        if (file) await withUser(app.panel()?.querySelector('[data-act=you-picture]'), async () => user().update({ image: await smallPicture(file) }));
      },
    },
    forms: {
      name: async (form) => {
        const value = form.elements.value.value.trim();
        if (!value) { show('name', 'Type your name.'); return; }
        try {
          await app.busy(form.querySelector('[type=submit]'), () => ui.send('PATCH', '/api/settings', { ownerName: value }));
          ui.auth.name = value;
          // The account gets the same name. Loop has it already, so a problem here stops nothing.
          if (ui.inAccount()) Promise.resolve().then(() => user()?.update({ name: value })).catch(() => {});
          const settings = app.get('settings');
          if (settings) app.set('settings', { ...settings, ownerName: value });
          show('');
          app.read('invites', 'settings');
        } catch (err) { show('name', err.message); }
      },
      email: async (form) => { // a new email: Loop sends it a code first
        const value = form.elements.value.value.trim();
        if (!/^\S+@\S+\.\S+$/.test(value)) { show('email', 'This is not an email.'); return; }
        if (value.toLowerCase() === email().toLowerCase()) { show('email', 'This is your email already.'); return; }
        if (!user()) { show('email', authProblem(null)); return; }
        try {
          await app.busy(form.querySelector('[type=submit]'), () => user().requestEmailChange(value));
          pendingEmail = value;
          show('code');
        } catch (err) { pendingEmail = ''; show('email', authProblem(err)); }
      },
      ...gone.forms,
      code: async (form) => {
        const code = form.elements.value.value.replace(/\D/g, '');
        const next = pendingEmail;
        if (!user() || !next) { show('email'); return; }
        if (code.length !== CODE_DIGITS) { show('code', code ? `The code has ${CODE_DIGITS} digits.` : 'Type the code.'); return; }
        try {
          await app.busy(form.querySelector('[type=submit]'), async () => {
            await user().confirmEmailChange(next, code);
            ui.auth.email = next;
            try { await user()?.reload(); } catch { /* the page has the new email already */ }
          });
          pendingEmail = '';
          show('');
          ui.toast('You have a new email');
          app.read('invites', 'settings');
        } catch (err) { show('code', authProblem(err)); }
      },
      password: async (form) => {
        const current = form.elements.current.value;
        const next = form.elements.next.value;
        if (!current) { show('password', 'Type the password that you have now.'); return; }
        if (next.length < 8) { show('password', 'The new password is too short.'); return; }
        try {
          await app.busy(form.querySelector('[type=submit]'), () => ui.send('POST', '/api/auth/password', { current, next }));
          show('');
          ui.toast('You have a new password');
        } catch (err) { show('password', err.status === 401 ? 'The password that you have now is another one.' : err.message); }
      },
    },
  };

  /** A change to the account of the person: its picture. */
  async function withUser(hit, change) {
    await app.busy(hit, async () => {
      try {
        if (!user()) throw new Error('You are signed out. Sign in again.');
        await change();
      } catch (err) { ui.toast(authProblem(err), { kind: 'err' }); }
    });
    app.draw();
  }
}

/* ---------- the Look ---------- */

const LOOKS = [['paper', 'Warm white'], ['ivory', 'Ivory'], ['moss', 'Moss'], ['tide', 'Tide'], ['night', 'Night'], ['graphite', 'Graphite'], ['midnight', 'Midnight']];
const lookName = (id) => LOOKS.find(([v]) => v === id)?.[1] || 'Midnight';

/** The colors of a Look, as tokens.css has them. */
function colorsOf(look) {
  for (const sheet of document.styleSheets) {
    let rules = [];
    try { rules = [...sheet.cssRules]; } catch { continue; /* a sheet of another site */ }
    const rule = rules.find((r) => r.selectorText === `:root[data-look="${look}"]` && r.style.getPropertyValue('--bg'));
    if (rule) return rule.style;
  }
  return null;
}

export function lookRow(app) {
  const { ui } = app;
  const theme = window.loopTheme;
  // The computer can change it only while the Look of the day is a light one.
  const changes = () => { const now = theme.get(); return now.autoNight && !theme.isDark(now.look); };
  const keep = async (look, autoNight) => {
    theme.set(look, { autoNight });
    app.draw();
    try { await ui.send('PATCH', '/api/onboarding', { look, autoNight }); } catch (err) { ui.toast(err.message, { kind: 'err' }); }
  };
  window.addEventListener('loop-theme', app.draw); // another window, or the computer at night
  ui.onLeave(() => window.removeEventListener('loop-theme', app.draw));
  return {
    name: 'look',
    row: () => ({ lead: tile('pal'), title: 'Look', value: changes() ? `${lookName(theme.get().look)} and Midnight` : lookName(theme.get().look), says: true }),
    panel: () => opened(h`
      <div class="set-looks" role="radiogroup" aria-label="Look">${LOOKS.map(([id, label]) => h`<button type="button" class="set-th" role="radio" data-act="look" data-value="${id}"${attrs({ 'aria-checked': String(id === theme.get().look) })}><span class="set-pv" data-pv="${id}"><em>Loop</em><u></u><span class="set-g3"><s></s><s></s><s></s></span></span><b>${label}</b></button>`)}</div>
      ${kv('Change with your computer, day and night', toggle(changes(), 'look-auto', { label: 'Change with your computer, day and night' }), { first: true, cls: 'mt' })}`, 'set-wide'),
    drawn: (host) => {
      for (const box of host.querySelectorAll('[data-pv]')) {
        const colors = colorsOf(box.dataset.pv);
        for (const name of ['--bg', '--card', '--card-line', '--ink']) if (colors) box.style.setProperty(name, colors.getPropertyValue(name));
      }
    },
    acts: {
      look: (hit) => {
        const look = hit.dataset.value;
        const now = theme.get();
        // A Look that a person picks shows at once, so a pick that the night hides ends the change by itself.
        const hidden = now.autoNight && !theme.isDark(look) && window.matchMedia('(prefers-color-scheme: dark)').matches;
        keep(look, theme.isDark(look) || hidden ? false : now.autoNight && changes());
      },
      'look-auto': () => {
        const now = theme.get();
        if (changes()) keep(now.effective, false);
        else keep(theme.isDark(now.look) ? 'ivory' : now.look, true);
      },
    },
  };
}

/* ---------- text your agents ---------- */

export const textRow = (app) => ({
  name: 'text',
  row: () => {
    const text = app.get('text');
    if (!text?.enabled) return null;
    return { lead: tile('phone'), title: 'Text your agents', value: h`<span class="${PRIVATE}">${text.phone || ''}</span>`, href: '#agents/text' };
  },
});
