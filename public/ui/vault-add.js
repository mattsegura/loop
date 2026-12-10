// A new secret. The field takes a key, a .env file or the name of a secret that is there already: Loop reads what it
// is (ui/vault-words.js) while it is in this window only. Login, Card, Note and Many keys have a form of their own.
import { PRIVATE, acts, btn, busy, el, field, h, icon, kv, list, logo, lk, paint, plural, raw, row, sec, segment, sheet, slideIn, tile, toggle } from './kit.js';
import { withPin } from './pin.js';
import { openVault, vaultPin } from './vault-lock.js';
import { onePasswordLogo } from './vault-1password.js';
import { NO_MANAGER, cardFields, cardFrom, codeField, peek, secretField, valuesIn } from './vault-forms.js';
import { pick, profilesFor, saveWho, whoRows } from './vault-who.js';
import { appOfValue, capital, inWords, isSecretLine, keyFor, logoFor, logoOf, modeOf, nameOfKey, randomHex, readMany, readText, sinksFrom, sitesOf, subOf, titleOf, usersOf, whoText } from './vault-words.js';

const TITLES = { key: 'Add a secret', login: 'Add a login', card: 'Add a card', note: 'Add a note', many: 'Add many keys' };
const TILES = [['key', 'key', 'Key', 'Of an app', '#vault/add'], ['login', 'login', 'Login', 'With its code', '#vault/add/login'], ['card', 'card', 'Card', 'To pay', '#vault/add/card'], ['note', 'note', 'Note', 'Any text', '#vault/add/note'], ['many', 'file', 'Many keys', 'A .env file', '#vault/add/many']];
const TYPES = { key: 'api_key', login: 'login', card: 'payment', note: 'note' };
const SEARCH = raw('<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.6-3.6"/></svg>');

/**
 * addView(root, ui, { facts, part, typed, saved, turn }) → { draw, busy, leave }.
 *   part  key, login, card, note or many    typed  { text, pasted } or { fields } that the person gave before
 *   saved(key)  it is in the Vault          turn(part, typed)  another form
 */
export function addView(root, ui, { facts, part: wanted, typed, saved, turn }) {
  const part = TITLES[wanted] ? wanted : 'key';
  const f = { text: typed?.text || '', pasted: Boolean(typed?.pasted), isKey: false, name: null, sites: null, ids: null, who: false, mode: '', error: '', found: null, group: '', together: false, naming: false };
  let dead = false;
  const agents = () => facts().overview?.agentKeys || [];
  const ids = () => f.ids || new Set(part === 'note' ? [] : agents().map((a) => a.id));
  const read = () => (f.isKey ? { kind: 'key', value: f.text.trim(), app: appOfValue(f.text.trim()) } : readText(f.text, { pasted: f.pasted }));

  /* ----- how it looks ----- */

  /** The field shows dots and the last four letters of a key. */
  const masked = (v) => (v.length < 12 ? '•'.repeat(v.length) : `${'•'.repeat(Math.min(20, v.length - 4))}${v.slice(-4)}`);
  function theField(now) {
    const hide = now.kind === 'key';
    return h`<div class="XH"><label class="af">${SEARCH}<span class="vt-in"><input type="${hide ? 'password' : 'text'}" name="text" class="${hide ? 'vt-clear' : ''}" placeholder="Paste a key, or find a secret" aria-label="Paste a key, or find a secret" autocomplete="off" autocapitalize="off" spellcheck="false" data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other" data-focus>${hide ? h`<span class="vt-mask" aria-hidden="true">${masked(now.value)}<i class="cr"></i></span>` : ''}</span></label></div>`;
  }
  const whoFoot = () => h`<span>Who can use it</span><button type="button" class="lk vt-pick" data-act="who-open" aria-expanded="${String(f.who)}">${whoText(ids(), agents())}${icon('down')}</button>`;
  const whoList = () => (f.who ? h`<div class="vt-rows vt-pad" data-key="who">${whoRows(agents(), ids(), 'who')}</div>` : '');
  const foot = () => h`${f.error ? h`<p class="er vt-pad" role="alert" data-key="error">${f.error}</p>` : ''}${whoList()}<div class="PF" data-key="foot">${whoFoot()}${btn('Save it', { act: 'save', kind: 'z' })}</div>`;
  const isIt = (lead, title, text) => h`<div class="vt-is">${lead}<div><b>${title}</b><p>${text}</p></div></div>`;

  function keyBody(now) {
    const name = f.name ?? (now.app?.name || (now.key ? nameOfKey(now.key) : ''));
    const sites = f.sites ?? (now.app?.site || '');
    const src = logoFor(now.app?.name || name, facts().overview);
    return h`<div class="vt-bd" data-key="key">${now.app
      ? isIt(logo({ name: now.app.name, logo: src }, 'mb'), `This is ${/^[AEIOU]/.test(now.app.name) ? 'an' : 'a'} ${now.app.name} key`, 'Loop knows it from its first letters.')
      : isIt(name ? logo({ name, logo: src }, 'mb') : tile('key', 'vt-mb'), 'This looks like a key', 'Loop does not know the app. Give it a name.')}
      <div class="GR c2 m1 vt-g">${field({ label: 'Name', name: 'name', value: name, placeholder: 'Stripe', max: 80, data: NO_MANAGER })}${field({ label: 'Loop sends it only to', name: 'sites', value: sites, placeholder: 'Every site', data: NO_MANAGER })}</div></div>${foot()}`;
  }
  function foundBody(now) {
    const q = now.value.toLowerCase();
    const { secrets, overview, policies } = facts();
    const hits = secrets.filter((s) => [titleOf(s, overview), s.key, s.username, s.category, ...sitesOf(s)].join(' ').toLowerCase().includes(q)).slice(0, 5);
    return h`<div class="XB" data-key="find">${hits.length ? hits.map((s, i) => row({ lead: logoOf(s, overview), title: titleOf(s, overview), sub: subOf(s, { overview, policies, users: usersOf(s, overview) }), act: 'found', data: { id: s.key }, cls: i ? '' : 'on', end: i ? '' : icon('enter') })) : h`<div class="K">No secret has this name</div>`}${row({ lead: tile('key'), title: 'Save it as a key', sub: 'What you typed is the secret', act: 'is-key' })}</div>`;
  }

  const FORMS = {
    login: () => h`<div class="vt-bd">${isIt(tile('login', 'vt-mb'), 'Your agents sign in with it', 'They never see the password.')}
      <div class="GR c2 m1 vt-g">${field({ label: 'Name', name: 'name', placeholder: 'Vercel', max: 80, data: { ...NO_MANAGER, focus: '' } })}${field({ label: 'Loop sends it only to', name: 'sites', placeholder: 'vercel.com', mode: 'url', data: NO_MANAGER })}${field({ label: 'Email or user name', name: 'username', data: NO_MANAGER })}${secretField({ label: 'Password' })}</div>
      ${codeField({ hint: 'Only if the login has one.' })}</div>`,
    card: () => h`<div class="vt-bd">${isIt(tile('card', 'vt-mb'), 'Your agents pay with it', 'They never see the number.')}<div class="vt-g">${cardFields()}</div>
      <div class="vt-g">${kv('Before each payment', segment([['guard', 'Your PIN'], ['always_ask', 'Ask me'], ['auto', 'Nothing']], cardMode(), 'card-mode', { label: 'Before each payment' }), { first: true })}</div></div>`,
    note: () => h`<div class="vt-bd">${isIt(tile('note', 'vt-mb'), 'Any text that is a secret', 'Only you can see it, until you let an agent read it.')}<div class="vt-g">${field({ label: 'Name', name: 'name', placeholder: 'Alarm code', max: 80, data: { focus: '' } })}${field({ label: 'Text', name: 'value', area: true })}</div></div>`,
  };
  const cardMode = () => f.mode || (ui.auth.vaultPinSet ? 'guard' : 'always_ask');

  const tiles = () => h`${sec('Something else')}<div class="GR c4 m2 vt-tiles">${TILES.filter(([id]) => id !== part).slice(0, 4).map(([, ic, name, sub, href]) => h`<a class="TL hz" href="${href}">${tile(ic)}<div class="T"><b>${name}</b><s>${sub}</s></div></a>`)}</div>${list([
    row({ lead: tile('card'), title: 'A card for one payment', sub: 'An agent pays with it one time', href: '#vault/add/payment', chev: true }),
    ui.onThisMac() ? row({ lead: onePasswordLogo(), title: '1Password', sub: 'Use the secrets that you have there', href: '#vault/add/1password', chev: true }) : '',
  ], 'vt-1p')}`;

  /* ----- many keys ----- */

  const manyForm = () => h`<div class="X vt-add ${PRIVATE}"><div class="vt-bd"><div class="IN ta vt-many"><textarea name="source" placeholder="Paste your .env file here" aria-label="Your .env file" autocomplete="off" autocapitalize="off" spellcheck="false" data-focus></textarea></div>${f.error ? h`<p class="er" role="alert">${f.error}</p>` : ''}</div><div class="PF"><span>Loop does not keep the file.</span><label class="B o z vt-file">Choose a file<input type="file" class="sr-only" name="file" accept=".env,.txt,.json,text/plain,application/json"></label>${btn('Find the keys', { act: 'read' })}</div></div>${tiles()}`;

  function foundRow(v, i) {
    const has = facts().secrets.some((s) => s.key === v.name);
    const [say, cls] = v.error ? [v.error, 'n'] : has ? v.on ? ['This replaces the one that you have', 'w'] : ['You have it', 'q'] : v.on || v.secret ? ['New', v.on ? '' : 'q'] : ['This is not a secret', 'q'];
    const name = nameOfKey(v.name);
    return h`<button type="button" class="R ${v.on ? '' : 'off'}" role="checkbox" aria-checked="${String(v.on)}" data-act="found-pick" data-i="${i}"><i class="CK" aria-hidden="true"></i>${v.on || v.secret || has ? logo({ name, logo: logoFor(appOfValue(v.value)?.name || name, facts().overview) }) : tile('file')}<span class="T"><b class="mo">${v.name}</b></span><span class="E ${cls}">${say}</span></button>`;
  }
  function foundPage() {
    const n = f.found.filter((v) => v.on).length;
    const group = f.group.trim();
    return sheet({
      title: `Loop found ${plural(f.found.length, 'value')}`,
      body: h`<div class="L vt-found ${PRIVATE}">${f.found.map(foundRow)}</div>
        <div class="L vt-group">${row({ lead: tile('layers'), title: 'Keep them together', sub: f.together && group ? `One group, with the name ${group}` : 'One group, with a name', end: toggle(f.together, 'together', { label: 'Keep them together' }), act: 'group-name', label: 'The name of the group' })}${f.naming ? h`<div class="vt-pad vt-gname" data-key="group"><span class="IN"><input name="group" value="${f.group}" placeholder="The name of the group" aria-label="The name of the group" maxlength="40" autocomplete="off"></span></div>` : ''}</div>
        <div class="ct ml">${btn(`Save ${plural(n, 'key')}`, { act: 'save-found', size: 'lg', disabled: !n })}${btn('Cancel', { act: 'found-no', kind: 'g', size: 'lg' })}</div>
        <p class="Q c vt-mt">Loop does not keep the file. ${whoText(ids(), agents()) === 'Every agent' && agents().length ? 'Every agent can use the keys.' : ''}</p>`,
    });
  }
  /** Shows what is in this text. False when nothing is. */
  function find(source, fileName = '') {
    const pairs = readMany(source).map((v) => ({ ...v, name: v.name.replace(/^_+/, '') || 'KEY' }));
    if (!pairs.length) return false;
    f.found = pairs.map((v) => { const secret = isSecretLine(v); return { ...v, secret, on: secret && !facts().secrets.some((s) => s.key === v.name) }; });
    const words = f.found.filter((v) => v.secret).map((v) => v.name.split('_')[0]);
    const same = words.length > 2 && words.every((w) => w === words[0]) ? words[0] : '';
    const file = fileName.replace(/^.*[\\/]/, '').replace(/\.(env|txt|json)\b.*$/i, '').replace(/^\.?env\b.*$/i, '').replace(/[-_.]+/g, ' ').trim();
    const name = file || same;
    f.group = name ? name[0].toUpperCase() + name.slice(1).toLowerCase() : '';
    f.together = Boolean(f.group);
    f.naming = false;
    f.error = '';
    f.text = '';
    root.replaceChildren();
    draw();
    root.querySelector('.sh-h')?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
    return true;
  }

  /* ----- drawing ----- */

  function draw() {
    if (dead) return;
    if (f.found) { paint(root, foundPage()); return; }
    if (part === 'many') { paint(root, sheet({ title: TITLES.many, body: manyForm() })); return; }
    const now = part === 'key' ? read() : null;
    const body = now ? h`${theField(now)}${now.kind === 'key' ? keyBody(now) : now.kind === 'find' ? foundBody(now) : ''}` : h`${FORMS[part]()}${foot()}`;
    paint(root, sheet({ title: TITLES[part], body: h`<div class="X vt-add ${now?.kind === 'empty' ? 'is-empty' : ''} ${PRIVATE}">${body}</div>${tiles()}` }));
  }

  /** The text of the field is new. */
  function took(text, pasted = false) {
    f.text = text;
    f.pasted = pasted;
    f.error = '';
    const now = read();
    if (now.kind === 'many' && find(text)) return;
    if (now.kind === 'card') { turn('card', { text: now.value }); return; }
    const input = root.querySelector('input[name=text]');
    const was = input?.type;
    draw();
    if (input && input.value !== f.text.trim() && (pasted || now.value !== text)) input.value = now.kind === 'key' ? now.value : f.text;
    if (input && was !== input.type) input.setSelectionRange?.(input.value.length, input.value.length);
  }

  /* ----- saving ----- */

  /** What goes to the server. Throws a sentence when something is missing. */
  function bodyNow() {
    const got = valuesIn(root.querySelector('.X'));
    const name = String(got.name || '').trim();
    const sinks = sinksFrom(got.sites);
    if (part === 'card') return { key: `CARD_${randomHex(16)}`, type: TYPES.card, ...cardFrom(got), approval: cardMode() === 'always_ask' ? 'inherit' : cardMode() };
    if (!name) throw new Error('It needs a name.');
    const base = { key: keyFor(name, part), type: TYPES[part], description: name, ...(sinks.length ? { allowedSinks: sinks } : {}) };
    if (part === 'login') {
      if (!got.password && !got.value) throw new Error('Type the password.');
      return { ...base, value: got.value, username: got.username.trim(), ...(got.otp?.trim() ? { otp: got.otp.trim() } : {}) };
    }
    if (part === 'note') {
      if (!got.value.trim()) throw new Error('The note is empty.');
      return { ...base, value: got.value };
    }
    const now = read();
    return { ...base, ...(now.key ? { key: now.key } : {}), value: now.value };
  }

  /** Saves one secret. → what Loop saved, or null when the person closed the PIN. */
  async function put(host, body, text = 'Type your PIN') {
    const was = body.overwrite ? facts().secrets.find((s) => s.key === body.key) : null;
    const profiles = profilesFor(agents(), ids(), was?.profiles);
    const all = { ...body, ...(profiles.length ? { profiles } : {}) };
    const done = await withPin(host, ui, async (pin) => {
      const got = await ui.send('POST', '/api/vault', pin ? { ...all, password: pin } : all);
      if (pin) openVault(ui, pin); // the next ones need no PIN
      return got;
    }, { text, known: was && modeOf(was, facts().policies) !== 'guard' ? vaultPin() : '' });
    return done && (done.value.secret || all);
  }
  async function post(body) {
    const host = root.querySelector('.X');
    const secret = await put(host, body);
    if (!secret) return;
    try {
      await saveWho(ui, host, [secret], ids());
    } catch (err) {
      ui.toast(`It is saved, but your agents cannot use it yet. ${err.message || ''}`, { kind: 'err' });
      await saved(secret.key);
      return;
    }
    const { overview } = facts();
    const said = capital(inWords(secret, overview));
    await saved(secret.key);
    ui.toast(`${said} is in your Vault`, part === 'key' ? { app: { name: titleOf(secret, overview), logo: logoFor(titleOf(secret, overview), overview, sitesOf(secret)) } } : {});
  }
  async function save(hit) {
    let body;
    f.error = '';
    try { body = bodyNow(); } catch (err) { f.error = err.message; draw(); return; }
    try {
      await busy(hit, () => post(body));
    } catch (err) {
      if (err?.data?.code !== 'VAULT_EXISTS') { f.error = err?.message || 'Loop could not save this.'; draw(); return; }
      draw();
      const answer = await whichStays(body);
      try {
        if (answer === 'new') await busy(hit, () => post({ ...body, overwrite: true }));
        else if (answer === 'both') await busy(hit, () => post(freeName(body)));
      } catch (problem) { f.error = problem?.message || 'Loop could not save this.'; draw(); }
    }
  }
  function freeName(body) {
    const keys = new Set(facts().secrets.map((s) => s.key));
    let n = 2;
    while (keys.has(`${body.key}_${n}`)) n += 1;
    return { ...body, key: `${body.key}_${n}`, ...(body.description ? { description: `${body.description} ${n}` } : {}) };
  }
  /** "You have a Stripe key already": 'new', 'both', or '' when it is closed. */
  function whichStays(body) {
    const host = root.querySelector('.X');
    const there = facts().secrets.find((s) => s.key === body.key);
    const said = inWords(there || { ...body }, facts().overview).replace(/^the /, '');
    const strip = el(h`<div class="CF vt-ask" data-strip role="group"><span><b>You have ${/^[aeiou]/i.test(said) ? 'an' : 'a'} ${said} already</b> Which one stays?</span><span class="BS z"><button type="button" class="B sm" data-v="new">The new one</button><button type="button" class="B o sm" data-v="both">Keep both</button><button type="button" class="J close" data-no aria-label="Cancel"></button></span></div>`);
    const spot = document.createElement('i');
    spot.hidden = true;
    host.append(spot);
    const slide = slideIn(spot, strip);
    strip.querySelector('[data-v=new]').focus({ preventScroll: true });
    return new Promise((resolve) => {
      strip.addEventListener('click', (e) => {
        const b = e.target.closest('button');
        if (!b) return;
        e.stopPropagation();
        slide.close();
        spot.remove();
        resolve(b.dataset.v || '');
      });
    });
  }

  async function saveFound(hit) {
    const list = f.found.filter((v) => v.on);
    const host = root.querySelector('.vt-found');
    const group = f.together ? f.group.trim() : '';
    const made = [];
    await busy(hit, async () => {
      for (const v of list) {
        v.error = '';
        const has = facts().secrets.some((s) => s.key === v.name);
        const site = appOfValue(v.value)?.site;
        const body = { key: v.name, value: v.value, type: TYPES.key, ...(has ? { overwrite: true } : { description: nameOfKey(v.name), ...(site ? { allowedSinks: [`https://${site}`] } : {}) }), ...(group ? { category: group } : {}) };
        try {
          const secret = await put(host, body, `Type your PIN to replace ${v.name}`);
          if (!secret) { v.on = false; continue; }
          made.push(secret);
          v.done = true;
        } catch (err) { v.error = err?.message || 'Loop could not save it'; }
      }
      if (made.length) {
        try { await saveWho(ui, host, made, ids()); } catch (err) { ui.toast(`The keys are saved, but your agents cannot use them yet. ${err.message || ''}`, { kind: 'err' }); }
      }
    });
    f.found = f.found.filter((v) => !v.done);
    if (f.found.some((v) => v.error)) { draw(); return; }
    if (!made.length) { draw(); return; }
    await saved(made[0].key);
    ui.toast(`${plural(made.length, 'key')} ${made.length === 1 ? 'is' : 'are'} in your Vault`);
  }

  /* ----- what a click does ----- */

  const off = [acts(root, {
    found: (hit) => ui.go(`#vault/${encodeURIComponent(hit.dataset.id)}`),
    'is-key': () => { f.isKey = true; draw(); root.querySelector('input[name=name]')?.focus(); },
    'who-open': () => { f.who = !f.who; draw(); },
    who: (hit) => { f.ids = pick(ids(), hit.dataset.value, agents()); draw(); },
    'card-mode': (hit) => { f.mode = hit.dataset.value; draw(); },
    save,
    peek,
    read: () => { if (!find(root.querySelector('textarea[name=source]').value)) { f.error = 'Loop found no keys in this. Each line needs a name and a value: STRIPE_KEY=…'; draw(); } },
    'found-pick': (hit) => { const v = f.found[Number(hit.dataset.i)]; v.on = !v.on; v.error = ''; draw(); },
    together: () => { f.together = !f.together; f.naming = f.together && !f.group.trim(); draw(); if (f.naming) root.querySelector('input[name=group]').focus(); },
    'group-name': () => { f.naming = !f.naming; f.together ||= f.naming; draw(); if (f.naming) root.querySelector('input[name=group]').select(); },
    'found-no': () => { f.found = null; root.replaceChildren(); draw(); root.querySelector('[data-focus]')?.focus(); },
    'save-found': saveFound,
  })];
  const on = (type, fn) => { root.addEventListener(type, fn); off.push(() => root.removeEventListener(type, fn)); };
  on('input', (e) => {
    const { name, value } = e.target;
    if (name === 'text') took(value);
    else if (name === 'name' && part === 'key') f.name = value;
    else if (name === 'sites' && part === 'key') f.sites = value;
    else if (name === 'group') { f.group = value; draw(); }
  });
  on('change', async (e) => {
    if (e.target.name !== 'file' || !e.target.files?.[0]) return;
    const file = e.target.files[0];
    e.target.value = '';
    await readFile(file);
  });
  on('paste', (e) => {
    if (!['text', 'source'].includes(e.target.name)) return;
    const text = e.clipboardData?.getData('text') || '';
    if (e.target.name === 'source') { if (find(text)) e.preventDefault(); return; }
    if (readText(text, { pasted: true }).kind === 'find') return;
    e.preventDefault();
    e.target.value = readText(text, { pasted: true }).kind === 'key' ? readText(text, { pasted: true }).value : '';
    took(text, true);
  });
  on('keydown', (e) => {
    if (e.key === 'Escape' && !e.defaultPrevented && !root.querySelector('[data-strip]')) { // first the text goes, then the page
      if (part === 'key' && f.text && !f.found) { e.target.value = ''; took(''); root.querySelector('input[name=text]').value = ''; } else if (f.found) root.querySelector('[data-act=found-no]').click(); else if (![...root.querySelectorAll('input:not([name=text]), textarea')].some((i) => i.value)) ui.go('#vault');
      e.preventDefault();
    }
    if (e.key !== 'Enter' || e.isComposing || e.target.nodeName !== 'INPUT') return;
    if (e.target.name === 'text' && read().kind === 'find') { root.querySelector('.XB .hit')?.click(); e.preventDefault(); } else if (e.target.name !== 'text' || read().kind === 'key') { root.querySelector('[data-act=save], [data-act=save-found]')?.click(); e.preventDefault(); }
  });
  on('dragover', (e) => { if (e.dataTransfer?.types?.includes('Files')) e.preventDefault(); });
  on('drop', (e) => { const file = e.dataTransfer?.files?.[0]; if (file) { e.preventDefault(); readFile(file); } });
  async function readFile(file) {
    const text = file.size > 300000 ? '' : await file.text().catch(() => '');
    if (dead || find(text, file.name)) return;
    if (part === 'key' && text.trim()) { const input = root.querySelector('input[name=text]'); if (input) { input.value = text.trim(); took(text, true); } return; }
    f.error = 'Loop found no keys in this file.';
    if (part === 'many') draw(); else ui.toast(f.error, { kind: 'err' });
  }

  // What the person gave on the page before.
  queueMicrotask(() => {
    if (dead) return;
    for (const [name, value] of Object.entries(typed?.fields || {})) {
      const input = root.querySelector(`.X [name=${name}]`);
      if (input && value) input.value = value;
    }
    if (f.text) {
      const input = root.querySelector(part === 'card' ? 'input[name=number]' : 'input[name=text]');
      if (input) input.value = f.text;
      if (part === 'key') took(f.text, f.pasted);
      if (part === 'card') f.text = '';
    }
    root.querySelector('[data-focus]')?.focus({ preventScroll: true });
  });

  return {
    draw,
    busy: () => Boolean(f.found || [...root.querySelectorAll('input[name], textarea')].some((i) => i.value)),
    leave() {
      dead = true;
      for (const stop of off) stop();
      f.text = '';
      f.found = null;
      for (const i of root.querySelectorAll('input, textarea')) if (i.type !== 'file') i.value = '';
    },
  };
}
