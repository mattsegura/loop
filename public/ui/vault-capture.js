// An agent needs a key: #vault?capture=<id>, the link that it gives in a chat. One field, one button, and the words
// say where the key goes. The link works one time. A yes to anything else (an address on the own network, a saved
// key to a new site) is a box that the person checks, or a button that says it.
//
// A login goes to Loop in one request: the user name with its password (POST /api/vault/capture). Loop saves both in
// one write, or it saves nothing. When Loop says no, the form says why in words of its own (problemOf), and the
// person can try again on the same form.
import { PRIVATE, acts, btn, busy, checks, choices, empty, field, h, lk, paint, sheet } from './kit.js';
import { infinity, setInfinity } from './loader.js';
import { withPin } from './pin.js';
import { frame } from './shell.js';
import { NO_MANAGER, cardFields, cardFrom, peek, secretField, valuesIn } from './vault-forms.js';
import { capital, findPage, inWords, isMadeKey, logoFor, nameOfKey, siteOf, wordsOfKey } from './vault-words.js';

const OVERVIEW = '/api/overview';
const TRY_AGAIN = 'Loop could not save this. Try again.';
/** Loop says no to a key that the person chose on the form: the form asks for another one. */
const PICKS = new Set(['CAPTURE_PICK_GONE', 'CAPTURE_PICK_REFUSED']);

/** Words that an agent wrote: one line, with no marks that could turn it around. */
const said = (text) => String(text || '').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, ' ').replace(/\s+/g, ' ').trim();

export async function capturePage(root, ui, id) {
  const send = (body = {}) => ui.api('/api/vault/capture', { method: 'POST', redirect: 'error', cache: 'no-store', body: JSON.stringify({ form: id, ...body }) });
  // `bad` is a problem with one field: { ref, at: 'pick' | 'username' | 'value', text }. `error` is one for the form.
  const p = { state: '', info: null, result: null, have: new Map(), yes: new Set(), error: '', bad: null };

  /* ----- the words ----- */

  const agent = () => said(p.info.agent?.name);
  const app = () => p.info?.connection || null;
  const label = () => said(p.info.label) || said(app()?.name) || 'key';
  const what = (name = label()) => inWords({ type: p.info.type, description: name, key: name }).replace(/^the /, '');
  const site = () => siteOf(said(p.info.destinationLabel) || p.info.destination || (app()?.transport === 'stdio' ? '' : app()?.url) || '').split('/')[0];
  const refs = () => (app()?.missingKeys?.length > 1 ? app().missingKeys : ['']);
  const isNew = () => app()?.mode === 'rebind';
  /** The keys of the Vault that the person can give in place of a new one: never the one that another app signs in with. */
  const saved = () => (p.info.existingSecrets || []).filter((s) => !/^conn_/i.test(s.key));
  const choiceOf = (s) => [s.key, said(s.name) && said(s.name) !== s.key ? said(s.name) : nameOfKey(s.key), capital([isMadeKey(s.key) ? '' : s.key, s.guarded ? 'with your PIN' : ''].filter(Boolean).join(', '))];

  function title() {
    const who = agent();
    if (isNew()) return `${who || 'An agent'} wants to send a key to a new site`;
    const it = refs().length > 1 ? `${refs().length} keys for ${said(app().name)}` : `your ${what()}`;
    return who ? `${who} needs ${it}` : `Save ${it}`;
  }
  function why() {
    const text = app() ? '' : said(p.info.purpose).replace(/\.$/, ''); // for an app, Loop itself wrote the purpose
    if (/^to /i.test(text)) return `It wants ${text[0].toLowerCase()}${text.slice(1)}.`;
    if (text) return agent() ? `It says: “${text}”` : text;
    return app() && !isNew() ? `It ${app().update ? 'changes' : 'connects'} ${said(app().name)}.` : '';
  }
  function foot() {
    const never = agent() ? `${agent()} never sees ${refs().length > 1 ? 'them' : 'it'}, and ` : '';
    const goes = refs().length > 1 ? 'They go to your Vault.' : 'It goes to your Vault.';
    if (refs().some((ref) => p.have.get(ref))) return `${never ? `${agent()} never sees your ${refs().length > 1 ? 'keys' : 'key'}. ` : ''}Loop can send ${refs().length > 1 ? 'them' : 'it'} to ${site() || said(app().name)} from now on.`; // a key that the Vault has goes to its other sites, too
    const to = site() ? `Loop sends ${refs().length > 1 ? 'them' : 'it'} only to ${site()}.` : app() ? `only ${said(app().name)} gets ${refs().length > 1 ? 'them' : 'it'}.` : 'Loop asks you before it goes to a site.';
    return `${goes} ${never || ''}${never ? to : capital(to)}`;
  }

  /* ----- how it looks ----- */

  function fieldOf(ref, i) {
    const type = p.info.type;
    const name = ref ? wordsOfKey(ref) : type === 'note' ? label() : capital(what());
    const have = p.have.get(ref);
    const bad = (at) => (p.bad?.ref === ref && p.bad.at === at ? p.bad.text : '');
    if (have !== undefined) {
      return h`<div class="FD" data-key="have:${ref}"><label><span>${name}</span></label><div class="vt-own">${choices([...saved().map(choiceOf), ['', 'Another key']], have, 'pick', { data: { ref } })}</div>${bad('pick') ? h`<p class="er" role="alert">${bad('pick')}</p>` : ''}</div>`;
    }
    if (type === 'payment') return cardFields();
    if (type === 'note') return h`<div class="${PRIVATE}">${field({ label: name, name: 'value', area: true, placeholder: 'Type it here', data: i ? {} : { focus: '' } })}</div>`;
    return h`${type === 'login' ? field({ label: 'Email or user name', name: `username:${ref}`, error: bad('username'), data: { ...NO_MANAGER, focus: '' } }) : ''}${secretField({ label: type === 'login' ? 'Password' : name, name: `value:${ref}`, placeholder: 'Paste it here', focus: !i && type !== 'login', error: bad('value') })}${ref && saved().length ? h`<div class="vt-under">${lk('Use a key that you have', 'have', { kind: 'm', data: { ref } })}</div>` : ''}`;
  }
  /** Does a field of the form show this problem? A card and a note have no line for it: the form says it. */
  const fieldShows = ({ ref, at }) => refs().includes(ref) && (at === 'pick' ? p.have.get(ref) !== undefined : p.have.get(ref) === undefined && p.info.type !== 'payment' && p.info.type !== 'note' && (at === 'value' || p.info.type === 'login'));
  /** The person chose again for this key: what the form said about the choice before is not true any more. */
  const answered = (ref) => { if (p.bad?.ref === ref) p.bad = null; p.error = ''; };
  /** Says a problem: at its field when the form has one for it, else above the button. */
  function tell({ text, at = '', ref = '' }) {
    const bad = at ? { ref: refs().includes(ref) ? ref : refs()[0], at, text } : null;
    if (bad && !isNew() && fieldShows(bad)) { p.bad = bad; p.error = ''; } else { p.bad = null; p.error = text; }
    draw();
  }
  /** What the person says yes to with a box of its own. */
  function musts() {
    const c = app();
    return [
      c?.moves && ['move', `Move ${said(c.name)} to ${siteOf(c.url)}`, `It is at ${siteOf(c.fromUrl) || 'another address'} now.`],
      c?.privateAddress && ['trust', `I know the address ${c.url}`, 'It is on a computer or a network of your own.'],
    ].filter(Boolean);
  }
  function form() {
    const own = !refs()[0] && saved().length && p.have.get('') === undefined;
    const find = p.info.type === 'api_key' || !p.info.type ? findPage(site(), nameOfKey(label())) : '';
    const must = musts();
    return sheet({
      title: title(),
      sub: why(),
      body: h`<div class="P vt-cap ${PRIVATE}"><form class="vt-col" data-form autocomplete="off"><div class="vt-lp" data-keep>${infinity({ state: 'idle', name: said(app()?.name) || label(), logo: logoFor(said(app()?.name) || nameOfKey(label()), ui.peek(OVERVIEW), [site()]), label: title() })}</div>
        <div class="vt-fields">${refs().map(fieldOf)}</div>
        ${must.length ? h`<div class="vt-must" data-key="must">${checks(must, p.yes, 'yes')}</div>` : ''}
        ${p.error ? h`<p class="er" role="alert" data-key="error">${p.error}</p>` : ''}
        ${btn('Save it', { type: 'submit', size: 'lg fw', disabled: must.some(([v]) => !p.yes.has(v)) })}
        ${find || own ? h`<div class="ct vt-links">${find ? h`<a class="lk m" href="${find}" target="_blank" rel="noopener noreferrer">Where do I find it?</a>` : ''}${own ? lk('Use a key that you have', 'have', { kind: 'm', data: { ref: '' } }) : ''}</div>` : ''}
        </form><div class="PF"><span>${foot()}</span></div></div>`,
    });
  }
  /** A saved key of the Vault to a site that it never went to. No is the plain answer. */
  function newSite() {
    const keys = p.info.rebind?.keys || [];
    const now = [...new Set(keys.flatMap((k) => (k.allowedSinks || []).map(siteOf)))];
    const name = keys.map((k) => inWords({ type: 'api_key', description: said(k.name) && said(k.name) !== k.key ? said(k.name) : nameOfKey(k.key), key: k.key })).join(' and ') || 'the key';
    return sheet({
      title: title(),
      sub: why(),
      body: h`<div class="P vt-cap ${PRIVATE}"><div class="vt-col"><div class="vt-to"><b>${site() || said(app().name)}</b><p>${capital(name)} ${keys.length > 1 ? 'go' : 'goes'} only to ${now.join(', ') || 'another site'} now.</p></div>
        ${p.error ? h`<p class="er" role="alert">${p.error}</p>` : ''}
        ${btn('No', { size: 'lg fw', href: '#home' })}<div class="ct vt-links">${lk('Allow this site', 'allow', { kind: 'm' })}</div></div>
        <div class="PF"><span>${`Only ${site() || said(app().name)} gets it, and ${agent() || 'the agent'} never sees it.`}</span></div></div>`,
    });
  }
  function done() {
    const { connection, connectionError, grantError } = p.result;
    const many = refs().length > 1;
    const inVault = many ? 'The keys are in your Vault.' : isNew() ? `The key can go to ${site() || said(app().name)} now.` : p.have.get('') ? `${said(app()?.name) || 'It'} uses a key that you have.` : `${capital(inWords({ type: p.info.type, description: label(), key: label() }))} is in your Vault.`;
    const bad = connectionError ? `Loop could not connect ${said(app().name)}: ${connectionError}` : grantError ? `${agent()} cannot use it yet: ${grantError}` : '';
    return sheet({
      title: bad ? 'It is saved, but there is more to do' : agent() ? `${agent()} can go on` : connection ? `${said(connection.name || app()?.name)} works now` : 'It is saved',
      sub: bad || [inVault, agent() ? 'You can go back to your chat.' : ''].filter(Boolean).join(' '),
      body: h`<div class="P vt-cap"><div class="vt-col"><div class="vt-lp" data-keep>${infinity({ state: bad ? 'error' : 'done', name: said(app()?.name) || label(), logo: logoFor(said(app()?.name) || nameOfKey(label()), ui.peek(OVERVIEW), [site()]) })}</div>
        <div class="ct vt-go">${bad && app() ? btn('Look at your apps', { size: 'lg', href: '#home' }) : bad ? btn('Look at the agent', { size: 'lg', href: `#agents/${encodeURIComponent(p.info.agent?.id || '')}` }) : btn('Go to Home', { size: 'lg', href: '#home' })}${btn('Open the Vault', { kind: 'g', size: 'lg', act: 'vault' })}</div></div></div>`,
    });
  }
  const ended = () => sheet({ title: 'This link ended', body: empty({ icon: 'clock', title: 'It worked one time, or it is too old', text: p.info?.connection?.gone ? `${said(p.info.connection.name)} is not in Loop any more. Ask your agent for a new link.` : 'Ask your agent for a new one.', action: btn('Go to Home', { href: '#home' }) }) });
  const silent = () => sheet({ title: 'Loop does not answer', body: empty({ icon: 'nowifi', title: 'The link is still good', text: 'Look at your connection, then try again.', action: btn('Try again', { act: 'again' }) }) });

  function draw() {
    paint(root, { form: isNew() ? newSite : form, done, ended, silent }[p.state]());
  }
  const turn = (state) => { p.state = state; root.replaceChildren(); draw(); };

  /* ----- saving ----- */

  async function start() {
    try {
      [p.info] = await Promise.all([send(), ui.peek(OVERVIEW) || ui.load(OVERVIEW, () => {}).catch(() => {})]); // Loop knows the logos of the apps
      turn(p.info.connection?.gone ? 'ended' : 'form');
    } catch (err) {
      turn(err?.status >= 400 && err.status < 500 && err.status !== 429 ? 'ended' : 'silent');
    }
  }
  function bodyNow() {
    const got = valuesIn(root.querySelector('.P'));
    const plain = (v) => (p.info.type === 'login' || p.info.type === 'note' ? v : String(v || '').trim());
    const isCard = p.info.type === 'payment';
    // The user name of a login goes with its password, in the same request: Loop saves the two in one write.
    const user = (ref) => { const name = p.info.type === 'login' ? String(got[`username:${ref}`] || '').trim() : ''; return name ? { username: name } : {}; };
    if (refs().length > 1) {
      return {
        entries: refs().map((ref) => {
          const have = p.have.get(ref);
          if (have === null) throw new Error(`Choose the ${wordsOfKey(ref)} first.`);
          const value = plain(got[`value:${ref}`]);
          if (!have && !value) throw new Error(`Paste the ${wordsOfKey(ref)} first.`);
          return have ? { ref, existingKey: have } : { ref, value, ...user(ref) };
        }),
      };
    }
    if (p.have.get('') === null) throw new Error('Choose a key first.');
    if (p.have.get('')) return { existingKey: p.have.get('') };
    if (isCard) { const card = cardFrom(got); return { value: card.value, label: card.description }; }
    const value = plain(got['value:'] ?? got.value);
    if (!value) throw new Error(p.info.type === 'login' ? 'Type the password first.' : 'Paste it first.');
    return { value, ...user('') };
  }
  async function save(hit) {
    p.error = '';
    p.bad = null;
    let body;
    try { body = bodyNow(); } catch (err) { p.error = err.message; draw(); return; }
    if (p.info.agent?.name) body.allowAgent = true;
    if (p.info.destination) body.bindDestination = true;
    if (app()) Object.assign(body, { connect: true }, app().moves ? { confirmMove: true } : {}, app().privateAddress ? { trustPrivateAddress: true } : {});
    if (await post(hit, body)) finish(); // one request: nothing of a login is saved after it
  }
  async function post(hit, body) {
    try {
      setInfinity(root, 'loading');
      const answer = await busy(hit, () => withPin(root.querySelector('.P'), ui, (pin) => send(pin ? { ...body, password: pin } : body)));
      setInfinity(root, 'idle');
      if (!answer) return false;
      p.result = answer.value || {};
      return true;
    } catch (err) {
      if (err?.status === 410) { turn('ended'); return false; }
      setInfinity(root, 'idle');
      if (PICKS.has(err?.data?.code) && !isNew()) await chooseAgain(err);
      else tell(problemOf(err));
      return false;
    }
  }

  /* ----- when Loop says no ----- */

  /** What the form says then: a short line about this form, and not the words that the server sent (P2-8). */
  function problemOf(err) {
    const code = err?.data?.code || '';
    const type = p.info.type;
    const name = said(app()?.name) || 'the app';
    const newLink = 'Ask your agent for a new link.';
    const known = {
      CAPTURE_PICK_GONE: { text: `That key is not in your Vault any more. ${newLink}` }, // a form with no key to choose
      CAPTURE_PICK_REFUSED: { text: `${capital(name)} cannot use that key. ${newLink}` },
      VAULT_USERNAME_INVALID: { at: 'username', text: 'Use a shorter user name, on one line.' },
      CAPTURE_VALUE_INVALID: { at: 'value', text: type === 'login' ? 'That password is too long.' : type === 'note' ? 'That note is too long.' : 'That is too long for a key. Paste only the key.' },
      VAULT_CAPACITY: { text: 'Your Vault is full. Remove a secret that you do not use, then try again.' },
      VAULT_BINDING_MISMATCH: { text: `A key of ${name} is locked to other sites. Change its lock in the Vault first.` },
      CAPTURE_CONNECTION_GONE: { text: `${capital(name)} is not in Loop any more. ${newLink}` },
      CAPTURE_CONNECTION_CHANGED: { text: `${capital(name)} changed after your agent asked. ${newLink}` },
      CAPTURE_CONNECTION_SIGNED_IN: { text: `Only you can move ${name}. On Home, open the app.` },
      CAPTURE_CONFIRM_NEEDED: { text: 'Check the box first.' },
    }[code];
    if (known) return known;
    if (err?.status === 429) return { text: 'Too many tries. Wait a minute, then try again.' };
    if (!err?.status) return { text: 'Loop does not answer. Look at your connection, then try again.' };
    if (err.data?.step === 'connection') {
      // The keys were good and the app was not: Loop wrote the reason for the owner, as on the page after a save.
      const reason = said(err.message);
      return { text: reason && !/^Could not (check the connection|complete connection setup)\.?$/.test(reason) ? `Loop could not connect ${name}: ${reason}` : `Loop could not connect ${name}. Try again.` };
    }
    return { text: TRY_AGAIN };
  }
  /**
   * A key that the person chose is not there now, or this app cannot use it. The link is still good: the row asks
   * again with the keys that are left, or it takes a new key when no key is left.
   */
  async function chooseAgain(err) {
    const removed = err.data.code === 'CAPTURE_PICK_GONE';
    const picked = [...p.have].filter(([, key]) => key).map(([ref]) => ref);
    const ref = picked.includes(err.data.ref) ? err.data.ref : picked[0] ?? refs()[0];
    const key = p.have.get(ref);
    try {
      const info = await send(); // the list of the page is old
      if (info?.connection?.gone) { p.info = info; turn('ended'); return; }
      if (info?.type) p.info = info;
    } catch (again) {
      if (again?.status === 410) { turn('ended'); return; }
      // Loop does not answer now: the old list without that key is enough to go on
    }
    if (key && p.info.existingSecrets) p.info.existingSecrets = p.info.existingSecrets.filter((s) => s.key !== key);
    const left = saved();
    for (const [r, k] of [...p.have]) {
      if (!k || left.some((s) => s.key === k)) continue;
      if (left.length) p.have.set(r, null); else p.have.delete(r);
    }
    const why = removed ? 'That key was removed.' : `${capital(said(app()?.name) || 'this app')} cannot use that key.`;
    tell({ ref, at: left.length ? 'pick' : 'value', text: `${why} ${left.length ? 'Choose another one.' : 'Paste a new one.'}` });
  }
  function finish() {
    if (location.hash.startsWith('#vault?')) history.replaceState(null, '', '#vault'); // the link is used
    if (!ui.isCurrent()) return;
    turn('done');
    root.querySelector('.sh-h')?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }

  acts(root, {
    peek,
    again: (hit) => busy(hit, start),
    yes: (hit) => { const v = hit.dataset.value; if (!p.yes.delete(v)) p.yes.add(v); draw(); },
    have: (hit) => { // of several keys Loop does not choose one: the wrong one would go to this app
      const keys = saved();
      p.have.set(hit.dataset.ref, keys.length === 1 ? keys[0].key : null);
      answered(hit.dataset.ref);
      draw();
    },
    pick: (hit) => {
      const { ref, value } = hit.dataset;
      if (value) p.have.set(ref, value); else p.have.delete(ref);
      answered(ref);
      draw();
      if (!value) root.querySelector('.vt-fields input')?.focus();
    },
    allow: async (hit) => { p.error = ''; p.bad = null; if (await post(hit, { confirmRebind: true, connect: true })) finish(); },
    vault: () => ui.go('#vault'),
  });
  root.addEventListener('submit', (e) => { e.preventDefault(); const go = root.querySelector('[type=submit]'); if (go && !go.disabled) save(go); });

  ui.back(null);
  ui.title('Save a key');
  await start();
  return {
    refresh() {},
    route: () => false,
    busy: () => p.state === 'form',
    shown: () => frame({ bare: true }),
    destroy() { for (const i of root.querySelectorAll('input, textarea')) i.value = ''; },
  };
}
