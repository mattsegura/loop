// What the field of Add does with a thing that a person pasted (add-paste.js says what it is, C6): one row that says
// what Loop understood and what the click does. A question (where does it run, what is this key for) comes in its place.
// A secret is in `s.paste` (memory of the page) until it is saved.
import { loginIn, siteOf } from './add-paste.js';
import { THIS_MAC, bringIn } from './add-found.js';
import { computersFor, runCard, runOn, setupOf } from './add-run.js';
import { OVERVIEW, addLink, addQuietly, canHaveMore, newKey } from './add-works.js';
import { knownLogo } from './facts.js';
import { idOf } from './find.js';
import { btn, busy, field, h, logo, names, plural, tile } from './kit.js';
import { nice } from './names.js';
import { withPin } from './pin.js';
import { openVault, vaultPin } from './vault-lock.js';

// The app of a web address that has another name.
const HOSTS = { 'mail.google.com': 'gmail', 'calendar.google.com': 'googlecalendar', 'drive.google.com': 'googledrive', 'docs.google.com': 'googledrive', 'sheets.google.com': 'googlesheets', 'outlook.live.com': 'outlook', 'outlook.office.com': 'outlook', 'app.slack.com': 'slack', 'trello.com': 'trello', 'zoom.us': 'zoom' };
// The apps of the catalog that a pasted key can open: their keys go to them as they are.
const TAKES_KEY = new Set(['stripe', 'github', 'linear', 'supabase']);
const SECRET_LINE = /(KEY|TOKEN|SECRET|PASS|PASSWD|PASSWORD|PWD|CREDENTIALS?|AUTH|PRIVATE|CERT|DSN|DATABASE_URL|WEBHOOK|SALT|COOKIE|BEARER|PIN)(_|$)/i;
const WHY = { not_mcp: 'It is a website, and not an app that agents can use.', refused: 'It does not let Loop in.' };

const hostOf = (url) => { try { return new URL(url).hostname.toLowerCase(); } catch { return ''; } };
/** Two addresses of one server: "https://mcp.acme.com/mcp/" and "http://MCP.acme.com/mcp" */
const bare = (url) => { try { const u = new URL(url); return `${u.host}${u.pathname.replace(/\/+$/, '')}`.toLowerCase(); } catch { return ''; } };
const keyName = (name) => String(name).normalize('NFKD').replace(/\p{M}/gu, '').toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 80);

export function pasted({ ui, root, got, s, draw, things, rowOf, moreOf, take, leave }) {
  let look = null; // the link that Loop looks at: { url, wait (the question to the server), found (its answer) }
  let soon = 0;
  let computers = null; // where a program can run (add-run.js)

  const row = (key, lead, name, sub, act, run, more = {}) => ({ key, lead, name, sub, act, run, ...more });
  const page = (key, lead, name, sub, href, act = 'Open') => ({ items: [row(key, lead, name, sub, act, () => ui.go(href))] });
  /** A form of the Vault, or the page that invites a person, with what was pasted in its fields. */
  const form = (key, lead, name, sub, act, go) => ({ items: [row(key, lead, name, sub, act, async () => { await go(); leave(); })] });
  const secret = (part, fields) => async () => (await import('./vault.js')).startSecret(ui, part, fields);
  const ask = (card) => { s.card = card; draw(); root.querySelector('.ad-q input, .ad-q .B')?.focus({ preventScroll: true }); };
  const no = btn('No', { act: 'card-no', kind: 'g', size: 'sm' });

  /* ---------- a link ---------- */

  async function probe(url, hops = 3) {
    const found = await ui.send('POST', '/api/mcps/probe', { url });
    if (found.status === 'redirect' && hops && siteOf(hostOf(found.redirectUrl)) === siteOf(hostOf(url))) return probe(found.redirectUrl, hops - 1);
    if (found.status === 'redirect') return { ...found, url, error: `This app has a new address: ${hostOf(found.redirectUrl)}.` };
    return found.status === 'error' ? { ...found, error: WHY[found.reason] || 'It does not answer.' } : found;
  }
  function lookAt(url) {
    const mine = { url, found: null, wait: null };
    look = mine;
    mine.wait = probe(url).catch((err) => ({ status: 'error', error: err.message }));
    mine.wait.then((found) => { mine.found = found; if (look === mine) draw(); });
  }

  /** The app that this link is of, when Loop knows it. */
  function knownAt(thing) {
    if (thing.mask) return null; // a link with a key in it opens one account: not another one of that app
    const { have, add } = things();
    const same = have.find((t) => t.kind === 'app' && t.app.accounts.some((m) => m.url && bare(m.url) === bare(thing.url)));
    if (same) return same;
    const id = HOSTS[thing.host] || idOf(thing.name);
    const urlOf = (t) => got.catalog?.items?.find((i) => i.id === t.from?.catalog)?.url || '';
    return add.find((t) => urlOf(t) && siteOf(hostOf(urlOf(t))) === siteOf(thing.host))
      || (thing.server ? null : have.find((t) => t.kind === 'app' && idOf(t.name) === id))
      || add.find((t) => t.id === id) || null;
  }

  function link(thing) {
    const known = knownAt(thing);
    if (known?.kind === 'add') return { items: [rowOf(known)] };
    if (known) return { items: [rowOf(known), canHaveMore(known.app.main) ? moreOf(known) : null] };
    const found = look?.url === thing.url ? look.found : null;
    const app = { name: thing.name, logo: knownLogo(thing.name) };
    const add = (at = found || look?.wait || probe(thing.url)) => addLink(ui, { ...app, url: found?.url || thing.url, headers: Object.keys(thing.headers).length ? thing.headers : null }, at);
    const one = (sub, act = 'Connect', run = () => add()) => ({ items: [row('link', logo(app), app.name, sub, act, run)] });
    if (found?.status === 'redirect') {
      const host = hostOf(found.redirectUrl);
      if (look.old) return one(`It sends Loop to ${host}`, 'Connect', () => add({ status: 'ready', url: thing.url }));
      return { card: { lead: tile('link'), title: `${app.name} has a new address`, text: `It is now ${host}.`, buttons: h`${btn('Use the new one', { act: 'new-link', size: 'sm' })}${btn('Keep the old one', { act: 'old-link', kind: 'g', size: 'sm' })}` } };
    }
    if (found?.status === 'error') {
      return {
        card: { lead: tile('link'), title: `Loop found no app at ${thing.host}`, text: found.error, buttons: btn('Copy a prompt', { act: 'prompt', size: 'sm' }) },
        items: [
          row('own', tile('link', 'ad'), 'Add your own app', 'With its name and its key', 'Open', () => import('./add-own.js').then(({ startOwn }) => startOwn(ui, thing.url))),
          row('skill', tile('file'), 'Read it as a skill', 'An agent reads it, and saves what it learned', 'Open', () => ui.go(`#skills/add?q=${encodeURIComponent(thing.url)}`)),
        ],
      };
    }
    if (thing.mask) return one('Your key goes to the Vault', 'Save and connect');
    if (found?.status === 'ready') return one('It needs no sign-in', 'Add');
    if (found?.status === 'api_key') return one('It wants a key. The key goes to your Vault');
    if (found?.status === 'oauth') return one(`You sign in at ${String(found.authHost || thing.host).replace(/^www\./, '')}`);
    return one(look?.url === thing.url ? 'Loop looks at this link' : thing.host);
  }

  /* ---------- a command, and the settings of another app ---------- */

  const findComputers = async () => { computers = await computersFor(ui); draw(); };
  const isOn = () => (computers || []).filter((c) => c.online);
  const bring = (thing) => bringIn(ui, () => ui.send('POST', '/api/mcps/import', { json: thing.text, profile: 'all' }), { app: thing.names.length === 1 ? { name: thing.names[0], logo: knownLogo(thing.names[0]) } : null });

  /* ---------- a secret ---------- */

  /** Saves secrets, and every agent can use them (as on the page of the Vault). entries: [{ key, value, name, site }]; `there` = the names that the Vault has already. */
  async function toVault(entries, there = new Set()) {
    const host = root.querySelector('.ad-x');
    const made = [];
    for (const { key, value, name = '', site = '' } of entries) {
      const body = { key, value, type: 'api_key', ...(there.has(key) ? { overwrite: true } : { ...(name ? { description: name } : {}), ...(site ? { allowedSinks: [`https://${site}`] } : {}) }) };
      const done = await withPin(host, ui, async (pin) => {
        const got = await ui.send('POST', '/api/vault', pin ? { ...body, password: pin } : body);
        if (pin) openVault(ui, pin); // the next ones need no PIN
        return got;
      }, { text: 'Type your PIN to replace it', known: body.overwrite ? vaultPin() : '' });
      if (!done) break;
      made.push(done.value.secret || { key });
    }
    if (!made.length) return;
    const { saveWho } = await import('./vault-who.js');
    const { agentKeys = [] } = ui.peek(OVERVIEW) || {};
    await saveWho(ui, host, made, new Set(agentKeys.map((a) => a.id))).catch(() => ui.toast('It is saved, but your agents cannot use it yet.', { kind: 'err' }));
    const text = made.length > 1 ? `${made.length} secrets are in your Vault` : `${entries[0].name || 'It'} is in your Vault`;
    leave();
    ui.go('#vault');
    ui.toast(text);
  }
  /** Saves them; when one is there already, asks first. */
  const keep = (entries, hit) => busy(hit, async () => {
    const there = new Set(((await ui.fresh('/api/vault')).secrets || []).map((one) => one.key));
    if (!entries.some((e) => there.has(e.key))) { await toVault(entries); return; }
    const many = entries.length > 1;
    const { app = '' } = s.paste || {};
    const said = app ? `${/^[aeiou]/i.test(app) ? 'an' : 'a'} ${app} key` : `“${entries[0].name || entries[0].key}”`;
    s.waits = { entries, there };
    ask({ lead: tile('key'), title: many ? 'You have some of these already' : `You have ${said} already`, text: many ? 'Which ones stay?' : 'Which one stays?', buttons: h`${btn(many ? 'The new ones' : 'The new one', { act: 'replace', size: 'sm' })}${btn(many ? 'The old ones' : 'Keep both', { act: many ? 'old' : 'both', kind: 'o', size: 'sm' })}${btn('Cancel', { act: 'card-no', kind: 'g', size: 'sm' })}` });
  });

  function key(thing) {
    if (thing.agent) return page('agent', tile('bot'), 'This is the key of an agent', 'Keep it in that agent. Loop knows it already', '#agents');
    const { have, add } = things();
    const id = idOf(thing.app);
    const mine = id ? have.find((t) => t.kind === 'app' && idOf(t.name) === id) : null;
    const other = id ? add.find((t) => t.id === id) : null;
    const bad = mine?.app.fix.find((f) => f.state === 'key')?.account;
    const item = got.catalog?.items?.find((i) => i.id === id && i.available !== false);
    const entry = { key: thing.vault || `${keyName(thing.app)}_KEY`, value: thing.key, name: thing.app ? `${thing.app} key` : '', site: thing.site };
    const pic = logo(mine?.app || other || { name: thing.app, logo: knownLogo(id) });
    const only = row('vault', tile('lock'), 'Only save it in your Vault', 'Your agents use it by its name, and never see it', 'Save', (hit) => keep([entry], hit));
    if (bad) return { items: [row('key', pic, mine.name, 'Its key does not work. Use this one', 'Save', () => newKey(ui, bad, thing.key)), only] };
    if (thing.hub && !mine) {
      const send = () => ui.send('POST', '/api/mcps/hub-key', { provider: thing.hub, apiKey: thing.key }).catch((err) => { throw err.status === 401 ? new Error(`${thing.app} did not accept the key. Copy it again.`) : err; });
      return { items: [row('key', pic, thing.app, 'Your key goes to the Vault', 'Save and connect', () => addQuietly(ui, { id, name: thing.app, logo: knownLogo(id) }, send)), only] };
    }
    if (item?.url && TAKES_KEY.has(id) && !mine) {
      const connect = () => addLink(ui, { name: item.name, logo: knownLogo(id), url: item.url, more: { token: thing.key } }, { status: 'ready', url: item.url });
      return { items: [row('key', pic, item.name, 'Your key goes to the Vault', 'Save and connect', connect), only] };
    }
    if (thing.app) return { items: [row('key', pic, thing.app, 'Your key goes to the Vault', 'Save', (hit) => keep([entry], hit))] };
    if (thing.vault) return { items: [row('key', tile('key'), thing.vault, 'It goes to your Vault', 'Save', (hit) => keep([{ ...entry, name: '' }], hit))] };
    return { card: { lead: tile('key'), title: 'What is this key for?', text: 'It goes to your Vault. Your agents use it by its name, and never see it.', form: h`<form class="ad-form" data-form="key">${field({ name: 'name', placeholder: 'Stripe', max: 60, required: true })}${btn('Save', { type: 'submit' })}</form>` } };
  }
  const secretsOf = (thing) => thing.entries.filter(({ name, value }) => SECRET_LINE.test(name) || /^[a-z][a-z0-9+.-]*:\/\/[^/\s]*:[^/\s]*@/i.test(value));

  /* ---------- every kind ---------- */

  const addApi = (t, url) => addQuietly(ui, { name: t.name }, () => ui.send('POST', '/api/mcps/import-api', { kind: t.how, name: t.name, url, ...(t.specText ? { specText: t.specText } : {}) }), { typed: true });
  const open = (thing) => { if (thing.here) location.assign(thing.url); else window.open(thing.url, '_blank', 'noopener'); };
  const line = (text) => text.trim().split(/\r?\n/)[0].replace(/^#+\s*/, '').slice(0, 90);
  const write = (start) => import('./skills-edit.js').then(({ startNew }) => startNew(ui, start));

  const KINDS = {
    link,
    key,
    api(t) {
      if (t.url) return { items: [row('api', tile('braces'), t.name, 'An API. Loop makes tools from it', 'Add', () => addApi(t, t.url))] };
      return { card: { lead: tile('braces'), title: `Where is ${t.name}?`, text: 'Its description does not say its address.', form: h`<form class="ad-form" data-form="api">${field({ name: 'url', type: 'url', placeholder: 'https://api.acme.com', required: true })}${btn('Add', { type: 'submit' })}</form>` } };
    },
    command: (t) => ({ items: [row('command', logo({ name: t.name, logo: knownLogo(t.name) }), t.name, isOn().length > 1 ? 'Runs on your computer' : `Runs on ${isOn()[0]?.name || computers?.[0]?.name || THIS_MAC}`, 'Add', async () => { if (!computers) await findComputers(); ask(runCard(t, computers)); })] }),
    config(t) {
      const one = t.names.length === 1;
      const here = isOn().find((c) => !c.id); // only the computer of this Loop runs a program of pasted settings
      const run = (hit) => (t.runs.length && here
        ? ask({ lead: tile('term'), title: `Run ${t.runs.length === 1 ? 'this' : 'these'} on ${here.name}?`, code: t.runs.join('\n'), buttons: h`${btn(t.runs.length === 1 ? 'Run it' : 'Run them', { act: 'bring', size: 'sm' })}${no}` })
        : busy(hit, () => bring(t)));
      return { items: [row('config', one ? logo({ name: t.names[0], logo: knownLogo(t.names[0]) }) : tile('layers'), one ? t.names[0] : `${t.names.length} apps`, one ? (t.runs.length ? `Runs on ${here?.name || THIS_MAC}` : 'From the settings of another app') : names(t.names, 4), 'Add', run)] };
    },
    env(t) {
      const list = secretsOf(t);
      if (!list.length) return { items: [row('env', tile('key'), 'These are settings', 'Loop sees no secret in them', '', () => {})] };
      return { items: [row('env', tile('key'), `Save ${plural(list.length, 'secret')}`, names(list.map((e) => e.name), 3), 'Save', (hit) => keep(list.map((e) => ({ key: e.name, value: e.value })), hit))] };
    },
    note: (t) => ({ items: [
      row('note', tile('note'), 'Save it as a note', line(t.text), 'Save', (hit) => busy(hit, async () => { const { memory } = await ui.send('POST', '/api/memory', { content: t.text }); await ui.fresh('/api/memory').catch(() => null); ui.go(memory?.id ? `#memory/${encodeURIComponent(memory.id)}` : '#memory'); })),
      row('skill', tile('file'), 'Make it a skill', 'You read it first', 'Open', () => write({ content: t.text })),
    ] }),
    skilltext: (t) => ({ items: [row('skill', tile('file'), t.name, 'A skill. You read it first', 'Add', () => write({ content: t.text }))] }),
    skill: (t) => page('skill', tile('file'), t.name, 'A skill', `#skills/add?q=${encodeURIComponent(t.url)}`, 'Add'),
    repo: (t) => ({ items: [
      row('agent', tile('spark'), 'Let an agent connect it', t.name, 'Copy a prompt', () => ui.copy(`Connect ${t.url} to my Loop. Find how it connects, set it up with Loop, and tell me when it works.`, 'Copied. Give it to an agent.')),
      row('skill', tile('file'), 'Read it as a skill', 'An agent reads it, and saves what it learned', 'Open', () => ui.go(`#skills/add?q=${encodeURIComponent(t.url)}`)),
    ] }),
    shared: (t) => ({ items: [row('shared', tile('layers'), 'Something for your Loop', 'Somebody shared it. You read it first', 'Open', () => (t.here ? ui.go(`#install/${encodeURIComponent(t.token)}`) : open(t)))] }),
    bundle: (t) => page('shared', tile('layers'), 'A profile', 'Somebody shared it. You read it first', t.hash),
    invite: (t) => ({ items: [row('invite', tile('user'), 'An invite', 'Somebody lends you apps', 'Open', () => open(t))] }),
    theirs: (t) => ({ items: [row('theirs', tile('login'), 'A sign-in link', 'Somebody wants you to sign in for them', 'Open', () => open(t))] }),
    agentlink: (t) => ({ items: [row('agentlink', tile('bot'), 'A link for an agent', 'Give it to the agent', 'Copy', () => ui.copy(t.url))] }),
    self: () => page('self', tile('bot'), 'This is your Loop', 'Add an agent, and it uses this address', '#agents/add', 'Add an agent'),
    page: (t) => page('page', tile('ext'), 'A page of your Loop', t.hash, t.hash),
    computer: () => page('computer', tile('mac'), 'Add a computer', 'Its agents and apps join your Loop', '#agents/add-computer', 'Add'),
    code: (t) => (ui.inAccount() ? { items: [row('code', tile('bot'), 'Sign in an agent', `It shows the code ${t.code}`, 'Open', () => location.assign(`/?loop-device=${encodeURIComponent(t.code)}`))] } : page('code', tile('bot'), 'Add an agent', '', '#agents/add')),
    email: (t) => (got.people?.available === false ? page('email', tile('note'), 'Save it as a note', t.email, `#memory/add?q=${encodeURIComponent(t.email)}`) : form('email', tile('user'), `Invite ${t.email}`, 'You choose the apps that you lend', 'Invite', async () => (await import('./people.js')).startInvite(ui, nice(t.email.split('@')[0].replace(/\+.*$/, ''))))),
    card: (t) => form('card', tile('card'), 'Save a card', 'It goes to your Vault. Your agents pay with it and never see it', 'Add', secret('card', { number: t.number })),
    logins: () => page('login', tile('login'), 'These are logins', 'They belong in your Vault. Add them one by one', '#vault/add/login'),
    words: (t) => form('words', tile('lock'), 'Save it in your Vault', 'Only you can see it there', 'Add', secret('note', { value: t.text })),
    login: (t) => form('login', tile('login'), 'Save a login', 'It goes to your Vault. Your agents sign in with it and never see it', 'Add', secret('login', loginIn(t.text))),
    script: () => ({ items: [], card: { lead: tile('term'), title: 'Loop does not run this', text: 'Run it in the terminal of your computer.', buttons: btn('OK', { act: 'clear', size: 'sm' }) } }),
  };

  const tell = (err) => ui.toast(err.message || 'That did not work.', { kind: 'err' });
  const acts = {
    'new-link': () => take(look.found.redirectUrl),
    'old-link': () => { look.old = true; draw(); },
    run: (hit) => busy(hit, () => runOn(ui, s.paste, computers.find((c) => c.id === hit.dataset.id))).catch(tell),
    bring: (hit) => busy(hit, () => bring(s.paste)).catch(tell),
    'new-computer': (hit) => busy(hit, async () => ui.go(`#agents/add-computer?resume_install=${encodeURIComponent(await setupOf(ui, s.paste))}`)).catch((err) => (err.status === 404 ? ui.go('#agents/add-computer') : tell(err))),
    replace: (hit) => busy(hit, () => toVault(s.waits.entries, s.waits.there)).catch(tell),
    old: (hit) => {
      const rest = s.waits.entries.filter((e) => !s.waits.there.has(e.key));
      if (rest.length) busy(hit, () => toVault(rest)).catch(tell);
      else { leave(); ui.go('#vault'); }
    },
    both: (hit) => busy(hit, async () => {
      const { entries: [entry], there } = s.waits;
      let n = 2;
      while (there.has(`${entry.key}_${n}`)) n += 1;
      await toVault([{ ...entry, key: `${entry.key}_${n}`, name: entry.name ? `${entry.name} ${n}` : '' }]);
    }).catch(tell),
  };

  return {
    acts,
    /** The field has this thing now (null = only words). */
    begin(thing, { typed = false } = {}) {
      clearTimeout(soon);
      if (thing?.kind !== 'link' || look?.url !== thing.url) look = null;
      if (thing?.kind === 'link' && !look && !knownAt(thing)) soon = setTimeout(() => { lookAt(thing.url); draw(); }, typed ? 500 : 0);
      if ((thing?.kind === 'command' || thing?.kind === 'config') && !computers) findComputers();
    },
    /** What the field shows for it: { groups, mode, card }. */
    results(thing) {
      const { items = [], card = null } = KINDS[thing.kind]?.(thing) || {};
      return { mode: 'paste', groups: [{ label: '', items: items.filter(Boolean) }], card };
    },
    async submit(name, form) {
      if (name === 'api') { addApi(s.paste, form.elements.url.value.trim()); return; }
      const label = form.elements.name.value.trim();
      const base = keyName(label) || 'SECRET';
      await keep([{ key: /(KEY|TOKEN|SECRET)$/.test(base) ? base : `${base}_KEY`, value: s.paste.key, name: label }], null);
    },
    end() { clearTimeout(soon); look = null; s.waits = null; },
  };
}
