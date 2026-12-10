// Your own app (#add/own, C12): a link, an API description or a command, with its name, its key and who can use it.
import { siteOf, understand } from './add-paste.js';
import { computersFor, runCard, runOn, setupOf } from './add-run.js';
import { OVERVIEW, addLink, addQuietly, pathOf, whoCan } from './add-works.js';
import { isGeneral, profilesOf } from './facts.js';
import { PRIVATE, acts, btn, busy, chip, field, h, lk, logo, paint, plural } from './kit.js';

const KINDS = new Set(['link', 'api', 'command']);
let given = ''; // a text of another page, for the field

/** Opens the page with this text in its field. */
export function startOwn(ui, text) { given = text; ui.go('#add/own'); }

/** A picture that the person chose, as a small PNG. */
async function pictureOf(file) {
  const url = URL.createObjectURL(file);
  try {
    const img = new Image();
    img.src = url;
    await img.decode();
    const size = 192;
    const k = size / Math.max(img.naturalWidth || size, img.naturalHeight || size);
    const [w, t] = [(img.naturalWidth || size) * k, (img.naturalHeight || size) * k];
    const canvas = Object.assign(document.createElement('canvas'), { width: size, height: size });
    canvas.getContext('2d').drawImage(img, (size - w) / 2, (size - t) / 2, w, t);
    return canvas.toDataURL('image/png');
  } catch { throw new Error('Choose a picture: PNG, JPG or SVG.'); } finally { URL.revokeObjectURL(url); }
}

export default async function own(root, ui) {
  ui.title('Add your own');
  const s = { thing: null, name: '', named: false, key: '', profile: 'all', computer: '', rows: [], logo: '', error: '', card: null, gone: false };
  let computers = null;
  let look = null; // { url, found, wait }: what Loop found at the link
  let soon = 0;
  await ui.load(OVERVIEW).catch(() => null);

  const q = (name) => root.querySelector(`[name=${name}]`);
  const isCommand = () => s.thing?.kind === 'command';
  const nameNow = () => s.name.trim() || s.thing?.name || '';

  /* ---------- the form ---------- */

  function runsOn() {
    const one = (text) => h`<div class="FD"><span class="ad-fl">Runs on</span><span class="IN">${text}</span></div>`;
    if (!isCommand()) return one('Loop, always on');
    const on = (computers || []).filter((c) => c.online);
    if (on.length < 2) return one(on[0]?.name || computers?.[0]?.name || 'Your computer');
    return field({ label: 'Runs on', name: 'computer', value: s.computer, options: on.map((c) => [c.id, c.name]) });
  }
  function whoSelect() {
    const overview = ui.peek(OVERVIEW);
    return field({ label: 'Who can use it', name: 'profile', value: s.profile, options: [['all', whoCan({}, overview)], ...profilesOf(overview).map((p) => [p.id, whoCan({ profiles: [p.id] }, overview)])] });
  }
  /** More headers (a program has none), more secrets. */
  const rows = () => s.rows.filter((row) => row.kind === 'secret' || !isCommand());
  const extra = () => rows().map(({ id, kind }) => {
    const secret = kind === 'secret';
    return h`<div class="ad-two" data-key="row:${id}">${field({ label: secret ? 'Name of the secret' : 'Header', name: `n${id}`, placeholder: isCommand() ? 'API_KEY' : secret ? 'X-Api-Key' : 'X-Team', mono: true })}<div class="FD ${PRIVATE}"><label><span>Its value</span><span class="IN mo"><input type="${secret ? 'password' : 'text'}" name="v${id}" autocomplete="off" spellcheck="false" data-1p-ignore data-lpignore="true"><button type="button" class="J close" data-act="row-no" data-id="${id}" aria-label="Remove this line"></button></span></label></div></div>`;
  });
  function more() {
    const secrets = lk(isCommand() ? 'More secrets' : 'more secrets', 'secret', { kind: 'm' });
    return h`<p class="Q ad-more">${isCommand() ? '' : h`${lk('More headers', 'header', { kind: 'm' })}, `}${secrets}${isCommand() ? '' : ','} or ${lk('a logo', 'logo', { kind: 'm' })}<input type="file" accept="image/png,image/jpeg,image/webp,image/svg+xml" data-logo hidden></p>`;
  }
  function found() {
    const tell = (big, lines) => h`<span class="K">Loop found</span><b class="ad-big">${big}</b>${lines}`;
    const { thing } = s;
    if (!thing) return h`<span class="K">For example</span><div class="ad-ex mo"><span>https://mcp.acme.com</span><span>https://api.acme.com/openapi.json</span><span>npx -y @acme/mcp</span></div>`;
    if (isCommand()) return tell('A program', h`<div class="ad-ex mo ${PRIVATE}"><span>${thing.mask || thing.line}</span></div>`);
    if (thing.kind === 'api') return thing.tools?.length ? tell(plural(thing.tools.length, 'tool'), h`<div class="ad-ex mo">${thing.tools.slice(0, 4).map((name) => h`<span>${name}</span>`)}</div>${thing.tools.length > 4 ? h`<p class="Q ad-and">and ${thing.tools.length - 4} more</p>` : ''}`) : tell('An API', h`<p class="Q">Loop makes tools from its description.</p>`);
    const at = look?.url === thing.url ? look.found : null;
    if (!at) return h`<span class="K" role="status">Loop looks at this link</span><div class="SK sk-1"></div><div class="SK sk-2"></div>`;
    if (at.status === 'oauth') return tell('A sign-in', h`<p class="Q">You sign in at ${String(at.authHost || thing.host).replace(/^www\./, '')}. Loop knows its tools after that.</p>`);
    if (at.status === 'api_key') return tell('It wants a key', h`<p class="Q">The key goes to your Vault. Loop knows its tools after that.</p>`);
    if (at.status === 'ready') return tell('No sign-in', h`<p class="Q">All your agents can use it at once.</p>`);
    if (at.status === 'redirect') return tell('A new address', h`<p class="Q">It is now ${new URL(at.redirectUrl).hostname}.</p>${btn('Use the new one', { act: 'new-link', kind: 'o', size: 'sm' })}`);
    return tell('No app', h`<p class="Q">${at.reason === 'not_mcp' ? 'This is a website, and not an app that agents can use.' : at.reason === 'refused' ? 'It does not let Loop in.' : 'It does not answer. Look at the link again.'}</p>`);
  }
  const card = ({ lead, title, text = '', code = '', buttons }) => h`<div class="ad-q ad-own-q ${PRIVATE}" data-key="card" role="alertdialog" aria-label="${title}">${lead}<div class="T wr"><b>${title}</b>${text ? h`<s>${text}</s>` : ''}${code ? h`<code class="mo">${code}</code>` : ''}<span class="BS">${buttons}</span></div></div>`;

  function view() {
    const label = isCommand() ? 'Add' : 'Connect';
    return h`<div class="sh"><h1 class="sh-h" tabindex="-1">Add your own</h1><div class="sh-b"><form class="X ad-own ${PRIVATE}" novalidate>
      <div class="XH"><label class="af"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.6-3.6"/></svg><input name="text" data-focus placeholder="${matchMedia('(max-width: 600px)').matches ? 'Paste a link or a command' : 'Paste a link, an API description or a command'}" aria-label="A link, an API description or a command" autocomplete="off" autocapitalize="off" spellcheck="false"></label></div>
      <div class="PG nt">
        <div class="PL">
          <div class="ad-two"><div class="FD"><label><span>Name</span><span class="IN">${s.logo ? logo({ name: nameNow(), logo: s.logo }, 'ti') : ''}<input name="name" value="${s.named ? s.name : s.thing?.name || ''}" placeholder="Acme" maxlength="80" autocomplete="off"></span></label></div>${runsOn()}</div>
          ${isCommand() ? '' : h`<div class="FD ${PRIVATE}"><label><span>Key</span><span class="IN mo"><input type="password" name="key" placeholder="Only if it wants one" autocomplete="off" spellcheck="false" data-1p-ignore data-lpignore="true">${s.key ? chip('In your Vault') : ''}</span></label></div>`}
          ${extra()}
          ${whoSelect()}
          ${more()}
          ${s.error ? h`<p class="er" role="alert">${s.error}</p>` : ''}
        </div>
        <div class="PR">${found()}</div>
      </div>
      ${s.card ? card(s.card) : h`<div class="PF" data-key="foot"><span>A link, an API description and a command all go in this one field.</span>${btn(label, { type: 'submit', kind: 'z' })}</div>`}
    </form></div></div>`;
  }
  const draw = () => { if (!s.gone) paint(root, view()); };

  /* ---------- what is in the field ---------- */

  async function probe(url, hops = 3) {
    const at = await ui.send('POST', '/api/mcps/probe', { url });
    const host = (one) => new URL(one).hostname;
    return at.status === 'redirect' && hops && siteOf(host(at.redirectUrl)) === siteOf(host(url)) ? probe(at.redirectUrl, hops - 1) : at;
  }
  function read(text, { now = false } = {}) {
    const thing = understand(text, { pasted: true });
    if (thing?.kind === 'config') { import('./add-ask.js').then(({ startAsk }) => startAsk(ui, text)); return; } // the settings of another app: the field of Add knows them
    s.thing = thing && KINDS.has(thing.kind) ? thing : null;
    s.error = '';
    s.card = null;
    clearTimeout(soon);
    if (s.thing?.kind === 'link' && look?.url !== s.thing.url) {
      const { url } = s.thing;
      look = null;
      soon = setTimeout(() => {
        const mine = { url, found: null };
        look = mine;
        mine.wait = probe(url).catch(() => ({ status: 'error' }));
        mine.wait.then((at) => { mine.found = at; if (look === mine) draw(); });
      }, now ? 0 : 500);
    }
    if (isCommand() && !computers) computersFor(ui).then((list) => { computers = list; s.computer = list.find((c) => c.online)?.id || ''; draw(); });
    draw();
  }
  /** A text with many lines (an API description): the field shows it in one line. */
  function put(text, opts) {
    q('text').value = text.replace(/\s+/g, ' ').slice(0, 2000);
    read(text, opts);
  }

  /* ---------- Connect ---------- */

  const rowsOf = (kind) => Object.fromEntries(rows().filter((r) => r.kind === kind).map((r) => [q(`n${r.id}`).value.trim(), q(`v${r.id}`).value.trim()]).filter(([k, v]) => k && v));
  /** What the account gets when it is there: its logo. */
  const after = async (id) => { if (s.logo) await ui.send('POST', pathOf(id, '/logo'), { image: s.logo }).catch(() => {}); };
  /** The program as it runs: with its name and its secrets. */
  function program() {
    const secrets = rowsOf('secret');
    return { ...s.thing, name: nameNow(), env: { ...s.thing.env, ...secrets }, secretNames: Object.keys(secrets) };
  }
  const siteAt = (url) => siteOf(new URL(url).hostname);
  /** An API: Loop makes its tools from its description, and that can be at another website than the API itself. */
  function addApi(thing, name, body) {
    const send = (sure) => ui.send('POST', '/api/mcps/import-api', { kind: thing.how, name, url: thing.url, ...(thing.specText ? { specText: thing.specText } : {}), ...body, confirmCrossOrigin: sure });
    addQuietly(ui, { name, logo: s.logo }, async (work) => {
      const { connection } = await send(work.sure).catch((err) => {
        const { apiOrigin } = err.data || {};
        if (apiOrigin && siteAt(apiOrigin) === siteAt(thing.url)) return send(true);
        throw err;
      });
      if (!isGeneral(s.profile)) await ui.send('PATCH', pathOf(connection.id), { profiles: ['all', s.profile] });
      await after(connection.id);
      return { connection };
    }, { typed: true });
  }

  const wrong = (text, name) => { s.error = text; draw(); q(name).focus(); };
  function connect() {
    const { thing } = s;
    const name = nameNow();
    s.error = '';
    if (!thing) { wrong('Paste a link, an API description or a command.', 'text'); return; }
    if (!name) { wrong('Give it a name.', 'name'); return; }
    const bad = rows().find((row) => /[\s:=]/.test(q(`n${row.id}`).value.trim()));
    if (bad) { wrong(`The name of a ${bad.kind} has no spaces.`, `n${bad.id}`); return; }
    if (thing.kind === 'command') {
      if (!computers) return;
      const chosen = computers.find((c) => c.online && c.id === s.computer);
      const { env } = program();
      const mask = Object.keys(env).length ? `${Object.keys(env).map((k) => `${k}=••••`).join(' ')} ${(thing.mask || thing.line).replace(/^(\w+=•+ )+/, '')}` : thing.mask;
      s.card = { ...runCard({ ...thing, name, mask }, chosen ? [chosen] : computers) };
      draw();
      root.querySelector('.ad-own-q .B')?.focus();
      return;
    }
    const secrets = rowsOf('secret');
    const headers = { ...thing.headers, ...rowsOf('header'), ...secrets };
    const more = { secretNames: Object.keys(secrets), ...(s.key ? { token: s.key } : {}) };
    if (thing.kind === 'api') {
      if (thing.url) addApi(thing, name, { headers, ...more });
      else wrong('This description does not say where the API is.', 'text');
      return;
    }
    const at = look?.url === thing.url ? look.found || look.wait : probe(thing.url);
    addLink(ui, { name, logo: s.logo, url: thing.url, headers: Object.keys(headers).length ? headers : null, profile: s.profile, after, more }, s.key ? { status: 'ready', url: thing.url, transport: look?.found?.transport } : at);
  }

  acts(root, {
    header: () => addRow('header'),
    secret: () => addRow('secret'),
    'row-no': (hit) => { s.rows = s.rows.filter((row) => String(row.id) !== hit.dataset.id); draw(); },
    logo: () => root.querySelector('[data-logo]').click(),
    'new-link': () => put(look.found.redirectUrl, { now: true }),
    'card-no': () => { s.card = null; draw(); },
    run: (hit) => busy(hit, () => runOn(ui, program(), computers.find((c) => c.id === hit.dataset.id), { profile: s.profile, after })).catch((err) => { s.card = null; s.error = err.message; draw(); }),
    'new-computer': (hit) => busy(hit, async () => ui.go(`#agents/add-computer?resume_install=${encodeURIComponent(await setupOf(ui, program()))}`)).catch(() => ui.go('#agents/add-computer')),
  });
  let rowId = 0;
  function addRow(kind) {
    s.rows.push({ id: (rowId += 1), kind });
    draw();
    q(`n${rowId}`)?.focus();
  }
  root.addEventListener('input', (e) => {
    const { name, value } = e.target;
    if (name === 'text') read(value);
    if (name === 'name') Object.assign(s, { name: value, named: Boolean(value.trim()) });
    if (name === 'key' && Boolean(value) !== Boolean(s.key)) { s.key = value.trim(); draw(); } else if (name === 'key') s.key = value.trim();
  });
  root.addEventListener('paste', (e) => {
    if (e.target.name !== 'text') return;
    const text = e.clipboardData?.getData('text/plain') || '';
    if (!text.includes('\n') && text.length < 400) return;
    e.preventDefault();
    put(text, { now: true });
  });
  root.addEventListener('change', async (e) => {
    const { name, value } = e.target;
    if (name === 'profile' || name === 'computer') s[name] = value;
    if (e.target.matches('[data-logo]') && e.target.files[0]) {
      try { s.logo = await pictureOf(e.target.files[0]); draw(); } catch (err) { ui.toast(err.message, { kind: 'err' }); }
    }
  });
  root.addEventListener('submit', (e) => { e.preventDefault(); connect(); });
  root.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.repeat) e.preventDefault(); // a long press says yes to nothing
    if (e.key === 'Escape' && s.card) { e.preventDefault(); s.card = null; draw(); }
  });

  draw();
  if (given) { const text = given; given = ''; put(text, { now: true }); }
  return {
    busy: () => Boolean(q('text')?.value || s.key),
    destroy() { s.gone = true; clearTimeout(soon); },
  };
}
