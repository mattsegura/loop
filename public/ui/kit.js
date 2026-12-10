// Loop's page kit: the markup that every page shares (ui/ui.css has the look), and the small behaviors
// (open in place, confirm in place, copy, the PIN boxes). A page builds its HTML with h`…`, which escapes
// every value, so no page needs esc().

/* ---------- HTML ---------- */

class Html {
  constructor(text) { this.text = text; }
  toString() { return this.text; }
}

export function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
}

const put = (v) => (v === null || v === undefined || v === false || v === true ? ''
  : v instanceof Html ? v.text
    : Array.isArray(v) ? v.map(put).join('')
      : esc(v));

/** h`<b>${name}</b>`: escapes each value. A nested h`…`, an array of them, or raw() goes in as it is. */
export function h(strings, ...values) {
  let out = strings[0];
  for (let i = 0; i < values.length; i += 1) out += put(values[i]) + strings[i + 1];
  return new Html(out);
}

/** HTML that is safe already (an SVG of our own). Never for text from the API. */
export const raw = (html) => new Html(String(html ?? ''));

/** attrs({ 'data-id': 5, disabled: true, title: null }) → ` data-id="5" disabled` */
export const attrs = (map = {}) => new Html(Object.entries(map).map(([k, v]) => (
  v === null || v === undefined || v === false ? '' : v === true ? ` ${k}` : ` ${k}="${esc(v)}"`)).join(''));

const dataAttrs = (data = {}) => Object.fromEntries(Object.entries(data).map(([k, v]) => [`data-${k}`, v]));

/** An element from h`…` (its first element). */
export function el(html) {
  const t = document.createElement('template');
  t.innerHTML = String(html).trim();
  return t.content.firstElementChild;
}

let uid = 0;
export const newId = (prefix = 'u') => `${prefix}${(uid += 1)}`;

/* ---------- words ---------- */

/** plural(3, 'app') → "3 apps"; plural(2, 'reply', 'replies') */
export const plural = (n, one, many = `${one}s`) => `${Number(n).toLocaleString('en-US')} ${n === 1 ? one : many}`;

/** "Claude Code, Codex and 2 more" */
export function names(list, max = 2) {
  const all = list.filter(Boolean);
  if (all.length <= max) return all.length > 1 ? `${all.slice(0, -1).join(', ')} and ${all.at(-1)}` : all[0] || '';
  return `${all.slice(0, max).join(', ')} and ${all.length - max} more`;
}

const DAY = 86400000;
/** When something happened: "Now", "5 minutes ago", "3 hours ago", "Yesterday", "4 days ago", "2 weeks ago", "December 6". '' for no date. */
export function when(at) {
  const ms = typeof at === 'number' ? at : Date.parse(at || '');
  if (!Number.isFinite(ms)) return '';
  const now = Date.now();
  const gone = Math.max(0, now - ms);
  if (gone < 60000) return 'Now';
  if (gone < 3600000) return `${plural(Math.floor(gone / 60000), 'minute')} ago`;
  const startOfDay = new Date(now).setHours(0, 0, 0, 0);
  if (ms >= startOfDay) return `${plural(Math.floor(gone / 3600000), 'hour')} ago`;
  if (ms >= startOfDay - DAY) return 'Yesterday';
  const days = Math.ceil((startOfDay - ms) / DAY);
  if (days < 14) return `${days} days ago`;
  if (days < 31) return `${Math.floor(days / 7)} weeks ago`;
  return day(ms);
}

/** "December 6", with the year when it is not this year. */
export function day(at) {
  const d = new Date(typeof at === 'number' ? at : Date.parse(at || ''));
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleDateString('en-US', { month: 'long', day: 'numeric', ...(d.getFullYear() === new Date().getFullYear() ? {} : { year: 'numeric' }) });
}

/** "2:41 PM" */
export const clock = (at) => new Date(at).toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' });

/* ---------- icons, logos, faces ---------- */

/** A bare icon (ui/icons.css has the names). */
export const icon = (name, cls = '') => h`<i class="J ${name} ${cls}" aria-hidden="true"></i>`;
/** An icon on a tile: tile('key'), tile('alert', 'wb') (kb green, wb amber, nb red, c round, hg large). */
export const tile = (name, cls = '') => h`<i class="I ${name} ${cls}" aria-hidden="true"></i>`;

const firstLetter = (name) => (String(name || '?').replace(/^[^\p{L}\p{N}]+/u, '')[0] || '?').toUpperCase();
const BROKEN = new Set(); // pictures that did not load
const safeSrc = (src) => (/^(\/(?!\/)|\.\/|data:image\/|blob:)/.test(String(src || '')) ? String(src) : '');

// The logos that Loop has itself (public/catalog-logos), and other names of the same apps.
const CATALOG_LOGOS = new Set(['1password', 'airtable', 'asana', 'clickup', 'cloudflare', 'composio', 'discord', 'dropbox', 'facebook', 'figma', 'github', 'gmail', 'google', 'googlecalendar', 'googledocs', 'googledrive', 'googlesheets', 'hubspot', 'instagram', 'jira', 'linear', 'linkedin', 'notion', 'openai', 'outlook', 'postiz', 'salesforce', 'sentry', 'shopify', 'slack', 'spotify', 'stripe', 'supabase', 'telegram', 'tiktok', 'treg', 'trello', 'twilio', 'vercel', 'whatsapp', 'x', 'youtube', 'zendesk', 'zoom']);
const SAME_LOGO = { microsoftoutlook: 'outlook', gcal: 'googlecalendar', gdrive: 'googledrive', twitter: 'x', atlassianjira: 'jira' };
/** The logo of an app that Loop knows by its name ('' = it has none). */
export function knownLogo(name) {
  const word = String(name ?? '').toLowerCase().replace(/[^a-z0-9]+/g, '');
  const id = SAME_LOGO[word] || word;
  return CATALOG_LOGOS.has(id) ? `/catalog-logos/${id}.svg` : '';
}

/** Where the logo of an app is ('' = it has none). */
export const logoSrc = (app) => [safeSrc(app?.logo), knownLogo(app?.name)].find((one) => one && !BROKEN.has(one)) || '';

/** The logo of an app: logo({ name, logo }, 'mb'). Sizes: '' 34px, ti 22, mb 44, hg 64. A letter when there is no logo. */
export function logo(app, cls = '') {
  const src = logoSrc(app);
  return src
    ? h`<i class="G ${cls}" aria-hidden="true"><img src="${src}" alt="" decoding="async"${src.startsWith('/api/catalog/') ? h` loading="lazy"` : ''}></i>`
    : h`<i class="G lt ${cls}" aria-hidden="true">${firstLetter(app?.name)}</i>`;
}

const AGENT_LOGOS = [['claude', 'claude'], ['antigravity', 'antigravity'], ['codex', 'codex'], ['cursor', 'cursor'], ['gemini', 'gemini'],
  ['vscode', 'vscode'], ['vs code', 'vscode'], ['opencode', 'opencode'], ['windsurf', 'windsurf'], ['zed', 'zed'], ['kimi', 'kimi'], ['grok', 'grok'], ['chatgpt', 'openai']];

/** Where the picture of an agent is ('' = none: show its first letter). `agent` is { name, kind, pictureUrl }. */
export function agentPicture(agent) {
  const own = String(agent?.pictureUrl || agent?.agent?.pictureUrl || '');
  if (/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(own)) return own;
  const kind = String(agent?.kind || '').toLowerCase();
  const all = `${kind} ${agent?.name || ''}`.toLowerCase();
  const hit = AGENT_LOGOS.find(([k]) => kind.includes(k)) || (kind && kind !== 'other' ? null : AGENT_LOGOS.find(([k]) => all.includes(k)));
  return hit ? `/agent-logos/${hit[1]}.svg` : '';
}

/** The colors that a person can put behind the face of an agent (agent.picture). */
export const TINTS = ['blue', 'amber', 'green'];

/** The face of an agent: face(agent, 'mb'). Sizes: '' 24px, mb 36, hg 64. `now` puts the green ring of an agent at work. */
export function face(agent, cls = '', { now = false } = {}) {
  const src = agentPicture(agent);
  const look = `${cls} ${TINTS.includes(agent?.picture) ? `on-${agent.picture}` : ''} ${now ? 'now' : ''}`;
  return src
    ? h`<i class="F ${look} ${src.startsWith('data:') ? 'is-full' : ''}" aria-hidden="true"><img src="${src}" alt=""></i>`
    : h`<i class="F ${look}" aria-hidden="true">${firstLetter(agent?.name)}</i>`;
}

/** The face of a person: initials on a quiet circle. */
export const personFace = (person, cls = '') => h`<i class="F p ${cls}" aria-hidden="true">${firstLetter(person?.name || person?.email)}</i>`;

/** A few faces that overlap. */
export const faces = (agents, max = 3) => (agents.length ? h`<span class="FS" title="${agents.map((a) => a.name).join(', ')}">${agents.slice(0, max).map((a) => face(a))}</span>` : '');

// A logo can be a glyph on a clear ground (it sits on the light tile) or a picture that fills its square.
// The corners of the picture tell which; a light glyph gets a dark tile. Read once for each picture.
const FITS = new Map();
function fitOf(img) {
  const key = img.currentSrc || img.src;
  if (FITS.has(key)) return FITS.get(key);
  let fit = '';
  try {
    const n = 24;
    const c = document.createElement('canvas');
    c.width = n; c.height = n;
    const g = c.getContext('2d', { willReadFrequently: true });
    g.drawImage(img, 0, 0, n, n);
    const px = g.getImageData(0, 0, n, n).data;
    const alpha = (x, y) => px[(y * n + x) * 4 + 3];
    const edge = [];
    for (let i = 3; i < n - 3; i += 1) edge.push(alpha(i, 1), alpha(i, n - 2), alpha(1, i), alpha(n - 2, i));
    const solid = edge.filter((a) => a > 200).length / edge.length;
    if (solid > 0.9) fit = 'is-full';
    else {
      let lum = 0; let count = 0;
      for (let i = 0; i < px.length; i += 4) if (px[i + 3] > 128) { lum += (0.299 * px[i] + 0.587 * px[i + 1] + 0.114 * px[i + 2]) / 255; count += 1; }
      if (count && lum / count > 0.88) fit = 'is-light';
    }
  } catch { /* a picture that the canvas cannot read stays on the tile */ }
  FITS.set(key, fit);
  return fit;
}
if (typeof document !== 'undefined') {
  document.addEventListener('load', (e) => {
    const img = e.target;
    if (img?.tagName !== 'IMG' || !img.parentElement?.matches('.G, .il-b')) return;
    const fit = fitOf(img);
    if (fit) img.parentElement.classList.add(fit);
  }, true);
  document.addEventListener('error', (e) => { // a logo that does not load becomes its letter
    const img = e.target;
    const g = img?.tagName === 'IMG' ? img.parentElement : null;
    if (!g?.matches('.G')) return;
    BROKEN.add(img.getAttribute('src'));
    const name = g.dataset.name || g.parentElement?.querySelector('b, .apt-n, .apc-n')?.textContent || '?';
    g.classList.add('lt');
    g.textContent = firstLetter(name);
  }, true);
}

/* ---------- the parts of a page ---------- */

/** A whole page: sheet({ title, sub, size: '' | 'card' | 'wide', body }). With no title, its first bold words are the heading. */
export const sheet = ({ title, sub = '', size = '', body }) => h`<div class="sh" data-size="${size}">${title ? h`<h1 class="sh-h" tabindex="-1">${title}</h1>` : ''}${sub ? h`<p class="sh-s">${sub}</p>` : ''}<div class="sh-b">${title ? body : raw(put(body).replace('<b>', '<b role="heading" aria-level="1" tabindex="-1">'))}</div></div>`;

/** A section head: sec('Agents', { note: 5, action: button }). `note` is the quiet text after it. */
export const sec = (title, { note = '', action = '', cls = '', id = '' } = {}) => h`<div class="S ${cls}"${attrs({ id: id || null })}><h2>${title}</h2>${note === '' || note === null ? '' : h`<s>${note}</s>`}${action}</div>`;

/** The quiet button at the right of a section head. */
export const secAct = (label, act, data = {}) => h`<button type="button" data-act="${act}"${attrs(data)}>${label}</button>`;
export const secLink = (label, href) => h`<a href="${href}">${label}</a>`;

export const list = (rows, cls = '') => h`<div class="L ${cls}">${rows}</div>`;

/**
 * One row of a list. `lead` is an icon, a logo or a face; `end` is what stands at the right.
 * With `act` (or `href`) the whole row is one click area, and the controls in `end` still work on their own.
 * chev: true for a row that opens in place or goes to a page. expanded: set for a row that opens in place.
 */
export function row({ lead = '', title, sub = '', end = '', act = '', href = '', data = {}, cls = '', chev = false, expanded = null, wrap = false, label = '', strong = true }) {
  const d = attrs(dataAttrs(data));
  if (!label) label = String(title instanceof Html ? title.text.replace(/<[^>]*>/g, '') : title).replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>');
  const hit = href ? h`<a class="hit" href="${href}" aria-label="${label || title}"${d}></a>`
    : act ? h`<button type="button" class="hit" data-act="${act}" aria-label="${label || title}"${attrs({ 'aria-expanded': expanded === null ? null : String(expanded) })}${d}></button>` : '';
  return h`<div class="R ${cls}"${hit ? attrs({ 'data-key': data.key || null }) : d}>${hit}${lead}<div class="T ${strong ? '' : 'li'} ${wrap ? 'wr' : ''}"><b>${title}</b>${sub ? h`<s>${sub}</s>` : ''}</div>${end}${chev ? icon('chev') : ''}</div>`;
}

/** Quiet text at the end of a row. */
export const note = (text, cls = 'q') => (text ? h`<span class="E ${cls}">${text}</span>` : '');

/** A button: btn('Save', { act: 'save', kind: 'o', size: 'sm', icon: 'plus' }). `href` makes it a link. */
export function btn(label, { act = '', kind = '', size = '', icon: ic = '', href = '', data = {}, disabled = false, type = 'button', title = '' } = {}) {
  const cls = `B ${kind} ${size}`;
  const d = attrs(dataAttrs(data));
  const inner = h`${ic ? icon(ic) : ''}${label}`;
  return href
    ? h`<a class="${cls}" href="${href}"${d}${attrs({ target: /^https?:/.test(href) ? '_blank' : null, rel: /^https?:/.test(href) ? 'noopener noreferrer' : null, title: title || null })}>${inner}</a>`
    : h`<button type="${type}" class="${cls}"${attrs({ 'data-act': act || null, disabled, title: title || null })}${d}>${inner}</button>`;
}

/** A text button: lk('Rename', 'rename', { kind: 'm' }) (m quiet, rd red). */
export const lk = (label, act, { kind = '', data = {} } = {}) => h`<button type="button" class="lk ${kind}" data-act="${act}"${attrs(dataAttrs(data))}>${label}</button>`;

/** A switch. */
export const toggle = (on, act, { label = '', data = {}, disabled = false } = {}) => h`<button type="button" class="TG" role="switch" aria-checked="${String(Boolean(on))}" aria-label="${label}" data-act="${act}"${attrs({ disabled, ...dataAttrs(data) })}></button>`;

/** A choice of 2 to 4 short words: segment([['auto','Allow'],['ask','Ask me']], 'auto', 'mode'). The click gives data-value. */
export const segment = (options, value, act, { label = '', data = {} } = {}) => h`<span class="SG" role="radiogroup" aria-label="${label}">${options.map(([v, text]) => h`<button type="button" role="radio" aria-checked="${String(v === value)}" data-act="${act}" data-value="${v}"${attrs(dataAttrs(data))}>${text}</button>`)}</span>`;

/** A small word in a pill (w amber, k green). */
export const chip = (text, cls = '') => h`<span class="CH ${cls}">${text}</span>`;

/** A label and its value on one line of an opened row or panel. */
export const kv = (label, value, { first = false, cls = '' } = {}) => h`<div class="KV ${first ? 'nb' : ''} ${cls}"><s>${label}</s>${value}</div>`;

/** The class of each box that shows or takes a secret (a key, a password, a PIN, a link with a code): no recording of the page has it. */
export const PRIVATE = 'ph-no-record ph-no-capture';

/** A form field: field({ label, name, value, type, placeholder, hint, area, mono, options }). `options` = [[value, text]] makes a choice. */
export function field({ label = '', name, value = '', type = 'text', placeholder = '', hint = '', error = '', area = false, mono = false, options = null, data = {}, auto = 'off', required = false, mode = '', max = null, end = '' }) {
  const a = attrs({ name, placeholder: placeholder || null, autocomplete: auto, required, inputmode: mode || null, maxlength: max, spellcheck: mono || type === 'password' ? 'false' : null, 'aria-label': label ? null : placeholder || name, ...dataAttrs(data) });
  const input = options ? h`<select${a}>${options.map(([v, text]) => h`<option value="${v}"${attrs({ selected: v === value })}>${text}</option>`)}</select>${icon('down')}`
    : area ? h`<textarea${a}>${value}</textarea>`
      : h`<input type="${type}" value="${value}"${a}>`;
  return h`<div class="FD ${type === 'password' ? PRIVATE : ''}"><label>${label ? h`<span>${label}</span>` : ''}<span class="IN ${mono ? 'mo' : ''} ${area ? 'ta' : ''} ${error ? 'er' : ''}">${input}${end}</span></label>${error ? h`<p class="er" role="alert">${error}</p>` : hint ? h`<p class="Q">${hint}</p>` : ''}</div>`;
}

/** The amber line that needs the person. `end` is its button. `bad` makes it red. */
export const need = ({ lead = '', title, sub = '', end = '', bad = false, data = {} }) => h`<div class="N ${bad ? 'n' : ''}"${attrs(dataAttrs(data))}>${lead}<div class="T wr"><b>${title}</b>${sub ? h`<s>${sub}</s>` : ''}</div>${end}</div>`;

/** A place with nothing in it yet. */
export const empty = ({ icon: ic = 'spark', title, text = '', action = '' }) => h`<div class="H">${tile(ic, 'hg')}<b>${title}</b>${text ? h`<p>${text}</p>` : ''}${action}</div>`;

/** A command or an address to copy. */
export const command = (text, { act = 'copy', label = 'Copy' } = {}) => h`<div class="CM"><code class="mo">${text}</code>${btn(label, { act, size: 'sm', data: { text } })}</div>`;

/** The one field of a page: it adds and it finds. */
const GLASS = raw('<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.6-3.6"/></svg>');
export const askField = ({ placeholder, value = '', label = '' }) => h`<label class="af">${GLASS}<input type="search" data-ask value="${value}" placeholder="${placeholder}" aria-label="${label || placeholder}" autocomplete="off" autocapitalize="off" spellcheck="false" enterkeyhint="search"><span class="af-k" aria-hidden="true">⌘ K</span><button type="button" class="J close af-x" data-act="ask-clear" aria-label="Clear"></button></label>`;

/** Grey blocks while a page loads. `field`: the words of its one field, when it has one. */
export const skeleton = ({ field: ask = '' } = {}) => h`<div class="sh" aria-busy="true"><span class="sr-only" role="status">Loading</span><div class="sh-b"><div class="SK sk-t"></div>${ask ? h`<div class="af" aria-hidden="true">${GLASS}<span>${ask}</span><span class="af-k">⌘ K</span></div>` : h`<div class="SK sk-f"></div>`}<div class="SK sk-h"></div><div class="GR c5 m2">${greys(5, 'sk-c')}</div><div class="SK sk-h sk-l"></div><div class="GR c4 m2 sk-g">${greys(8, 'sk-r')}</div></div></div>`;
const greys = (n, cls) => Array.from({ length: n }, () => h`<div class="SK ${cls}"></div>`);

/* ---------- an app, a profile: the same on every page ---------- */

const APP_STATE = { fix: 'needs you', asleep: 'its computer is off', waits: 'waits for a sign-in', off: 'off' };
/**
 * An app as a small tile. `app` is one of appsOf() (ui/facts.js). In a grid: h`<div class="GR tt c5 m2">${apps.map(appTile)}</div>`.
 * The click gives data-act (default "app") and data-id, the id of its main account.
 */
export const appTile = (app, { act = 'app', add = false } = {}) => h`<button type="button" class="apt ${add ? 'add' : ''}" data-act="${act}" data-id="${app.id}" data-key="app:${app.key || app.id}" data-state="${app.state === 'off' ? 'off' : app.state === 'fix' ? 'warn' : ''}"${attrs({ 'aria-expanded': add ? null : 'false', 'aria-label': [app.name, app.count > 1 ? plural(app.count, 'account') : '', APP_STATE[app.state] || ''].filter(Boolean).join(', ') })}>${logo(app)}<span class="apt-n">${app.name}</span>${app.state === 'off' ? h`<span class="apt-m">Off</span>` : app.count > 1 ? h`<span class="apt-m">${app.count}</span>` : ''}${app.state === 'fix' ? h`<i class="apt-d"></i>` : ''}</button>`;

/** An app as a card, with the faces of the agents that use it. `use` is useOf(app) (ui/facts.js). */
export const appCard = (app, use, { act = 'app' } = {}) => h`<button type="button" class="apc" data-act="${act}" data-id="${app.id}" data-key="card:${app.key || app.id}" data-state="${app.state === 'off' ? 'off' : app.state === 'fix' ? 'warn' : ''}" aria-expanded="false"><span class="apc-top">${logo(app)}${faces(use?.agents || [])}</span><span class="apc-n">${app.name}</span><span class="apc-s">${app.state === 'off' ? 'Off' : app.state === 'fix' ? h`<i class="D"></i>${app.fix?.[0]?.do || 'Fix'}` : use?.now ? h`<i class="D"></i>Now` : when(use?.at)}</span></button>`;

/** A profile as a card: profileCard({ name, href, agents: [agent rows], now, facts: '4 apps, 2 skills' }). */
export const profileCard = ({ name, href, agents = [], now = false, facts = '' }) => h`<a class="pfc ${agents.length ? '' : 'empty'}" href="${href}" data-key="profile:${href}"><span class="pfc-h"><b>${name}</b>${faces(agents, 2)}</span><span class="pfc-a">${now ? h`<i class="D"></i>` : ''}<span>${agents.length ? names(agents.map((a) => a.name)) : 'No agents yet'}</span></span><span class="pfc-m">${facts}</span></a>`;

/** The last card of a grid of cards: newCard({ title: 'New profile', text: 'Name it, or paste a link', act: 'new' }). */
export const newCard = ({ title, text = '', act = '', href = '' }) => (href
  ? h`<a class="pfc new" href="${href}"><span class="pfc-h"><b>${title}</b></span><span class="pfc-a"><span>${text}</span></span></a>`
  : h`<button type="button" class="pfc new" data-act="${act}"><span class="pfc-h"><b>${title}</b></span><span class="pfc-a"><span>${text}</span></span></button>`);

/* ---------- drawing ---------- */

/**
 * Draws html into root, and changes only what is different. So a live update keeps the focus, the typed text,
 * the scroll, and what is open in place. A page makes its whole HTML from its state and calls paint() after
 * each change. Give the rows of a list that can move a data-key. data-keep: paint() leaves that element alone.
 * data-w="40" sets a width of 40% (the page cannot have style attributes).
 */
export function paint(root, html) {
  const next = document.createElement('template');
  next.innerHTML = String(html);
  morph(root, next.content);
  for (const box of root.querySelectorAll('.opn')) {
    if (box.loopHit && !box.loopHit.isConnected) { // the row it belongs to is gone
      if (openIn(box.loopScope)?.hit === box.loopHit) closeOpen(box.loopScope);
      box.remove();
    } else box.loopPlace?.();
  }
  for (const bar of root.querySelectorAll('[data-w]')) bar.style.width = `${Math.max(0, Math.min(100, Number(bar.dataset.w) || 0))}%`;
}

const keyOf = (n) => (n.nodeType === 1 ? n.getAttribute('data-key') || '' : '');
const isOpenBox = (n) => n?.nodeType === 1 && n.classList.contains('opn');

function morph(from, to) {
  const keyed = new Map();
  for (const n of from.children) if (keyOf(n)) keyed.set(keyOf(n), n);
  if (keyed.size) { // what leaves goes first: so what stays is not moved, and keeps the focus
    const stays = new Set([...to.children].map(keyOf));
    for (const [key, n] of keyed) if (!stays.has(key)) { n.remove(); keyed.delete(key); }
  }
  let at = from.firstChild;
  for (const node of [...to.childNodes]) {
    while (isOpenBox(at)) at = at.nextSibling;
    const key = keyOf(node);
    let hit = key ? keyed.get(key) : at && !keyOf(at) ? at : null;
    if (hit && (hit.nodeType !== node.nodeType || hit.nodeName !== node.nodeName)) hit = null;
    if (!hit) { from.insertBefore(node, at); continue; }
    if (key) keyed.delete(key);
    if (hit === at) at = at.nextSibling;
    else {
      const box = isOpenBox(hit.nextSibling) ? hit.nextSibling : null; // what is open under a row moves with it
      from.insertBefore(hit, at);
      if (box) from.insertBefore(box, at);
    }
    update(hit, node);
  }
  while (at) { const gone = at; at = at.nextSibling; if (!isOpenBox(gone)) gone.remove(); }
}

const pictureOf = (n) => (n.classList.contains('G') || n.classList.contains('F') ? n.querySelector(':scope > img')?.getAttribute('src') || '' : '');

function update(from, to) {
  if (from.nodeType !== 1) { if (from.nodeValue !== to.nodeValue) from.nodeValue = to.nodeValue; return; }
  if (from.hasAttribute('data-keep') || from.hasAttribute('data-busy')) return;
  if (pictureOf(from) && pictureOf(from) === pictureOf(to)) { // the same picture stays: only what is around it can be new
    to.classList.add(...['is-full', 'is-light'].filter((c) => from.classList.contains(c)));
    if (from.className !== to.className) from.className = to.className;
    return;
  }
  const form = from.nodeName === 'INPUT' || from.nodeName === 'TEXTAREA';
  const was = form ? from.defaultValue : '';
  const skip = (name) => (name === 'aria-expanded' && from.loopOpen) || (name === 'open' && from.nodeName === 'DETAILS');
  for (const { name } of [...from.attributes]) if (!to.hasAttribute(name) && !skip(name)) from.removeAttribute(name);
  for (const { name, value } of [...to.attributes]) if (from.getAttribute(name) !== value && !skip(name)) from.setAttribute(name, value);
  if (form) {
    if (from.type === 'checkbox' || from.type === 'radio') { if (from.checked !== to.checked) from.checked = to.checked; }
    else {
      if (from.nodeName === 'TEXTAREA' && from.defaultValue !== to.defaultValue) from.defaultValue = to.defaultValue;
      if (to.defaultValue !== was && from !== document.activeElement) from.value = to.defaultValue;
    }
    return;
  }
  morph(from, to);
  if (from.nodeName === 'SELECT' && from !== document.activeElement && from.value !== to.value) from.value = to.value;
}

/* ---------- behavior ---------- */

/** Clicks by name: acts(root, { open(el, e) {…} }) runs for every [data-act=open] in root. */
export function acts(root, map) {
  const onClick = (e) => {
    const hit = e.target instanceof Element ? e.target.closest('[data-act]') : null;
    if (!hit || !root.contains(hit) || hit.disabled || hit.getAttribute('aria-disabled') === 'true') return;
    const fn = map[hit.dataset.act];
    if (typeof fn !== 'function' || e.loopDone) return; // a panel inside the page took this click
    e.loopDone = true;
    if (hit.tagName === 'A') e.preventDefault();
    fn(hit, e);
  };
  root.addEventListener('click', onClick);
  return () => root.removeEventListener('click', onClick);
}

/** Runs fn while the button shows that it works. A second click does nothing. Gives what fn gives; throws what fn throws. */
export async function busy(button, fn) {
  if (button?.hasAttribute?.('data-busy')) return undefined;
  button?.setAttribute?.('data-busy', '');
  if (button && 'disabled' in button) button.disabled = true;
  try { return await fn(); } finally {
    button?.removeAttribute?.('data-busy');
    if (button && 'disabled' in button) button.disabled = false;
  }
}

const calm = () => Boolean(globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches);

/** Slides `node` open in place after `anchor`. Gives { el, close() }. */
export function slideIn(anchor, node, { where = 'afterend' } = {}) {
  const box = document.createElement('div');
  box.className = 'opn';
  const inner = document.createElement('div');
  inner.append(node);
  box.append(inner);
  anchor.insertAdjacentElement(where, box);
  void box.offsetHeight;
  box.classList.add('is-on');
  const done = setTimeout(() => box.classList.add('is-done'), calm() ? 0 : 240);
  let gone = false;
  return {
    el: node,
    box,
    close({ quick = false } = {}) {
      if (gone) return;
      gone = true;
      clearTimeout(done);
      box.classList.remove('is-done', 'is-on');
      if (quick || calm()) box.remove();
      else setTimeout(() => box.remove(), 230);
    },
  };
}

/**
 * Opens something in place under a row of a list, and closes it on the second click or with Escape.
 * One row of `scope` is open at a time. `make` gives the element (or h`…`), or a promise of it.
 * The hit button of the row carries aria-expanded. Gives the open element, or null when it closed.
 */
export function openRow(hit, make, { scope = hit.closest('.sh-b') || document, onClose = null } = {}) {
  return openAt(hit, hit.closest('.R') || hit, make, { scope, onClose });
}

/** The same for a tile of a grid: the panel opens under the whole row of tiles, with its arrow at the tile. */
export function openTile(hit, make, { scope = hit.closest('.sh-b') || document, onClose = null } = {}) {
  const grid = hit.closest('.GR');
  const spot = () => { // the last tile of the line that this tile is in, and where the arrow points
    const cells = [...grid.children].filter((c) => !c.classList.contains('opn'));
    const cell = cells.find((c) => c.contains(hit));
    const top = cell.offsetTop;
    let last = cell;
    for (const c of cells.slice(cells.indexOf(cell) + 1)) { if (Math.abs(c.offsetTop - top) > 4) break; last = c; }
    return { last, arrow: cell.offsetLeft - grid.offsetLeft + cell.offsetWidth / 2 - 6 };
  };
  return openAt(hit, spot, make, { scope, onClose });
}

/** Puts the open panels of tiles in their place again (other tiles, another width, or the page is on screen only now). */
export const placeOpen = (root) => { for (const box of root.querySelectorAll('.GR > .opn')) box.loopPlace?.(); };

const opened = new WeakMap(); // scope → { hit, slide, onClose }
export const closeOpen = (scope, { focus = false, quick = false } = {}) => {
  const now = opened.get(scope);
  if (!now) return false;
  opened.delete(scope);
  now.hit.loopOpen = false;
  now.hit.setAttribute('aria-expanded', 'false');
  now.slide.close({ quick: quick && Boolean(now.slide.box.loopPlace) });
  if (focus) now.hit.focus({ preventScroll: true });
  now.onClose?.();
  return true;
};
/** What is open in this scope: { hit, el } or null. */
export const openIn = (scope) => { const o = opened.get(scope); return o ? { hit: o.hit, el: o.slide.el } : null; };

function openAt(hit, anchor, make, { scope, onClose }) {
  const was = opened.get(scope);
  if (was) {
    closeOpen(scope, { quick: was.hit !== hit });
    if (was.hit === hit) return null;
  }
  const host = document.createElement('div');
  host.className = 'opn-c';
  const spot = typeof anchor === 'function' ? anchor : null;
  const at = spot?.();
  const slide = slideIn(spot ? at.last : anchor, host);
  if (spot) {
    host.style.setProperty('--a', `${Math.round(at.arrow)}px`);
    slide.box.loopPlace = () => { // the grid has other tiles now, or another width
      if (!hit.isConnected) return;
      const { last, arrow } = spot();
      if (last.nextElementSibling !== slide.box) last.after(slide.box);
      host.style.setProperty('--a', `${Math.round(arrow)}px`);
    };
  }
  hit.loopOpen = true;
  slide.box.loopHit = hit;
  slide.box.loopScope = scope;
  hit.setAttribute('aria-expanded', 'true');
  opened.set(scope, { hit, slide, onClose });
  const fill = (made) => {
    if (opened.get(scope)?.slide !== slide) return;
    if (made instanceof Html || typeof made === 'string') host.innerHTML = String(made);
    else if (made) host.replaceChildren(made);
    if (spot) host.querySelector('.P')?.classList.add('ar');
    setTimeout(() => slide.box.isConnected && slide.box.scrollIntoView({ block: 'nearest', behavior: calm() ? 'auto' : 'smooth' }), 240);
  };
  const made = make(host);
  if (made && typeof made.then === 'function') {
    if (!host.childElementCount) host.innerHTML = String(h`<div class="P"><div class="PH">${skeletonLine()}</div></div>`);
    made.then(fill, (err) => fill(h`<div class="P"><div class="PH"><div class="T wr"><b>This does not open</b><s>${err?.message || 'Try again.'}</s></div></div></div>`));
  } else fill(made);
  return host;
}
const skeletonLine = () => h`<i class="SK sk-i"></i><div class="T"><div class="SK sk-1"></div><div class="SK sk-2"></div></div>`;

if (typeof document !== 'undefined') {
  window.addEventListener('resize', () => placeOpen(document));
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || e.defaultPrevented) return;
    const strip = document.querySelector('.CF[data-strip]');
    if (strip) { strip.querySelector('[data-no]')?.click(); e.preventDefault(); return; }
    for (const scope of document.querySelectorAll('.sh-b')) if (closeOpen(scope, { focus: true })) { e.preventDefault(); return; }
  });
}

/**
 * Asks in place, under or in the panel where the click was: ask(host, { text: 'Remove Slack? …', yes: 'Remove' }).
 * `host` gets the strip as its last child. Gives a promise: true or false.
 */
export function confirmIn(host, { text, yes = 'Remove', no = 'Keep it', red = true }) {
  host.querySelector(':scope > .CF[data-strip], :scope > .opn > div > .CF[data-strip]')?.querySelector('[data-no]')?.click();
  const back = document.activeElement;
  return new Promise((resolve) => {
    const strip = el(h`<div class="CF" data-strip role="alertdialog" aria-label="${text}"><span>${text}</span><span class="BS z"><button type="button" class="B g sm" data-no>${no}</button><button type="button" class="B sm ${red ? 'rd' : ''}" data-yes>${yes}</button></span></div>`);
    const spot = document.createElement('i');
    spot.hidden = true;
    host.append(spot);
    const slide = slideIn(spot, strip);
    const end = (answer) => {
      slide.close();
      spot.remove();
      if (!answer && back instanceof HTMLElement && back.isConnected) back.focus({ preventScroll: true });
      resolve(answer);
    };
    strip.querySelector('[data-no]').addEventListener('click', (e) => { e.stopPropagation(); end(false); }, { once: true });
    strip.querySelector('[data-yes]').addEventListener('click', (e) => { e.stopPropagation(); end(true); }, { once: true });
    strip.querySelector(red ? '[data-no]' : '[data-yes]').focus({ preventScroll: true }); // a second Enter removes nothing
    setTimeout(() => slide.box.scrollIntoView({ block: 'nearest', behavior: calm() ? 'auto' : 'smooth' }), 240); // it has its height now
  });
}

/** Radio rows in place: choices([['a', 'Every agent', 'sub'], …], 'a', 'pick'). Each click gives data-value. */
export const choices = (options, value, act, { data = {} } = {}) => h`<div role="radiogroup">${options.map(([v, title, sub = '', lead = '']) => h`<button type="button" class="R sm" role="radio" aria-checked="${String(v === value)}" data-act="${act}" data-value="${v}"${attrs(dataAttrs(data))}><i class="RD" aria-hidden="true"></i>${lead}<span class="T li"><b>${title}</b>${sub ? h`<s>${sub}</s>` : ''}</span></button>`)}</div>`;

/** Check rows: the value is a Set. */
export const checks = (options, set, act) => h`<div role="group">${options.map(([v, title, sub = '', lead = '']) => h`<button type="button" class="R sm" role="checkbox" aria-checked="${String(set.has(v))}" data-act="${act}" data-value="${v}"><i class="CK" aria-hidden="true"></i>${lead}<span class="T li"><b>${title}</b>${sub ? h`<s>${sub}</s>` : ''}</span></button>`)}</div>`;

/** The boxes for the PIN: pinField() in the HTML, then wirePin(el, { onDone(pin) }). A new PIN has 4 digits; one from before can have 6 (auth.vaultPinDigits). */
export const PIN_DIGITS = 4;
export const pinField = (digits = PIN_DIGITS, label = 'Your PIN') => h`<label class="pb ${PRIVATE}" data-pin="${digits}" data-keep><input type="password" inputmode="numeric" pattern="[0-9]*" maxlength="${digits}" autocomplete="off" aria-label="${label}" data-1p-ignore data-lpignore="true">${Array.from({ length: digits }, (_, i) => h`<i class="${i ? '' : 'at'}"></i>`)}</label>`;
export function wirePin(root, { onDone }) {
  const box = root.matches?.('.pb') ? root : root.querySelector('.pb');
  const input = box.querySelector('input');
  const cells = [...box.querySelectorAll('i')];
  const paint = () => {
    const n = input.value.length;
    cells.forEach((c, i) => { c.classList.toggle('on', i < n); c.classList.toggle('at', i === Math.min(n, cells.length - 1)); });
  };
  let sent = false;
  input.addEventListener('input', async () => {
    const digits = input.value.replace(/\D/g, '').slice(0, cells.length);
    if (digits !== input.value) input.value = digits;
    box.classList.remove('er');
    paint();
    if (digits.length !== cells.length || sent) return;
    sent = true;
    try { await onDone(digits, api); } finally { sent = false; }
  });
  const api = {
    /** Wrong PIN: the boxes turn red, shake and empty. */
    wrong() { input.value = ''; paint(); box.classList.remove('er'); void box.offsetWidth; box.classList.add('er'); input.focus(); },
    clear() { input.value = ''; box.classList.remove('er'); paint(); },
    focus() { input.focus({ preventScroll: true }); },
    lock(on) { input.disabled = on; },
  };
  paint();
  return api;
}
