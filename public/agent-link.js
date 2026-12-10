// The page of a link for an agent: useloop.sh/a/<id>#<code>. Anyone with the link can open it, with no sign-in.
// To look at it does not use the link. The agent uses it, one time; or a command in the Terminal does, or a person who
// takes the address and the key out of it. The code after the # never reaches a log of the server.
import { PRIVATE, acts, agentPicture, btn, busy, command, h, icon, kv, lk, names, paint, plural, sheet, tile } from './ui/kit.js';
import { kindOf, wayOf } from './ui/agents-kinds.js';
import { state, steps } from './ui/getin-parts.js';
import { infinity, startInfinity } from './ui/loader.js';
import { copy, toast } from './ui/shell.js';
import { HOST_KINDS, hostSetup } from './host-setup.js';

const LONG_MS = 15 * 60 * 1000; // nobody came for this long: Loop looks less often

const root = document.querySelector('.view');
const id = /^\/a\/([a-z0-9]+)\/?$/i.exec(location.pathname)?.[1] || '';
const code = takeCode();
/** The code goes out of the address at once: then it is in no history of the browser. */
function takeCode() {
  let text = '';
  try { text = decodeURIComponent(location.hash.slice(1)); } catch { /* not a code */ }
  if (location.hash) history.replaceState(null, '', location.pathname);
  return text;
}

let step = ''; // what is on screen
let link = {}; // what Loop says about the link: { agent, from, expiresAt, claimed, mcpUrl }
let way = 'say'; // how to connect: say (a line for the agent), run (a command), key (the address and the key)
let key = null; // { mcp_url, access_token }: only after a click, and only here
let shown = false; // the key is on screen
let open = false; // the list of what the agent can use
let since = 0;
let timer = 0;

async function call(what, body = {}) {
  const res = await fetch(`/api/agent-handoff/${what}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ id, claimCode: code, ...body }),
    cache: 'no-store',
    credentials: 'omit',
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(data.error || 'Loop does not answer. Try again.'), { status: res.status });
  return data;
}

/* ---------- what the link gives ---------- */

const kind = () => link.agent?.kind || 'other';
const named = () => kindOf(kind())?.name || '';
const who = () => named() || 'your agent';
const Who = () => named() || 'Your agent';
const isHost = () => HOST_KINDS.includes(kind()); // it has its own page for an address and a key
/** Who sent the link ('' when the person made it). Loop writes "Owner" where nobody gave a name. */
const from = () => (link.from === 'Owner' ? '' : link.from || '');
/** Loop has a command that sets up this agent. */
const canRun = () => kind() === 'other' || wayOf(kind(), { endpoint: link.mcpUrl }).way !== 'steps';

function gives() {
  const { agent } = link;
  const apps = agent.connections || [];
  const rest = (agent.connectionCount || 0) - apps.length;
  const secrets = agent.vault || [];
  return [
    ['Apps', agent.futureConnections ? 'Every app' : apps.length ? rest > 0 ? `${apps.join(', ')} and ${rest} more` : names(apps) : 'None'],
    ['Skills', agent.futureSkills ? 'Every skill' : agent.skillCount ? plural(agent.skillCount, 'skill') : 'None'],
    ['Memory', agent.memoryAccess === 'none' ? 'Does not see the notes' : agent.memoryAccess === 'read' || agent.memoryAccess === 'read_offer' ? 'Reads the notes' : 'Reads and saves notes'],
    agent.canManage ? ['Loop', 'Adds and removes apps'] : null,
    secrets.length ? ['Secrets', names(secrets.map((s) => s.name), 3)] : null,
  ].filter(Boolean);
}

function timeLeft() {
  const minutes = Math.max(1, Math.round((Date.parse(link.expiresAt) - Date.now()) / 60000));
  return minutes < 60 ? plural(minutes, 'minute') : plural(Math.round(minutes / 60), 'hour');
}

/* ---------- the page ---------- */

const runLine = () => `curl -fsSL ${location.origin}/connect.mjs | node - --claim ${code}${kind() === 'other' ? '' : ` --agents ${kind()}`}`;
const secret = (text) => h`<div class="${PRIVATE}">${command(text)}</div>`;

function doSteps() {
  if (way === 'key') return keySteps();
  const ways = [['say', 'a line for your agent'], ['run', 'a command for the Terminal'], ['key', 'an address and a key']].filter(([w]) => w !== way && (w !== 'run' || canRun()));
  const box = h`${secret(way === 'say' ? `Connect to my Loop: ${location.origin}/a/${id}#${code}` : runLine())}<p class="gi-way">Or use ${ways.map(([w, label], i) => h`${i ? ' or ' : ''}${lk(label, 'way', { kind: 'm', data: { way: w } })}`)}</p>`;
  return way === 'say'
    ? [['Copy this', box], [`Paste it to ${who()}`, 'It connects by itself.'], ['Say yes', `${Who()} asks you one time.`]]
    : [['Copy this', box], ['Paste it in the Terminal', 'Of the computer that has your agent. It needs Node.js.'], [`Start ${who()} again`, 'Then it has Loop.']];
}
const host = () => (isHost() ? hostSetup(kind(), key?.mcp_url || link.mcpUrl, true) : null);
const keyText = () => (host() && !host().rawKey ? `Bearer ${key.access_token}` : key.access_token);
function keySteps() {
  const own = host();
  const back = own || key ? '' : h`<p class="gi-way">Or use ${lk('a line for your agent', 'way', { kind: 'm', data: { way: 'say' } })}</p>`;
  return [
    ['Copy the address', h`${command(key?.mcp_url || link.mcpUrl)}${back}`],
    ['Copy the key', key
      ? h`<div class="CM ${PRIVATE}"><code class="mo">${shown ? keyText() : '\u2022'.repeat(28)}</code>${btn('Copy', { act: 'copy-key', size: 'sm' })}</div><p class="gi-way">Keep it like a password. ${shown ? '' : lk('Show it', 'show', { kind: 'm' })}</p>`
      : h`<p>Loop gives it one time. Then this link ends.</p>${btn('Get the key', { act: 'key', kind: 'o', size: 'sm' })}`],
    [`Put both in ${who()}`, own
      ? h`<p>${own.steps}</p><p>${own.auth}</p>${own.command ? command(own.command) : own.open ? h`<a class="B o sm" href="${own.open}" target="_blank" rel="noreferrer">Open ${who()}</a>` : own.prompt ? command(own.prompt) : ''}`
      : 'In its settings, at MCP or at Connectors. The key goes in a header with the name Authorization, after the word Bearer.'],
  ];
}

const card = (content) => sheet({ size: 'card', title: '', body: h`<div class="P gi-p">${content}</div>` });
const toAgents = btn('Go to Agents', { href: '/#agents', size: 'sm' });
/** The link does not work any more. */
const over = (title, text) => card(state({ lead: tile('link', 'hg nb'), title, text: `${text ? `${text} ` : ''}${from() ? `Ask ${from()} for a new one.` : 'Make a new one in your Loop.'}`, action: from() ? '' : toAgents }));
const whose = () => (from() ? `the Loop of ${from()}` : 'your Loop');

const PAGE = {
  steps: () => (isHost() && !host()
    ? card(state({ lead: tile('globe', 'hg wb'), title: `${named()} cannot reach this Loop`, text: 'It is on the internet, and this Loop is on one computer only.', action: toAgents }))
    : sheet({
      title: `Connect ${named() || 'an agent'} to ${whose()}`,
      sub: isHost() || named() ? '' : 'Any agent on this computer can do it.',
      body: h`<div class="P gi-p"><div class="in">${steps(doSteps())}<div class="gi-kv"><button type="button" class="KV" data-act="open" aria-expanded="${String(open)}"><s>What it can use</s>${icon('down')}</button>${open ? gives().map(([label, text]) => kv(label, h`<b>${text}</b>`)) : ''}</div></div><div class="PF"><span class="fx" role="status"><i class="D w"></i>Loop waits for ${who()}</span><span class="z">${key ? 'This link ended' : `This link works one time, for ${timeLeft()}`}</span></div></div>`,
    })),
  added: () => sheet({
    title: `Start ${who()} again`,
    sub: 'It has Loop then.',
    body: h`<div class="P gi-p"><div class="in md"><div data-keep>${infinity({ logo: picture(), name: named() })}</div><p role="status">Loop waits for ${who()}.</p></div></div>`,
  }),
  done: () => sheet({
    title: `${Who()} is connected`,
    body: h`<div class="P gi-p"><div class="in md"><div data-keep>${infinity({ state: 'done', logo: picture(), name: named() })}</div><p role="status">You can close this page.</p></div></div>`,
  }),
  ended: () => over('This link ended'),
  used: () => over('This link was used', 'It works one time.'),
  half: () => card(state({ lead: tile('link', 'hg nb'), title: 'This link is not complete', text: 'Open the whole link again, or make a new one in your Loop.', action: toAgents })),
  down: () => card(state({ lead: tile('alert', 'hg nb'), title: 'Loop does not answer', text: 'The problem is in Loop. You did nothing wrong.', action: btn('Try again', { act: 'load', size: 'sm' }) })),
  many: () => card(state({ lead: tile('clock', 'hg'), title: 'Too many tries', text: 'Wait for one minute.', action: btn('Try again', { act: 'load', size: 'sm' }) })),
};
const picture = () => agentPicture({ name: named(), kind: kind(), pictureUrl: link.agent?.pictureUrl });

const draw = () => { paint(root, PAGE[step]()); startInfinity(root); };
function show(next) {
  const first = !step;
  step = next;
  clearTimeout(timer);
  document.title = `${next === 'done' ? 'Connected' : 'Connect an agent'} · Loop`;
  root.replaceChildren();
  draw();
  if (!first) root.querySelector('.sh-h')?.focus({ preventScroll: true });
}

/** Looks if the agent came. */
function look() {
  clearTimeout(timer);
  if (step !== 'steps' && step !== 'added') return;
  timer = setTimeout(async () => {
    try {
      const now = await call('status');
      if (now.connected) { show('done'); return; }
      if (now.claimed && step === 'steps' && !key) show('added');
    } catch (err) {
      if (err.status === 404 && step === 'steps' && !key) { show('ended'); return; }
    }
    look();
  }, Date.now() - since > LONG_MS ? 30000 : document.hidden ? 15000 : 2500);
}

async function load() {
  if (!id || !code) { show('half'); return; }
  try { link = await call('preview'); } catch (err) { show([400, 404, 410].includes(err.status) ? 'ended' : err.status === 429 ? 'many' : 'down'); return; }
  if (link.claimed) { show('used'); return; }
  way = isHost() ? 'key' : 'say';
  since = Date.now();
  show('steps');
  look();
}

acts(root, {
  load: (hit) => busy(hit, load),
  copy: (hit) => copy(hit.dataset.text),
  open: () => { open = !open; draw(); },
  way: (hit) => { way = hit.dataset.way; draw(); },
  key: async (hit) => {
    try { key = await busy(hit, () => call('claim', { clientId: kind() })); } catch (err) {
      if ([404, 409, 410].includes(err.status)) show('used');
      else toast(err.message, { kind: 'err' });
      return;
    }
    draw();
  },
  'copy-key': () => copy(keyText()),
  show: () => { shown = true; draw(); },
});
load();
