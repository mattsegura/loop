// The panel of an app: its details (drawing D7). A field saves when the person leaves it.
import { spendOf } from './app-hub.js';
import { ago } from './app-main.js';
import { accountName, placeOf } from './facts.js';
import { PRIVATE, busy, confirmIn, field, h, kv, lk, logo, note, plural, toggle } from './kit.js';
import { withPin } from './pin.js';

/** The accounts that have an address that a person can change. */
const webAccounts = (app) => app.accounts.filter((a) => a.url && !a.lent && !a.computerAccount && a.transport !== 'hub' && a.transport !== 'stdio');

export function detailsView(s) {
  const { app } = s;
  const web = webAccounts(app)[0];
  const program = app.accounts.find((a) => a.transport === 'stdio' && a.command);
  const treg = app.accounts.find((a) => a.hubProvider === 'treg');
  const looked = app.accounts.map((a) => a.lastSyncAt).filter(Boolean).sort().at(-1);
  const skills = new Set(app.accounts.flatMap((a) => (a.skills || []).map((k) => k.name || k.id || k))).size;
  const login = app.accounts.find((a) => a.agentLogin)?.agentLogin;
  return h`<div class="PG one" data-key="details" data-view tabindex="-1"><div class="apn-dt">
    <div class="GR c2 m1">
      ${field({ label: 'Name', value: app.name, max: 80, data: { save: 'name' } })}
      ${field({ label: 'What it is for', value: app.main.description, placeholder: 'Say it in a few words', max: 500, data: { save: 'description' } })}
      ${web ? h`<div class="${PRIVATE}" data-key="url">${field({ label: 'Address', value: web.url, mono: true, data: { save: 'url' } })}</div>` : ''}
      ${program ? h`<div class="FD ${PRIVATE}" data-key="command"><s>It runs</s><div class="IN mo"><span class="apn-cut">${[program.command, ...(program.args || [])].join(' ')}</span></div></div>` : ''}
      ${web ? h`<div class="FD" data-key="headers"><s>Headers</s><div class="IN"><span class="apn-cut ${headersOf(app).length ? '' : 'apn-no'}">${headersOf(app).map((x) => x.name).join(', ') || 'None'}</span><button type="button" class="lk m z" data-act="headers" aria-expanded="${String(Boolean(s.headers))}">${headersOf(app).length ? 'Change' : 'Add one'}</button></div></div>` : ''}
      ${treg ? field({ label: 'Most it may spend on one call', ...spendOf(treg), data: { save: 'spend' } }) : ''}
      <div class="FD" data-key="logo"><s>Logo</s><div class="IN">${logo(app, 'ti')}<span class="apn-cut">${app.logo ? 'Loop shows this one' : 'None yet'}</span><button type="button" class="lk m z" data-act="logo">${app.logo ? 'Change' : 'Add one'}</button><input type="file" accept="image/png,image/jpeg,image/webp,image/svg+xml" data-logo hidden></div></div>
    </div>
    ${web && s.headers ? headersForm(s) : ''}
    <div class="apn-kv">
      ${kv(looked ? `Loop looked for new tools ${ago(looked)}` : 'Loop did not read its tools yet', lk('Look now', 'look'), { first: true })}
      ${kv(problemsText(s.problems), h`${s.problems?.total ? h`<a class="lk m" href="#activity?connection=${encodeURIComponent(s.problems.account)}&outcome=error">See ${s.problems.total === 1 ? 'it' : 'them'}</a>` : ''}${lk('Copy a report for an agent', 'full-report')}`)}
      ${skills ? kv(`It brings ${plural(skills, 'skill')} for your agents`, toggle(s.want('skills', app.accounts.some((a) => a.partnerSkillsEnabled)), 'skills', { label: 'Your agents can use its skills' })) : ''}
      ${login ? kv('Its website login', h`<b>${login.username}</b><a class="lk" href="#vault/${encodeURIComponent(login.vaultKey)}">Open</a>`) : ''}
    </div>
  </div></div>`;
}

const problemsText = (p) => (!p ? 'Loop looks for problems' : p.total ? `${plural(p.total, 'problem')} in the last 30 days` : 'No problems in the last 30 days');

/* ---------- headers: what Loop sends with each call ---------- */

/** [{ name, accounts }]: a header, and the accounts that have it. */
function headersOf(app) {
  const all = new Map();
  for (const account of webAccounts(app)) for (const name of account.headerKeys || []) all.set(name, [...(all.get(name) || []), account]);
  return [...all].map(([name, accounts]) => ({ name, accounts }));
}

function headersForm(s) {
  const accounts = webAccounts(s.app);
  const many = accounts.length > 1;
  return h`<div class="apn-hd ${PRIVATE}" data-key="headers-form">
    ${headersOf(s.app).map((x) => kv(h`<span class="mo">${x.name}</span>`, h`${many ? note(x.accounts.map(accountName).join(', ')) : ''}${lk('Remove', 'header-off', { kind: 'rd', data: { name: x.name } })}`))}
    <div class="GR m1 ${many ? 'c3' : 'c2'}">
      ${many ? field({ label: 'Account', value: accounts[0].id, options: accounts.map((a) => [a.id, accountName(a)]), data: { header: 'account' } }) : ''}
      ${field({ label: 'Name', placeholder: 'X-Api-Key', mono: true, max: 120, data: { header: 'name' } })}
      ${field({ label: 'Value', type: 'password', data: { header: 'value' } })}
    </div>
    <p class="Q">Loop sends it with each call, and keeps the value in your Vault.</p>
    <div class="BS"><button type="button" class="B sm" data-act="header-add">Save it</button><button type="button" class="B g sm" data-act="headers">Cancel</button></div>
  </div>`;
}

/* ---------- saving ---------- */

/** Saves one field of the details. */
export async function saveDetail(s, what, value, input) {
  const { app, ui } = s;
  const put = (change) => s.each((a) => ui.send('PATCH', s.path(a), typeof change === 'function' ? change(a) : change));
  const done = await s.change(what, value, {
    name: () => (value && value !== app.name ? put((a) => ({ name: a.placeName && a.name?.endsWith(`(${a.placeName})`) ? `${value} (${a.placeName})` : value })) : null),
    description: () => (value === (app.main.description || '') ? null : put({ description: value })),
    url: () => saveAddress(s, webAccounts(app)[0], value),
    spend: () => put({ hubMaxCostUsd: value ? Number(value) : null }),
  }[what]);
  if (!done || !value) input.value = input.matches('select') ? input.value : input.defaultValue; // Loop said no: the old words again
}

async function saveAddress(s, account, value) {
  if (!value) return;
  const url = /^https?:\/\//i.test(value) ? value : `https://${value}`;
  if (url === account.url) return;
  const body = { url, applyToService: true };
  try { await s.ui.send('PATCH', s.path(account), body); } catch (err) {
    if (err?.data?.code !== 'VAULT_BINDING_MISMATCH') throw err;
    // The key of this app is for its old address only: the person says yes before Loop sends it to another one.
    const host = new URL(url).hostname;
    if (!await confirmIn(s.box, { text: `${s.app.name} has a key that you saved for ${account.url ? new URL(account.url).hostname : 'another address'}. Send it to ${host}?`, yes: 'Send it', no: 'Cancel', red: false })) throw new Error('The address is the same as before.');
    const done = await withPin(s.box, s.ui, (pin) => s.ui.send('PATCH', s.path(account), { ...body, rebindSecrets: true, ...(pin ? { password: pin } : {}) }));
    if (!done) throw new Error('The address is the same as before.');
  }
}

/** A picture that the person chose, as a small PNG. */
async function pictureOf(file) {
  const url = URL.createObjectURL(file);
  try {
    const img = new Image();
    img.src = url;
    await img.decode();
    const w = img.naturalWidth || 192;
    const tall = img.naturalHeight || 192;
    const size = Math.min(192, Math.max(w, tall));
    const k = size / Math.max(w, tall);
    const canvas = Object.assign(document.createElement('canvas'), { width: size, height: size });
    canvas.getContext('2d').drawImage(img, (size - w * k) / 2, (size - tall * k) / 2, w * k, tall * k);
    return canvas.toDataURL('image/png');
  } catch {
    throw new Error('Choose a picture: PNG, JPG or SVG.');
  } finally {
    URL.revokeObjectURL(url);
  }
}

/** The person chose a picture for the logo. */
export async function saveLogo(s, file) {
  if (!file) return;
  try {
    const image = await pictureOf(file);
    await s.each((a) => s.ui.send('POST', s.path(a, '/logo'), { image }));
    await s.load();
    s.ui.toast('The logo is new', { app: s.app, undo: async () => { await s.each((a) => s.ui.send('DELETE', s.path(a, '/logo'))); await s.load(); s.ui.toast('Loop shows its own logo again'); } });
  } catch (err) { s.ui.toast(err.message, { kind: 'err' }); }
}

/** The problems of the last 30 days: { total, account (that had the last one), lines (for a report) }. */
export async function loadProblems(s) {
  const found = await Promise.all(s.app.accounts.map((a) => s.ui.api(`/api/activity?connection=${encodeURIComponent(a.id)}&outcome=error&limit=5`).then((got) => ({ account: a, ...got }), () => null)));
  const all = found.filter(Boolean);
  const entries = all.flatMap((x) => (x.entries || []).map((e) => ({ ...e, account: x.account }))).sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
  s.problems = {
    total: all.reduce((n, x) => n + (x.total || 0), 0),
    account: entries[0]?.account.id || s.app.id,
    lines: entries.slice(0, 5).map((e) => `- ${e.at}${e.agentName ? `, ${e.agentName}` : ''}${e.target ? `, ${e.target}` : ''}: ${e.error || 'it did not work'}`),
  };
  s.draw();
}

/** What an agent needs to know to repair the app. */
export function reportOf(s, account) {
  return [
    `Look at the app "${s.app.name}" in my Loop. Find out what is wrong with it, and repair it.`,
    `Account: ${accountName(account)} (${account.id}). ${placeOf(account, s.ov)}.`,
    `State: ${account.readiness?.label || 'Not known'}.`,
    account.lastError ? `The problem: ${account.lastError}` : '',
    s.problems?.lines?.length ? `The last problems:\n${s.problems.lines.join('\n')}` : '',
    account.readiness?.handoff || '',
  ].filter(Boolean).join('\n');
}

export const detailActs = (s) => ({
  headers: () => { s.headers = !s.headers; s.draw(); s.box.querySelector(s.headers ? '[data-header=name]' : '[data-act=headers]')?.focus({ preventScroll: true }); },
  'header-add': (hit) => busy(hit, async () => {
    const of = (what) => s.box.querySelector(`[data-header=${what}]`)?.value.trim() || '';
    const account = webAccounts(s.app).find((a) => a.id === of('account')) || webAccounts(s.app)[0];
    if (!of('name') || !of('value')) { s.ui.toast('Type its name and its value.', { kind: 'err' }); return; }
    if (await s.change('header', '', () => s.ui.send('PATCH', s.path(account), { headersPatch: { [of('name')]: of('value') } }))) { s.headers = false; s.draw(); s.ui.toast('Saved'); }
  }),
  'header-off': (hit) => busy(hit, () => {
    const header = headersOf(s.app).find((x) => x.name === hit.dataset.name);
    return s.change('header', '', () => s.each((a) => s.ui.send('PATCH', s.path(a), { headersPatch: { [header.name]: null } }), header.accounts));
  }),
  logo: () => s.box.querySelector('[data-logo]')?.click(),
  look: (hit) => busy(hit, async () => {
    const { fresh, problem } = await s.readTools(s.app.accounts.filter((a) => a.enabled !== false));
    if (problem) s.ui.toast(`Loop could not read the tools of ${s.app.name}.`, { kind: 'err' });
    else if (!fresh) s.ui.toast('No new tools');
  }),
  'full-report': () => s.ui.copy(reportOf(s, s.app.fix[0]?.account || s.app.main), 'Copied. Give it to an agent.'),
  skills: (hit) => {
    const on = hit.getAttribute('aria-checked') !== 'true';
    s.change('skills', on, () => s.each((a) => s.ui.send('PATCH', s.path(a), { partnerSkillsEnabled: on }), s.app.accounts.filter((a) => a.skills?.length)));
  },
});
