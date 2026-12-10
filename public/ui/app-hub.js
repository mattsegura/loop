// A hub is one app with many apps inside (Composio, treg): what its panel shows (drawing D8).
import { accountName, accountState, appsOf, knownLogo, needsFix, pictureOf } from './facts.js';
import { btn, h, icon, logo, names, note, row, tile } from './kit.js';
import { safeSignInUrl } from './signin.js';

/** The hubs that Loop knows, by `hubProvider`. `count` and `line` are what they say about themselves. */
export const HUBS = {
  composio: { name: 'Composio', count: '1,500', line: '1,500 apps. You sign in to each one.' },
  treg: { name: 'treg', count: '4,200', line: '4,200 paid tools with no accounts. You pay for each call.' },
};

const MONEY = [['', 'No limit'], ['0.05', '5 cents'], ['0.1', '10 cents'], ['0.5', '50 cents'], ['1', '$1'], ['5', '$5'], ['20', '$20']];
/** The most that one call may cost, of an account of treg: { value, text, options }. Other hubs have no such limit. */
export function spendOf(account) {
  const value = account.hubMaxCostUsd ? String(account.hubMaxCostUsd) : '';
  const options = MONEY.some(([v]) => v === value) ? MONEY : [...MONEY, [value, `$${value}`]];
  return { value, text: options.find(([v]) => v === value)[1], options };
}

/** The apps of this Loop that come from a hub. */
export const childrenOf = (hub, ov) => appsOf({ ...ov, mcps: (ov.mcps || []).filter((m) => m.parentConnectionId === hub.id) });
/** Where the list of a hub's apps is. */
export const hubUrl = (hub, query = '') => `/api/mcps/${encodeURIComponent(hub.id)}/hub/apps?limit=200${query ? `&q=${encodeURIComponent(query)}` : ''}`;

/** The apps in each account of the hub. */
export const hubRows = (s) => s.hubs.map((hub) => rowsOf(s, hub));

function rowsOf(s, hub) {
  const inside = childrenOf(hub, s.ov);
  const taken = new Set(inside.map((app) => app.name.toLowerCase()));
  const asks = (hub.appSignIns || []).filter((ask) => ask.state === 'open' && ask.app);
  // Apps that the hub is signed in to, and that are not apps of this Loop: agents use them through the hub.
  const other = hub.hubProvider === 'composio' ? (s.hubApps[hub.id] || []).filter((a) => a.connected && !a.extracted?.length && !taken.has(a.name.toLowerCase())) : [];
  const head = s.hubs.length > 1 ? `Apps in ${accountName(hub)}` : inside.length || other.length || asks.length ? 'Apps you use in it' : `Apps in ${s.app.name}`;
  return h`<div class="K" data-key="hub:${hub.id}">${head}</div>
    ${asks.map((ask) => h`<div data-key="ask:${ask.id}">${row({ lead: logo({ name: ask.app, logo: pictureOf(ask.app, `composio/${ask.app}`) }), title: ask.app, sub: ask.url ? `${ask.accountLabel ? `${ask.accountLabel}, opens` : 'Opens'} ${ask.host}` : 'The link ended', end: askEnd(hub, ask) })}</div>`)}
    ${inside.map((app) => {
    const fix = app.fix[0];
    const state = fix || { account: app.main, ...accountState(app.main) };
    const labels = names(app.accounts.map((a) => a.accountLabel).filter(Boolean), 3);
    return h`<div data-key="in:${app.id}">${row({ lead: logo({ name: app.name, logo: app.logo || knownLogo(app.name) }), title: app.name, sub: state.state === 'signin' ? (app.count > 1 ? `${accountName(state.account)} is signed out` : 'Signed out') : labels || app.main.description, act: 'hub-app', data: { id: app.id }, end: needsFix(state.state) && state.do ? btn(state.do, { act: 'signin', kind: 'o', size: 'sm', data: { id: state.account.id } }) : note(state.text) })}</div>`;
  })}
    ${other.map((a) => h`<div data-key="other:${hub.id}:${a.app}">${row({ lead: logo({ name: a.name, logo: pictureOf(a.name, `composio/${a.app}`) }), title: a.name, sub: names((a.accounts || []).map((x) => (x.label === x.id ? '' : x.label)).filter(Boolean), 3), end: note('Works') })}</div>`)}
    <a class="R" href="#apps/${encodeURIComponent(hub.id)}" data-key="add:${hub.id}">${tile('plus', 'ad c')}<span class="T"><b>${hub.hubProvider === 'treg' ? `Add tools from ${s.app.name}` : `Add an app from ${s.app.name}`}</b></span></a>`;
}

/** A link works for 15 minutes. Loop can get a new one from Composio. */
function askEnd(hub, ask) {
  const button = (label, act, kind) => btn(label, { act, kind, size: 'sm', data: { id: ask.id, hub: hub.id } });
  if (ask.url) return button('Sign in', 'hub-ask', 'o');
  if (hub.hubProvider !== 'composio') return button('Remove', 'hub-ask-no', 'o');
  return h`<span class="BS">${button('Not now', 'hub-ask-no', 'g')}${button('Ask again', 'hub-ask', 'o')}</span>`;
}

/** The key (or the sign-in) of the hub itself. */
export function hubKey(s) {
  const { hub } = s;
  const state = accountState(hub);
  const name = hub.hasAuth || hub.hubMode === 'api_key' ? 'key' : 'sign-in';
  return h`<div class="V" data-key="key"><s>Your ${s.app.name} ${name}</s><button type="button" class="apn-v" data-act="signin" data-id="${hub.id}"><span class="${needsFix(state.state) ? 'w' : ''}">${state.text}</span>${icon('chev')}</button></div>`;
}

const askUrl = ({ hub, id }, rest = '') => `/api/mcps/${encodeURIComponent(hub)}/app-sign-ins/${encodeURIComponent(id)}${rest}`;

export const hubActs = (s) => ({
  'hub-app': (hit) => s.ui.go(`#home?app=${encodeURIComponent(hit.dataset.id)}`),
  'hub-ask-no': async (hit) => {
    await s.ui.send('DELETE', askUrl(hit.dataset)).catch((err) => s.ui.toast(err.message, { kind: 'err' }));
    await s.load().catch(() => {});
  },
  'hub-ask': async (hit) => {
    const tab = window.open('', '_blank');
    try {
      const { url } = await s.ui.send('POST', askUrl(hit.dataset, '/open'), {});
      const safe = safeSignInUrl(url);
      if (tab) { tab.opener = null; tab.location.replace(safe); } else location.assign(safe);
    } catch (err) {
      tab?.close();
      s.ui.toast(err.message, { kind: 'err' });
    }
  },
});

/** The apps that the hub is signed in to: it asks the hub, so the panel shows them a little later. */
export function loadHub(s) {
  for (const hub of s.hubs) {
    if (hub.hubProvider === 'composio' && accountState(hub).state === 'works') s.ui.load(hubUrl(hub), (got) => { s.hubApps[hub.id] = got.apps || []; s.draw(); }).catch(() => {});
  }
}
