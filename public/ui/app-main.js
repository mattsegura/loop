// The panel of an app: what it shows first (its accounts, who can use it, before it acts, what it can do), with one
// account open (D4) or the list of profiles open (D2). app-panel.js has the clicks.
import { canHaveMore } from './add-works.js';
import { HUBS, hubKey, hubRows } from './app-hub.js';
import { MODES, agentRules, appRule, firstOf, modeWord, openLinks, ownRules, rivalsOf, toolsOf } from './app-rules.js';
import { toolWords } from './did.js';
import { accountName, accountState, agentsOf, computersOf, isGeneral, lastUseOf, placeOf, profileName, profilesOf, useOf, usersOf } from './facts.js';
import { btn, face, faces, field, h, icon, kv, lk, logo, names, note, plural, row, segment, tile, toggle, when } from './kit.js';

/* ---------- the top and the bottom ---------- */

/** "64 of 65 tools are on" */
const toolsLine = (tools) => `${tools.filter((t) => t.on).length} of ${plural(tools.length, 'tool')} ${tools.length === 1 ? 'is' : 'are'} on`;

export function headView(s) {
  const { app } = s;
  const sub = s.view === 'tools' ? toolsLine(toolsOf(app)) : HUBS[s.hub?.hubProvider]?.line || app.main.description;
  return h`<div class="PH" data-key="head">${logo(app, 'mb')}<div class="T"><b>${app.name}</b>${sub ? h`<s>${sub}</s>` : ''}</div>${toggle(s.want('on', app.on), 'power', { label: `${app.name}, on` })}</div>`;
}

export function footView(s) {
  const { app, ov } = s;
  const { profile } = s.opts;
  const inProfile = profile && !isGeneral(profile) && s.want(`in:${profile}`, app.accounts.some((a) => a.profiles?.includes(profile)));
  const links = [
    s.view === 'main' ? null : ['Back', 'back'],
    s.lent ? null : ['Details', 'details'],
    inProfile ? [`Take it out of ${profileName(profile, ov)}`, 'out-of-profile'] : null,
    s.lent ? null : [`Remove ${app.name}`, 'remove', 'rd'],
  ].filter(Boolean);
  return h`<div class="PF" data-key="foot"><span>${s.view === 'tools' ? 'Ask me: you say yes or no on Home. Guard: you also type your PIN.' : useLine(app, ov)}</span>${links.map(([label, act, kind = 'm'], i) => lk(label, act, { kind: `${kind} ${i ? '' : 'z'}` }))}</div>`;
}

/** "2 days ago" in the middle of a sentence. */
export const ago = (at) => { const text = when(at); return text === 'Now' ? 'a moment ago' : text === 'Yesterday' ? 'yesterday' : /ago$/.test(text) ? text : `on ${text}`; };

/** "Codex used it 2 days ago" */
function useLine(app, ov) {
  const last = app.accounts.map((a) => lastUseOf(a.id, ov)).filter(Boolean).sort((a, b) => Date.parse(b.at) - Date.parse(a.at))[0];
  if (!last) return 'No agent used it in the last 30 days';
  return useOf(app, ov).now ? `${last.agentName} uses it now` : `${last.agentName} used it ${ago(last.at)}`;
}

export function mainView(s) {
  return h`<div class="PG" data-key="main"><div class="PL">${!s.hub || s.app.count > 1 ? accountRows(s) : ''}${s.hub ? hubRows(s) : ''}</div><div class="PR">${whoView(s)}${s.who ? '' : h`${ruleView(s)}${!s.hub ? canDoView(s) : s.app.count > 1 ? '' : hubKey(s)}`}</div></div>`;
}

/* ---------- the accounts ---------- */

export const placeIcon = (account) => (account.place === 'computer' ? 'mac' : account.lent ? 'user' : 'cloud');

function accountRows(s) {
  const { app, ov } = s;
  return h`<div class="K">Accounts</div>${app.accounts.map((a) => {
    const state = accountState(a, { waits: openLinks(s) });
    const open = s.account === a.id;
    return h`<div data-key="account:${a.id}">${row({ lead: tile(placeIcon(a)), title: s.want(`name:${a.id}`, accountName(a)), sub: `${placeOf(a, ov)}${state.state === 'signin' ? ', signed out' : ''}`, act: 'account', data: { id: a.id }, expanded: open, end: stateEnd(a, state) })}${open ? accountPart(s, a) : ''}</div>`;
  })}${app.accounts.some(canHaveMore) ? h`<button type="button" class="R" data-act="add-account" data-key="add">${tile('plus', 'ad c')}<span class="T"><b>Add another account</b></span></button>` : ''}`;
}

/** How an account is, at the end of its row: a word, or the button that repairs it. */
function stateEnd(account, { state, text, do: repair }) {
  if (account.readiness?.state === 'no_tools') return note('No tools', 'n');
  if (state === 'signin' || state === 'key') return btn(repair, { act: 'signin', kind: 'o', size: 'sm', data: { id: account.id } });
  return note(text, state === 'broken' ? 'n' : 'q');
}

function accountPart(s, a) {
  const { app, ov } = s;
  const many = app.accounts.length > 1;
  const use = lastUseOf(a.id, ov);
  const computer = a.computerAccount;
  const name = s.want(`name:${a.id}`, accountName(a));
  const first = s.want('first', firstOf(a, app, ov)?.id) === a.id;
  const again = a.lent ? '' : a.hasOAuth ? 'Sign in again' : a.hasAuth ? 'Change the key' : '';
  const away = `Works when ${a.placeName} is off`;
  return h`<div class="apn-in">
    ${kv('Name', s.naming === a.id ? h`<span class="IN apn-nm"><input data-save="label" value="${name}" maxlength="60" aria-label="The name of this account" autocomplete="off"></span>`
    : a.lent ? h`<b>${name}</b>` : h`<button type="button" class="apn-ed" data-act="rename" data-id="${a.id}" aria-label="Name ${name}. Change it"><b>${name}</b>${icon('edit')}</button>`, { first: true })}
    ${a.explicitAgentsOnly ? friendAgents(s, a) : rivalsOf(a, app).length > 1 ? kv('Agents use this one first', toggle(first, 'first', { label: `Agents use ${name} first`, data: { id: a.id } })) : ''}
    ${a.credential ? kv('Who can use it', h`<b>${onlyWho(a.credential, ov)}</b>${lk('Let all', 'everyone', { data: { id: a.id } })}`) : ''}
    ${many ? kv('On', toggle(s.want(`on:${a.id}`, a.enabled !== false), 'account-on', { label: `${name}, on`, data: { id: a.id } })) : ''}
    ${computer?.copyOnLoop ? kv(away, h`<b>Yes</b>`) : computer?.canCopy || a.canCopyToLoop ? kv(away, lk('Copy it to Loop', 'copy-account', { data: { id: a.id } })) : ''}
    ${a.cloudRouted ? kv('Runs on Loop', lk('Bring it back here', 'bring-back', { data: { id: a.id } })) : ''}
    ${otherComputers(s, a)}
    ${onlyHere(s, a)}
    ${alsoThere(s, a)}
    ${kv('Last used', h`<b>${use ? `${when(use.at)}, by ${use.agentName}` : 'Not in the last 30 days'}</b>`)}
    ${again || (many && !a.lent) ? h`<div class="KV">${again ? lk(again, 'signin', { data: { id: a.id } }) : ''}${many && !a.lent ? lk('Remove this account', 'remove-account', { kind: 'rd z', data: { id: a.id } }) : ''}</div>` : ''}
  </div>`;
}

/** An account on a computer of yours: can the agents on your other computers use it? */
function otherComputers(s, a) {
  if (a.lent || !(a.computerAccount || (a.transport === 'stdio' && s.ov.localConnectLinked))) return '';
  if (a.computerAccount?.shared === false) return kv('Your other computers', h`<a class="lk" href="#agents/computers">Cannot use it</a>`);
  return kv('Your other computers', segment([['remote_auto', 'Allow'], ['ask_approval', 'Ask me'], ['local_only', 'No']], s.want(`far:${a.id}`, a.remoteAccess || 'remote_auto'), 'far', { label: 'Your other computers', data: { id: a.id } }), { cls: 'apn-far' });
}

/** Where the package of a program is: [value, name, an example]. */
const PACKS = [['npm', 'npm', '@acme/notes'], ['pypi', 'Python', 'acme-notes'], ['docker', 'Docker', 'acme/notes']];

/** A program that only this computer can run: with the name of its package, your other computers can run it, too. */
function onlyHere(s, a) {
  if (a.transport !== 'stdio' || a.portable !== false || !s.ov.localConnectLinked) return '';
  if (s.pack?.id !== a.id) return kv('Only this computer can run it', lk('Let others run it', 'pack', { data: { id: a.id } }));
  const guess = /node_modules\/((?:@[^/\s]+\/)?[^/\s]+)/.exec([a.command, ...(a.args || [])].join(' '))?.[1] || '';
  return h`<div class="apn-hd apn-pk" data-key="pack">
    ${kv('It comes from', segment(PACKS, s.pack.from, 'pack-from', { label: 'It comes from' }))}
    ${field({ label: 'Its name there', value: guess, placeholder: PACKS.find(([from]) => from === s.pack.from)[2], mono: true, max: 240, data: { pack: 'name' } })}
    ${field({ label: 'Version', placeholder: '1.2.3', mono: true, max: 120, data: { pack: 'version' } })}
    <div class="BS"><button type="button" class="B sm" data-act="pack-save" data-id="${a.id}">Save</button><button type="button" class="B g sm" data-act="pack" data-id="${a.id}">Cancel</button></div>
  </div>`;
}

/** A program that each computer can run: the next one of yours that is on and does not have it. */
function alsoThere(s, a) {
  const there = setupOf(s, a) && computersOf(s.ov).find((c) => c.online && !s.app.accounts.some((one) => one.computerAccount?.deviceId === c.id));
  return there ? kv(`${there.name} can run it, too`, lk('Run it there', 'run-there', { data: { id: a.id, to: there.id } })) : '';
}
export const setupOf = (s, a) => (a.computerAccount && (s.ov.toolSetups || []).find((one) => one.id === a.toolSetupId && one.portable && one.installSpec)) || null;

const agentOf = (id, ov) => (ov.agentKeys || []).find((k) => k.id === id);

/** An account with a rule of its own for who may use it. */
function onlyWho({ mode, holder }, ov) {
  if (mode === 'bot_dedicated') return `Only ${agentOf(String(holder || '').replace(/^agent:/, ''), ov)?.name || 'one agent'}`;
  if (mode === 'person_own') return 'You and your agents';
  if (mode === 'unknown') return 'Nobody'; // a rule that this Loop cannot read
  return 'You say yes each time';
}

/** The account of another person (a sign-in link): only the agents that you choose can use it. */
function friendAgents(s, a) {
  const all = agentsOf(s.ov).filter((agent) => isGeneral(agent.profile) || a.profiles?.includes(agent.profile));
  const uses = (agent) => s.want(`friend:${a.id}:${agent.id}`, agent.accountChoice?.[a.serviceKey] === a.id);
  const mine = all.filter(uses);
  return h`${kv('Who can use it', h`<button type="button" class="apn-ed" data-act="friend" data-id="${a.id}" aria-expanded="${String(s.friend === a.id)}"><b>${mine.length ? names(mine.map((agent) => agent.name)) : 'No agent yet'}</b>${icon('down')}</button>`)}
    ${s.friend === a.id ? h`<div class="apn-fr">${all.map((agent) => check({ on: uses(agent), act: 'friend-agent', data: { id: a.id, agent: agent.id }, lead: face(agent), title: agent.name }))}${all.length ? '' : h`<p class="Q apn-q">Add an agent first.</p>`}</div>` : ''}`;
}

/** One line with a check box. */
const check = ({ on, act, data, lead = '', title, end = '' }) => h`<button type="button" class="R sm apn-ck" role="checkbox" aria-checked="${String(on)}" data-act="${act}" data-id="${data.id}"${data.agent ? h` data-agent="${data.agent}"` : ''}><i class="CK" aria-hidden="true"></i>${lead}<span class="T li"><b>${title}</b></span>${end}</button>`;

/* ---------- who can use it, before it acts, what it can do ---------- */

const MANY_PROFILES = 7; // more than this: a field to find one

const hasApp = (app) => (profile) => app.accounts.some((a) => a.profiles?.includes(profile.id));

/** The profiles that have an app, in words: "General", "General and Sales", "General and 3 profiles". */
export function whoText(app, ov, has = hasApp(app)) {
  const mine = profilesOf(ov).filter(has);
  return mine.length > 1 ? `General and ${mine.length} profiles` : mine.length ? `General and ${mine[0].name}` : 'General';
}

function whoView(s) {
  const { app, ov } = s;
  const has = (p) => s.want(`in:${p.id}`, hasApp(app)(p));
  const users = usersOf(app, ov, s.sets);
  return h`<div class="V" data-key="who"><s>Who can use it</s><button type="button" class="apn-v" data-act="who" aria-expanded="${String(s.who)}">${s.who ? '' : faces(users)}<span>${whoText(app, ov, has)}</span>${icon('down')}</button>${s.who ? whoList(s, has, users) : ''}</div>`;
}

/** The list of profiles alone: a row of another page opens it. */
export const whoOnly = (s) => whoList(s, (p) => s.want(`in:${p.id}`, hasApp(s.app)(p)), usersOf(s.app, s.ov, s.sets));

function whoList(s, has, users) {
  const { app, ov } = s;
  const all = profilesOf(ov);
  const find = s.find.trim().toLowerCase();
  const found = all.filter((p) => String(p.name).toLowerCase().includes(find));
  return h`<div class="apn-who">
    ${all.length > MANY_PROFILES ? h`<label class="IN apn-find">${icon('search')}<input type="search" data-find value="${s.find}" placeholder="Find a profile" aria-label="Find a profile" autocomplete="off"></label>` : ''}
    ${find ? '' : h`<div class="R sm apn-ck" data-key="in:all"><i class="CK on" aria-hidden="true"></i><span class="T li"><b>General</b></span><span class="E q">Always</span></div>`}
    ${found.map((p) => {
    const on = has(p);
    const n = (ov.agentKeys || []).filter((agent) => agent.profile === p.id).length;
    return h`<div data-key="in:${p.id}">${check({ on, act: 'profile', data: { id: p.id }, title: p.name, end: note(n ? plural(n, 'agent') : 'No agents') })}${on && app.accounts.length > 1 ? h`<div class="apn-ac" role="group" aria-label="The accounts that ${p.name} has">${app.accounts.map((a) => h`<button type="button" class="CH" aria-pressed="${String(s.want(`in:${p.id}:${a.id}`, Boolean(a.profiles?.includes(p.id))))}" data-act="profile-account" data-id="${a.id}" data-profile="${p.id}">${accountName(a)}</button>`)}</div>` : ''}</div>`;
  })}
    ${all.length && !found.length ? h`<p class="Q apn-q">No profile has this name.</p>` : ''}
    <p class="Q apn-q" data-key="say">${users.length ? `${names(users.map((agent) => agent.name), 3)} can use it now.` : 'No agent can use it now.'} An agent in General uses every app. An agent in a profile uses only the apps of its profile.</p>
    ${find || !users.length ? '' : hideView(s, users)}
  </div>`;
}

/** Some agents have the app themselves, too. Loop can hide it from them, so that they do not see it two times. */
function hideView(s, users) {
  const hidden = users.filter((agent) => hides(s, agent));
  return h`<button type="button" class="lk m apn-own" data-act="hide" data-key="hide" aria-expanded="${String(Boolean(s.hide))}">${hidden.length ? `Hidden from ${names(hidden.map((agent) => agent.name), 3)}` : 'Hide it from an agent that has its own'}</button>${s.hide ? h`<div data-key="hide-list">${users.map((agent) => check({ on: hides(s, agent), act: 'hide-from', data: { id: agent.id }, lead: face(agent), title: agent.name }))}</div>` : ''}`;
}
const hides = (s, agent) => s.want(`hide:${agent.id}`, s.app.accounts.some((a) => agent.mounts?.[a.id] === 'yield'));

function ruleView(s) {
  const { app, ov } = s;
  const own = s.hub ? 0 : ownRules(toolsOf(app), ov.policies).length;
  return h`<div class="V" data-key="rule"><s>Before it acts</s><div>${segment(MODES, s.want('mode', appRule(app, ov.policies)), 'mode', { label: 'Before it acts' })}</div>${own ? lk(own === 1 ? 'One tool has its own rule' : `${own} tools have their own rule`, 'tools', { kind: 'm apn-own' }) : ''}${agentRules(app, ov).filter((r) => !s.want(`rule:${r.key}`, false)).map((r) => agentRule(r, app))}</div>`;
}

/** "Codex: send an email", what it may do, and the way to remove that. */
const agentRule = ({ key, agent, account, tool, mode }, app) => h`<div class="apn-ar" data-key="rule:${key}"><span>${agent.name}: ${toolWords(tool, { app: app.name }).base}${app.count > 1 ? ` (${accountName(account)})` : ''}</span><em>${modeWord(mode)}</em><button type="button" class="J close" data-act="agent-rule" data-rule="${key}" aria-label="Remove this rule of ${agent.name}"></button></div>`;

function canDoView(s) {
  const tools = toolsOf(s.app);
  return h`<div class="V" data-key="can"><s>What it can do</s>${tools.length ? h`<button type="button" class="apn-v" data-act="tools"><span>${tools.filter((t) => t.on).length} of ${plural(tools.length, 'tool')}</span>${icon('chev')}</button>` : h`<div>Nothing yet</div>`}</div>`;
}
