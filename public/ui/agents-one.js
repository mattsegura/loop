// One agent, open in place under its tile: what it did and what it can use. "More" has its name, its picture, its
// secrets and where it is signed in. The page (agents.js) gives `my`: what it loaded, and draw() and reload().
import { PRIVATE, TINTS, acts, attrs, btn, busy, checks, command, confirmIn, day, el, face, field, h, icon, kv, lk, logo, names, need, note, paint, plural, row, segment, tile, toggle, when } from './kit.js';
import { GENERAL, appName, canUse, computerOf, computersOf, isGeneral, memoryOn, profilesOf } from './facts.js';
import { group, say, toolWords } from './did.js';
import { kindOfProgram } from './agents-kinds.js';
import { withPin } from './pin.js';
import { remove } from './undo.js';

/** What a person says to an agent the first time. */
export const FIRST_WORDS = 'What can you do with Loop?';

/* ---------- words and parts that the other pages of agents use too ---------- */

export const memoryWords = (agent) => (!memoryOn(agent) ? 'Off' : agent.memoryAccess === 'read' || onlyReads(agent) ? 'Reads notes' : 'Reads and saves notes');
/** What to save for the Memory switch. */
export const memoryPatch = (agent, on) => (on
  ? { memoryOff: false, memoryAccess: agent.memoryAccess === 'read' ? 'read' : 'read_write', ...(agent.modules?.memory === false ? { modules: { ...agent.modules, memory: true } } : {}) }
  : { memoryOff: true });

/** A value that opens the list of all choices ([value, text]). A choice is a "change" event of [data-pick=<what>]. */
const pick = (what, label, all, now, { cls = '', words = null } = {}) => h`<label class="ag-pick ${cls}"><span>${words || all.find(([v]) => v === now)[1]}</span>${icon('down')}<select data-pick="${what}" aria-label="${label}">${all.map(([v, text]) => h`<option value="${v}"${attrs({ selected: v === now })}>${text}</option>`)}</select></label>`;

/** The name of a profile that opens the list of all profiles. */
export function profilePick(id, overview, { cls = '', say: words = null } = {}) {
  const now = isGeneral(id) ? GENERAL : id;
  const all = [[GENERAL, 'General'], ...profilesOf(overview).map((p) => [p.id, p.name])];
  if (!all.some(([v]) => v === now)) all.push([now, 'No profile']); // it was deleted
  return pick('profile', 'Profile', all, now, { cls, words: words?.(all.find(([v]) => v === now)[1], now) });
}

/* What an agent can do, apart from its profile: everything, only read, only notes, or a set that the owner made (its id). */
const NOTES = '!notes';
const SOME = '!some'; // it has lists of its own (from the old Loop), or it asked for single tools only (toolGrants)
const NOTES_ONLY = { connections: false, skills: false, vault: false };
const onlyNotes = (agent) => Object.keys(NOTES_ONLY).every((part) => agent.modules?.[part] === false);
const onlyReads = (agent) => agent.accessSet === 'read-only';
const listed = (agent) => Array.isArray(agent.allowedConnections) || Array.isArray(agent.allowedSkills) || agent.modules?.connections === false || agent.modules?.skills === false;
const canOf = (agent) => (onlyNotes(agent) ? NOTES : agent.toolGrants || listed(agent) ? SOME : agent.accessSet && agent.accessSet !== 'everything' ? agent.accessSet : '');
const canPatch = (agent, to) => ({
  ...(memoryOn(agent) ? {} : memoryPatch(agent, to === NOTES)), // off stays off, but not where it is all that it can do
  ...(agent.toolGrants ? { toolGrants: null } : {}),
  allowedConnections: null,
  allowedSkills: null,
  accessSet: to && to !== NOTES ? to : null,
  modules: to === NOTES ? NOTES_ONLY : null,
});

/** The name of a thing, which the person can type over. A new name is a "change" event of [name=name]. */
export const nameLine = (name, { first = false, max = 60 } = {}) => h`<label class="KV ag-name ${first ? 'nb' : ''}"><s>Name</s><input name="name" value="${name}" maxlength="${max}" autocomplete="off" spellcheck="false">${icon('edit')}</label>`;

const left = (at) => {
  const min = Math.ceil((Date.parse(at || '') - Date.now()) / 60000);
  return !(min > 0) ? 'a moment' : min < 60 ? plural(min, 'minute') : min < 2880 ? plural(Math.round(min / 60), 'hour') : plural(Math.round(min / 1440), 'day');
};
export const endsIn = (agent) => `Ends in ${left(agent.expiresAt)}`;

/** The agent that answers texts. It has a phone number in the text service, apart from its place in Loop. */
export const answersTexts = (agent) => agent?.kind === 'imessage';

/**
 * What POST /api/sms-agent/disconnect did: 'done' (the service let the phone number go), or 'local' (HTTP 200 with
 * `remoteRevoked: false`: Loop took the access of the agent away, and the phone number is still with the service).
 */
export const phoneResult = (got) => (got?.remoteRevoked === false ? 'local' : 'done');

/** It has no key and no sign-in, so it cannot use Loop. */
export const isOut = (agent) => !agent.hasToken && !agent.oauthClientId && !agent.now;

/** What a question of an agent is about: "It wants to send an email." */
export function wants(ask) {
  const tool = ask?.detail?.tool;
  return tool ? `It wants to ${toolWords(tool, { app: ask.detail.connection || '' }).base}.` : 'It has a question.';
}

const skeletonRow = h`<div class="R"><i class="SK sk-i"></i><div class="T"><div class="SK sk-1"></div><div class="SK sk-2"></div></div></div>`;

/** A picture file as a small square, for an agent. */
async function squareOf(file) {
  const image = await createImageBitmap(file).catch(() => null);
  if (!image) throw new Error('Loop cannot read that picture. Try a PNG or a JPEG.');
  const n = 192;
  const canvas = document.createElement('canvas');
  canvas.width = n;
  canvas.height = n;
  const g = canvas.getContext('2d');
  g.fillStyle = '#fff';
  g.fillRect(0, 0, n, n);
  const side = Math.min(image.width, image.height);
  g.drawImage(image, (image.width - side) / 2, (image.height - side) / 2, side, side, 0, 0, n, n);
  const webp = canvas.toDataURL('image/webp', 0.86);
  return webp.startsWith('data:image/webp') ? webp : canvas.toDataURL('image/jpeg', 0.86);
}

/* ---------- the panel of an agent ---------- */

/** agentPanel(my, id) → { el, draw(), refresh() } */
export function agentPanel(my, id) {
  const { ui } = my;
  const box = el(h`<div class="P ar ag-p"></div>`);
  const url = `/api/agents/${encodeURIComponent(id)}`;
  const didUrl = `/api/activity?agent=${encodeURIComponent(id)}&limit=60`;
  let did = null; // what it did, in groups
  let more = false;
  let vault = null; // the secrets of the Vault: names only
  let keys = null; // where it is signed in
  let open = ''; // what is open in More: 'tools', 'secrets' or 'key'
  let shown = null; // a key or a link, on screen one time: { text, hint }
  let texts = null; // the agent that answers texts: what it did today
  let noTexts = false; // this Loop has no text service (it said so): there is no phone number to let go
  let phone = null; // the phone number did not go: { local: Loop took the access away, text: what went wrong }
  let leaving = false;
  const agent = () => my.agents.find((a) => a.id === id);

  const loadDid = () => ui.load(didUrl, async ({ entries }) => {
    // It asked something: the answer of the person is in the list of all questions, and names no agent.
    const asked = entries.some((e) => /^approval\//.test(e.method)) ? (await ui.api('/api/activity?filter=approvals&limit=100').catch(() => null))?.entries || [] : [];
    const all = [...entries, ...asked.filter((e) => e.agentId !== id)].sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
    did = group(all).filter((g) => g.entry.agentId === id);
    draw();
  }).catch(() => { did ||= []; draw(); });
  const loadKeys = () => ui.fresh(`${url}/keys`).then((got) => { keys = got.keys || []; draw(); }, () => { keys ||= []; draw(); });
  const loadSets = () => ui.load('/api/access-sets', (got) => { my.sets = got.sets || []; my.draw(); }).catch(() => {});
  const loadMore = () => Promise.all([loadSets(), ui.load('/api/vault', (got) => { vault = got.secrets || []; draw(); }).catch(() => { vault ||= []; draw(); }), loadKeys()]);

  /* ----- E2 ----- */

  const secretsOf = (a) => vault.filter((s) => s.effectiveKind !== 'connection_auth' && (isGeneral(a.profile) || (s.profiles || []).includes(a.profile)));

  /** The name of the computer that it is on, where Loop knows it. */
  const placeOf = (a) => computersOf(my.overview).find((d) => d.id === computerOf(a))?.name || a.computer || '';

  function headOf(a) {
    const ask = (my.asks?.pending || []).find((p) => p.agentId === id);
    const stopped = (my.asks?.stoppedAgents || []).find((s) => s.agentId === id);
    const computer = placeOf(a);
    const since = day(a.createdAt);
    const maker = a.parentAgentId ? my.agents.find((p) => p.id === a.parentAgentId) : null;
    const place = maker ? `A helper of ${maker.name}${a.ephemeral ? `. ${endsIn(a)}` : ''}`
      : computer ? `Connects from ${computer}${since ? `, since ${since}` : ''}` : since ? `Since ${since}` : '';
    const on = toggle(a.enabled !== false, 'on', { label: `${a.name} can use Loop` });
    if (a.enabled === false) return { title: `${a.name} is off`, sub: 'It cannot use Loop.', end: btn('Turn it on', { act: 'on', size: 'sm' }) };
    if (stopped) return { title: `Loop stopped ${a.name}`, sub: 'It did the same thing 200 times in one minute.', end: h`${btn('Let it go on', { act: 'go-on', size: 'sm', data: { id: stopped.id } })}${on}` };
    if (ask) return { title: `${a.name} waits for you`, sub: wants(ask), end: h`${btn('Look', { href: `#approvals?id=${encodeURIComponent(ask.id)}`, size: 'sm' })}${on}` };
    return { title: a.name, sub: place, end: on };
  }

  function didOf(a) {
    if (did === null) return [skeletonRow, skeletonRow, skeletonRow, skeletonRow];
    if (isOut(a)) {
      return h`<div class="ag-idle"><b>${a.name} is ${a.lastSeenAt ? 'signed out' : 'not connected yet'}</b><p>Run one command where it is, or send a link.</p>${shown
        ? h`<div class="${PRIVATE}">${command(shown.text)}</div><p class="Q">${shown.hint}</p>`
        : h`<span class="BS">${btn('Copy a command', { act: 'link', size: 'sm', data: { get: 'command' } })}${btn('Copy a link', { act: 'link', kind: 'o', size: 'sm', data: { get: 'url' } })}</span>`}</div>`;
    }
    if (!a.lastSeenAt) return h`<div class="ag-idle"><b>${a.name} has not used Loop yet</b><p>Say: ${FIRST_WORDS}</p>${btn('Copy that', { act: 'first', size: 'sm' })}</div>`;
    if (!did.length) return h`<div class="ag-idle"><b>Nothing yet</b><p>What it does in Loop shows here.</p></div>`;
    return did.slice(0, 4).map(({ entry, count }) => {
      const said = say(entry, my.overview, { count });
      const at = when(entry.at);
      return row({
        lead: said.app ? logo({ name: appName(said.app), logo: said.app.logo }) : tile(said.icon || 'plug'),
        title: said.text,
        sub: said.where,
        end: note(said.tone ? said.end : at, said.tone || (at === 'Now' ? 'k' : 'q')),
        href: `#activity?agent=${encodeURIComponent(id)}`,
        strong: false,
        cls: entry.facts ? PRIVATE : '',
      });
    });
  }

  /** The single tools that it may use: [[the account, the names of its tools]]. */
  const toolsOf = (a) => Object.entries(a.toolGrants || {}).map(([conn, tools]) => [(my.overview.mcps || []).find((m) => m.id === conn), tools]).filter(([account]) => account);

  function appsOfIt(a) {
    if (a.toolGrants) {
      const all = toolsOf(a);
      const tools = all.reduce((n, [, its]) => n + its.length, 0);
      return tools ? `${plural(tools, 'tool')} of ${plural(new Set(all.map(([account]) => appName(account))).size, 'app')}` : 'None now';
    }
    const on = my.apps.filter((app) => app.on);
    const can = on.filter((app) => app.accounts.some((account) => account.enabled !== false && canUse({ ...a, enabled: true }, account, my.sets)));
    if (!can.length) return a.modules?.connections === false ? 'None' : 'None yet';
    return `${can.length === on.length ? `All ${on.length}` : `${can.length} of ${on.length}`}${onlyReads(a) ? ', only to read' : ''}`;
  }

  const mainOf = (a) => h`<div class="PG"><div class="PL"><div class="K">What it did</div>${didOf(a)}</div><div class="PR">
<div class="V"><s>Profile</s><div>${profilePick(a.profile, my.overview, { cls: 'wide' })}</div></div>
<div class="V"><s>Apps it can use</s><div>${a.toolGrants ? h`<button type="button" class="ag-go" data-act="tools">${appsOfIt(a)}${icon('chev')}</button>`
    : h`<a class="ag-go" href="#profiles/${encodeURIComponent(isGeneral(a.profile) ? GENERAL : a.profile)}">${appsOfIt(a)}${icon('chev')}</a>`}</div></div>
<div class="V"><s>Memory</s><div>${a.toolGrants ? 'Off' : h`${memoryWords(a)}${toggle(memoryOn(a), 'memory', { label: 'Memory' })}`}</div></div>${texts
    ? h`<div class="V"><s>Texts</s><div><a class="ag-go" href="#agents/text">${texts.linked ? `${Number(texts.usageToday) || 0} of ${Number(texts.dailyCap) || 40} today` : 'Not connected yet'}${icon('chev')}</a></div></div>` : ''}
</div></div>`;

  /* ----- E3 ----- */

  function picturesOf(a) {
    const own = a.pictureUrl ? a : null;
    const now = own ? 'own' : TINTS.includes(a.picture) ? a.picture : '';
    const plain = { name: a.name, kind: a.kind };
    const one = (value, label, look) => h`<button type="button" class="ag-pic" role="radio" aria-checked="${String(now === value)}" aria-label="${label}" data-act="picture" data-value="${value}">${face(look, '', { now: now === value })}</button>`;
    return h`<div class="FD"><s>Picture</s><div class="IN ag-pics"><span class="fx" role="radiogroup" aria-label="Picture">${one('', 'The usual picture', plain)}${TINTS.map((t) => one(t, `On ${t}`, { ...plain, picture: t }))}${own ? one('own', 'Your picture', own) : ''}</span><label class="lk m ag-up">Upload<input type="file" accept="image/png,image/jpeg,image/webp" class="sr-only"></label></div></div>`;
  }

  function secretRows(a) {
    if (!vault) return kv('Secrets it may use', h`<b class="Q">…</b>`);
    const all = secretsOf(a);
    const mine = new Set((a.secrets || []).filter((k) => all.some((s) => s.key === k)));
    if (!all.length) return kv('Secrets it may use', h`<b>None yet</b><a class="lk" href="#vault/add">Add one</a>`);
    const kinds = { login: 'Login', payment: 'Card', note: 'Note' };
    return h`<div class="KV ag-kv"><button type="button" class="hit" data-act="open" data-what="secrets" aria-expanded="${String(open === 'secrets')}" aria-label="Secrets it may use, ${mine.size} of ${all.length}"></button><s>Secrets it may use</s><b>${mine.size} of ${all.length}</b>${icon('chev')}</div>${open === 'secrets'
      ? h`<div class="ag-in">${checks(all.map((s) => [s.key, s.description || s.key, kinds[s.type] || 'Key']).sort((x, y) => x[1].localeCompare(y[1])), mine, 'secret')}</div>` : ''}`;
  }

  /** It has single tools only: which ones, and the way to all. */
  function toolRows(a) {
    const words = (tools, app) => names(tools.map((t) => toolWords(/^action:([^:]+)/.exec(t)?.[1] || t, { app }).base), 6).replace(/^./, (c) => c.toUpperCase());
    return h`<div class="KV ag-kv nb mt"><button type="button" class="hit" data-act="open" data-what="tools" aria-expanded="${String(open === 'tools')}" aria-label="It can use ${appsOfIt(a)}"></button><s>It can use</s><b>${appsOfIt(a)}</b>${icon('chev')}</div>${open === 'tools'
      ? h`<div class="ag-in">${toolsOf(a).map(([account, tools]) => row({ lead: logo({ name: appName(account), logo: account.logo }), title: [appName(account), account.accountLabel].filter(Boolean).join(' '), sub: words(tools, appName(account)), cls: 'sm st', wrap: true }))}<p class="mt">${lk('Let it use all', 'all')}</p></div>` : ''}`;
  }

  function canRow(a) {
    if (a.toolGrants) return toolRows(a);
    const now = canOf(a);
    const all = [['', 'Everything'], ['read-only', 'Only read'], [NOTES, 'Only notes'], ...(my.sets || []).filter((s) => s.kind === 'custom').map((s) => [s.id, s.name])];
    if (!all.some(([v]) => v === now)) all.push([now, 'Only some things']);
    return kv('It can', all.length > 3 ? pick('can', 'It can', all, now) : segment(all, now, 'can', { label: 'It can' }), { first: true, cls: 'mt' });
  }

  // An agent that only reads, or only keeps notes, has nothing to ask about.
  const RULES = [['', 'Allow'], ['ask', 'Ask me'], ['guard', 'Guard']];
  const ruleRows = (a) => (onlyReads(a) || onlyNotes(a) ? '' : h`${kv('Before it acts', segment(RULES, RULES.some(([v]) => v === a.approvalMode) ? a.approvalMode : '', 'rule', { label: 'Before it acts' }))}${a.toolGrants ? '' : kv('It can change your Loop', toggle(a.canManage, 'manage', { label: 'It can change your Loop' }))}`);

  const readsRow = (a) => (memoryOn(a) && a.memoryAccess === 'read' && !onlyReads(a) ? kv('It reads your notes, but it saves none', lk('Let it save', 'saves')) : '');

  // Apps that it has without Loop, too (Loop hides its own tools for them).
  const ownOf = (a) => Object.values(a.mounts || {}).filter((v) => v === 'yield').length;
  const ownRow = (a) => (ownOf(a) ? kv(`It uses its own tools for ${plural(ownOf(a), 'app')}`, lk('Use the ones of Loop', 'mounts')) : '');

  function signInRows(a) {
    const live = (keys || []).filter((k) => k.live !== false).sort((x, y) => y.current - x.current);
    return live.map((k) => {
      const place = computerOf(a) ? placeOf(a) : k.computer || '';
      if (k.where === 'key' && !place) {
        return h`<div class="KV ag-kv"><button type="button" class="hit" data-act="open" data-what="key" aria-expanded="${String(open === 'key')}" aria-label="It uses a key"></button><s>It uses a key</s><b class="mo ${PRIVATE}">${k.hint || ''}</b>${icon('chev')}</div>${open === 'key'
          ? h`<div class="ag-in">${shown ? h`<div class="${PRIVATE}">${command(shown.text)}</div><p class="Q mt">${shown.hint}</p>`
            : h`<p>A new key stops the old one.</p><span class="BS mt">${btn('Make a new key', { act: 'new-key', size: 'sm' })}${btn('Stop the key', { act: 'stop-key', kind: 'g', size: 'sm', data: { key: k.id } })}</span>`}</div>` : ''}`;
      }
      return kv(place ? `Signed in on ${place}` : 'Signed in', h`<b>${k.current && a.now ? 'Now' : day(k.createdAt)}</b>${lk('Sign out', 'sign-out', { data: { key: k.id, place: place && ` on ${place}` } })}`);
    });
  }

  const helperRows = () => my.agents.filter((a) => a.parentAgentId === id && a.ephemeral)
    .map((a) => kv(`${a.name}, a helper that it made`, h`<b>${endsIn(a)}</b>${lk('Keep it', 'keep', { data: { id: a.id } })}`));

  const moreOf = (a) => h`<div class="PG one"><div class="ag-more"><div class="GR c2 m1 ag-form">${field({ label: 'Name', name: 'name', value: a.name, max: 60 })}${picturesOf(a)}</div>${canRow(a)}${onlyNotes(a) ? '' : secretRows(a)}${ruleRows(a)}${readsRow(a)}${ownRow(a)}${signInRows(a)}${helperRows()}</div></div>`;
  const openMore = () => { if (!more) { more = true; draw(); loadMore(); } };

  /* ----- the whole ----- */

  function draw() {
    const a = agent();
    if (!a) return;
    const head = headOf(a);
    // The phone number of the agent that answers texts is still connected: the page says so until it is not.
    const phoneNote = phone ? need({
      lead: icon('alert'),
      title: phone.local ? 'Its phone number is still connected' : 'Loop could not disconnect its phone number',
      sub: phone.local ? `${a.name} cannot use Loop now. The text service did not let the number go. Try again.` : `${phone.text} ${a.name} is not disconnected.`,
      end: btn('Try again', { act: 'bye', size: 'sm', data: { again: '1' } }),
      bad: true,
    }) : '';
    paint(box, h`<div class="PH">${face(a, 'ag-f', { now: a.now })}<div class="T"><b>${head.title}</b>${head.sub ? h`<s>${head.sub}</s>` : ''}</div>${head.end}</div>${phoneNote}${more ? moreOf(a) : mainOf(a)}<div class="PF"><a class="lk m" href="#activity?agent=${encodeURIComponent(id)}">All it did</a>${lk(more ? 'Less' : 'More', 'more', { kind: 'm z' })}${lk('Disconnect', 'bye', { kind: 'rd' })}</div>`);
  }

  // Shows the change at once and saves it. Loop says no: it goes back, and the person reads why.
  async function save(patch, who = id) {
    my.saving.set(who, { ...my.saving.get(who), ...patch });
    my.draw();
    let done = null;
    try {
      done = await withPin(box, ui, (pin) => ui.send('PATCH', `/api/agents/${encodeURIComponent(who)}`, pin ? { ...patch, password: pin } : patch));
      if (done) await my.reload();
    } catch (err) {
      ui.toast(err.message, { kind: 'err' });
    }
    my.saving.delete(who);
    my.draw();
    return done;
  }
  const fail = (err) => ui.toast(err.message, { kind: 'err' });

  async function allow(to) {
    const a = agent();
    const was = Object.fromEntries(['accessSet', 'allowedConnections', 'allowedSkills', 'modules', 'toolGrants'].map((k) => [k, a[k] ?? null]));
    if (to !== canOf(a) && await save(canPatch(a, to)) && canOf(a) === SOME) ui.toast('Its own limits are gone', { undo: () => save(was) });
  }

  acts(box, {
    on: () => save({ enabled: agent().enabled === false }),
    'go-on': (hit) => busy(hit, () => ui.send('DELETE', `/api/approvals/needs/${encodeURIComponent(hit.dataset.id)}`)).then(() => ui.toast(`${agent().name} can go on`), fail),
    memory: () => { const a = agent(); save(memoryPatch(a, !memoryOn(a))); },
    more: () => { open = ''; shown = null; if (!more) openMore(); else { more = false; draw(); } },
    tools: () => { open = 'tools'; openMore(); },
    all: () => allow(''),
    first: () => ui.copy(FIRST_WORDS, `Copied. Say it to ${agent().name}.`),
    copy: (hit) => ui.copy(hit.dataset.text),
    link: (hit) => busy(hit, async () => {
      const made = await ui.send('POST', `${url}/link`, {});
      const isUrl = hit.dataset.get === 'url';
      shown = { text: isUrl ? made.url : made.command, hint: `${isUrl ? 'Open it' : 'Run it'} on the computer where ${agent().name} is. It works one time, for 24 hours.` };
      draw();
      ui.copy(shown.text);
    }).catch(fail),
    open: (hit) => { open = open === hit.dataset.what ? '' : hit.dataset.what; shown = null; draw(); },
    picture: (hit) => {
      const v = hit.dataset.value;
      const a = agent();
      if (v === 'own' || (v === '' && !a.picture) || v === a.picture) return;
      const old = a.pictureUrl;
      save({ picture: v || null, pictureUrl: null }).then((done) => { if (done && old) ui.toast('Your picture is gone', { undo: () => save({ picture: old }) }); });
    },
    secret: (hit) => {
      const a = agent();
      const key = hit.dataset.value;
      save({ secrets: (a.secrets || []).includes(key) ? a.secrets.filter((k) => k !== key) : [...(a.secrets || []), key] });
    },
    rule: (hit) => { if (hit.dataset.value !== (agent().approvalMode || '')) save({ approvalMode: hit.dataset.value || null }); },
    manage: () => save({ canManage: !agent().canManage }),
    saves: () => save({ memoryAccess: 'read_write' }),
    mounts: () => save({ mounts: null }),
    can: (hit) => allow(hit.dataset.value),
    keep: (hit) => save({ ephemeral: false }, hit.dataset.id),
    'sign-out': async (hit) => {
      const a = agent();
      if (!await confirmIn(box, { text: `Sign ${a.name} out${hit.dataset.place}? It must sign in again.`, yes: 'Sign out', no: 'Cancel' })) return;
      await busy(hit, () => ui.send('DELETE', `${url}/keys/${encodeURIComponent(hit.dataset.key)}`).then(() => ui.toast(`${a.name} is signed out`), fail).then(() => Promise.all([loadKeys(), my.reload()])));
    },
    'new-key': (hit) => busy(hit, async () => {
      const made = await ui.send('POST', `${url}/rotate`, {});
      shown = { text: made.token, hint: 'You see this key only now. The old one does not work any more.' };
      loadKeys();
    }).catch(fail),
    'stop-key': async (hit) => {
      const a = agent();
      if (!await confirmIn(box, { text: `Stop the key of ${a.name}? It cannot use Loop until it has a new one.`, yes: 'Stop the key', no: 'Cancel' })) return;
      await busy(hit, () => ui.send('DELETE', `${url}/keys/${encodeURIComponent(hit.dataset.key)}`).then(() => { open = ''; ui.toast('The key does not work any more'); }, fail).then(() => Promise.all([loadKeys(), my.reload()])));
    },
    bye: async (hit) => {
      const a = agent();
      if (leaving) return;
      // "Try again" is the same disconnect, which the person said yes to already.
      if (!hit.dataset.again && !await confirmIn(box, { text: `Disconnect ${a.name}? It loses all apps. Its notes and skills stay.`, yes: 'Disconnect', no: 'Cancel' })) return;
      leaving = true;
      try {
        // Its phone number, too. The kind of the agent says that it has one: the page does not wait for the status
        // of the text service, which can come late or not at all.
        if (answersTexts(a) && !noTexts) {
          let got = null;
          try {
            got = await busy(hit.isConnected ? hit : null, () => ui.send('POST', '/api/sms-agent/disconnect'));
          } catch (err) {
            phone = { local: false, text: err?.message || 'The text service did not answer.' };
            draw();
            ui.toast(`${a.name} is not disconnected. ${phone.text}`, { kind: 'err' });
            return;
          }
          if (phoneResult(got) === 'local') {
            // Loop took its access away, but the service keeps the phone number: the agent stays on the page, with
            // the way to try again, until the service says that the number is gone.
            phone = { local: true, text: '' };
            await my.reload().catch(() => {});
            draw();
            ui.toast(`${a.name} cannot use Loop now, but its phone number is still connected. Try again.`, { kind: 'err' });
            return;
          }
          phone = null;
        }
        await remove(ui, url, { text: `${a.name} is disconnected`, after: my.reload }).catch(fail);
      } finally {
        leaving = false;
      }
    },
  });
  box.addEventListener('change', async (e) => {
    const a = agent();
    const to = e.target;
    if (!a) return;
    if (to.matches('[data-pick=profile]')) {
      if (!await save({ profile: to.value })) to.value = isGeneral(a.profile) ? GENERAL : a.profile;
    } else if (to.matches('[data-pick=can]')) {
      allow(to.value);
    } else if (to.matches('[name=name]')) {
      const name = to.value.trim();
      if (name && name !== a.name) { if (!await save({ name })) to.value = a.name; } else to.value = a.name;
    } else if (to.matches('[type=file]') && to.files[0]) {
      try {
        const picture = await squareOf(to.files[0]);
        await save({ picture, pictureUrl: picture });
      } catch (err) { fail(err); }
      to.value = '';
    }
  });
  box.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.matches('[name=name]')) e.target.blur(); });

  draw();
  loadDid();
  if (answersTexts(agent())) ui.load('/api/sms-agent', (got) => { texts = got.enabled ? got.status || {} : null; noTexts = got.enabled === false; draw(); }).catch(() => {});
  return { el: box, draw, more: openMore, refresh: () => { loadDid(); if (more) loadKeys(); } };
}

/* ---------- a program that did not finish its sign-in ---------- */

export function programPanel(my, key) {
  const { ui } = my;
  const box = el(h`<div class="P ar ag-p"></div>`);
  const program = () => my.programs.find((p) => p.key === key);
  const draw = () => {
    const p = program();
    if (!p) return;
    const name = p.name || 'This agent';
    const [title, sub, go] = p.signIn ? [`${name} did not finish`, 'It asked to connect, and nobody said yes.', 'Try again']
      : p.lastSeenAt ? [`${name} has no name in Loop yet`, 'Connect it, and you see what it does.', 'Connect it']
        : [`${name} is not connected yet`, 'It knows Loop, but it did not sign in.', 'Connect it'];
    paint(box, h`<div class="PH">${face(p, 'ag-f')}<div class="T wr"><b>${title}</b><s>${sub}</s></div><span class="BS">${btn(go, { href: `#agents/add/${kindOfProgram(p)?.id || 'other'}`, size: 'sm' })}${key.startsWith('config:') ? '' : btn('Remove', { act: 'remove', kind: 'g', size: 'sm' })}</span></div>`);
  };
  acts(box, {
    remove: (hit) => busy(hit, async () => {
      const name = program()?.name || 'The agent';
      await ui.send('DELETE', `/api/clients/${encodeURIComponent(key)}`);
      ui.toast(`${name} is gone`);
      await my.reload();
    }).catch((err) => ui.toast(err.message, { kind: 'err' })),
  });
  draw();
  return { el: box, draw, refresh: () => {} };
}
