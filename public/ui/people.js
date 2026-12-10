// People: who uses your apps, and who lends you theirs (rows of Settings); and the page that invites a person
// (#settings/people/invite, then #settings/people/invite/<id> while Loop waits for that person).
import { signInAgain } from './add.js';
import { profilesOf } from './facts.js';
import { acts, attrs, btn, busy, confirmIn, day, h, icon, kv, list, lk, logo, names, need, note, paint, personFace, plural, PRIVATE, row, secLink, segment, sheet, tile, when } from './kit.js';
import { infinity, setInfinity } from './loader.js';
import { proper } from './names.js';
import { foot, opened, plainUrl, say } from './settings-parts.js';
import { frame } from './shell.js';
import { niceName } from './skills-text.js';

/** A name as it stands in a sentence: the first word of a long one. */
const shortName = (name) => (name.length > 16 ? name.split(' ')[0] : name);
const isApp = (item) => item.kind === 'connection';

// The links of the invites made on this page: Loop gives a link one time only.
const links = new Map(); // invite id → { url, name }

/* ---------- what a person gets: the apps, each with whose account, and the skills ---------- */

const FIRST_APPS = 6;
const FIRST_SKILLS = 1;

/**
 * The list to choose from, for a new invite and for a person who is here.
 *   given(kind, id) → what this one is now: '' (not given), 'own' (their account), 'mine' (they use yours), 'kept' (theirs for good)
 *   change([{ kind, ref, name, mode }]) → gives these, or takes them back (mode '')
 */
function createPicker(ui, { given, change, draw }) {
  let options = null; // { connections, skills } that can be given
  let overview = null;
  let problem = '';
  let more = new Set(); // 'connection', 'skill': the whole list is open
  let without = ''; // what a profile has that cannot be given with it

  async function load() {
    problem = '';
    const usedAt = (id) => Math.max(0, ...(overview?.home?.uses || []).filter((u) => u.connectionId === id).map((u) => Date.parse(u.at) || 0));
    const first = (kind) => (a, b) => Boolean(given(kind, b.id)) - Boolean(given(kind, a.id)) || (kind === 'connection' ? usedAt(b.id) - usedAt(a.id) : 0);
    const named = ({ connections, skills }) => ({ connections: connections.map((c) => ({ ...c, name: proper(c.name) })), skills: skills.map((k) => ({ ...k, name: niceName(k.name) })) });
    const take = (next) => {
      options = { connections: [...next.connections].sort(first('connection')), skills: [...next.skills].sort(first('skill')) };
      draw();
    };
    try {
      await Promise.all([
        ui.load('/api/overview', (next) => { overview = next; }).catch(() => {}),
        ui.load('/api/people/options', (next) => { if (!options) options = named(next); else take(named(next)); }),
      ]);
      take(options);
    } catch (err) { problem = err.message; draw(); }
  }

  const modeOf = (option) => (option.own === false ? 'mine' : 'own'); // a skill is always their own
  const optionOf = (kind, id) => (kind === 'skill' ? options.skills : options.connections).find((o) => o.id === id);
  const pictureOf = (option) => overview?.mcps?.find((m) => m.id === option.id) || {};

  const line = (kind, option) => {
    const mode = given(kind, option.id);
    const fixed = mode === 'kept';
    const end = !mode || kind === 'skill' ? ''
      : fixed ? note('Their own')
        : option.own && option.mine ? segment([['own', 'Their account'], ['mine', 'Lend mine']], mode, 'pick-whose', { label: `Whose account of ${option.name}`, data: { id: option.id } })
          : note(mode === 'mine' ? 'Lend mine' : 'Their account');
    return h`<div class="R sm set-pk" data-key="${kind}:${option.id}"><button type="button" class="hit" role="checkbox" data-act="pick" data-kind="${kind}" data-id="${option.id}" aria-label="${option.name}"${attrs({ 'aria-checked': String(Boolean(mode)), 'aria-disabled': fixed ? 'true' : null })}></button><i class="CK ${mode ? 'on' : ''}" aria-hidden="true"></i>${kind === 'skill' ? icon('file') : logo({ name: option.name, logo: pictureOf(option).logo }, 'ti')}<div class="T li"><b>${option.name}</b></div>${end}</div>`;
  };
  const lines = (kind, all, word) => {
    const max = kind === 'skill' ? FIRST_SKILLS : FIRST_APPS;
    const shown = more.has(kind) || all.length <= max + 1 ? all : all.filter((o, i) => i < max || given(kind, o.id));
    return h`${shown.map((o) => line(kind, o))}${shown.length < all.length ? h`<button type="button" class="R sm set-more" data-act="pick-more" data-kind="${kind}" data-key="more:${kind}">${icon('more')}<span class="T li"><b>${plural(all.length - shown.length, `more ${word}`)}</b></span></button>` : ''}`;
  };
  const profiles = () => profilesOf(overview).filter((p) => [...options.connections, ...options.skills].some((o) => o.projects?.includes(p.id)));

  return {
    load,
    ready: () => Boolean(options),
    reset: () => { options = null; more = new Set(); without = ''; },
    /** The list. `who` is the name of the person, or '' while nobody typed it. */
    html: (who, { head = true } = {}) => {
      if (problem) return h`<p class="Q set-pl-q">${problem} ${lk('Try again', 'pick-load')}</p>`;
      if (!options) return h`<div class="R sm"><i class="SK sk-i"></i><div class="T"><div class="SK sk-1"></div></div></div>`;
      const { connections, skills } = options;
      const same = profiles();
      return h`
        ${head || same.length ? h`<div class="K set-k"><span>${head ? `Apps that ${who || 'they'} can use` : ''}</span>${same.length ? h`<label class="lk set-same"><select data-change="pick-profile" aria-label="The same as a profile"><option value="">The same as a profile</option>${same.map((p) => h`<option value="${p.id}">${p.name || p.id}</option>`)}</select></label>` : ''}</div>` : ''}
        ${without ? h`<p class="Q set-pl-q" role="status">${without}</p>` : ''}
        ${connections.length ? lines('connection', connections, 'app') : h`<p class="Q set-pl-q">You have no app to give yet.</p>`}
        ${skills.length ? h`<div class="K set-k2">Skills that ${who ? `${who} gets` : 'they get'}</div>${lines('skill', skills, 'skill')}` : ''}`;
    },
    acts: {
      'pick-load': load,
      pick: (hit) => {
        const { kind, id } = hit.dataset;
        const option = optionOf(kind, id);
        change([{ kind, ref: id, name: option.name, mode: given(kind, id) ? '' : modeOf(option) }]);
      },
      'pick-whose': (hit) => {
        const { id, value } = hit.dataset;
        if (given('connection', id) !== value) change([{ kind: 'connection', ref: id, name: optionOf('connection', id).name, mode: value }]);
      },
      'pick-more': (hit) => {
        const before = hit.previousElementSibling;
        more.add(hit.dataset.kind);
        draw();
        before?.nextElementSibling?.querySelector('.hit')?.focus({ preventScroll: true });
      },
    },
    changes: {
      'pick-profile': (select) => {
        const id = select.value;
        const name = select.selectedOptions[0].textContent;
        select.value = '';
        const inIt = (o) => o.projects?.includes(id);
        // An account of yours is lent only with a click on its own switch.
        const lent = [...new Set(options.connections.filter((c) => inIt(c) && !c.own && !given('connection', c.id)).map((c) => c.name))];
        without = lent.length ? `${names(lent, 3)} ${lent.length === 1 ? 'is' : 'are'} in ${name} too, but it works only with your account. Choose it yourself.` : '';
        if (lent.length > 1) without = without.replace('it works', 'they work').replace('Choose it', 'Choose them');
        const take = (kind, list) => list.filter((o) => inIt(o) && o.own !== false && !given(kind, o.id)).map((o) => ({ kind, ref: o.id, name: o.name, mode: 'own' }));
        change([...take('connection', options.connections), ...take('skill', options.skills)]);
      },
    },
  };
}

/* ---------- the rows of Settings ---------- */

export function peopleRows(app) {
  const { ui } = app;
  const all = () => app.get('people') || {};
  const person = (id) => all().people?.find((p) => p.id === id);
  const giver = (id) => all().from?.find((f) => f.id === id);
  const invite = (id) => all().invites?.find((i) => i.id === id);
  const openId = () => (app.open?.name.startsWith('people/') ? app.open.name.slice('people/'.length) : '');

  let choosing = false; // the list of apps is open in the row of a person
  let lastUse = ''; // when that person last used an account of yours
  const close = () => { choosing = false; lastUse = ''; picker.reset(); };

  const live = (item) => item.state !== 'gone' && item.state !== 'no';
  // A thing that a person took, with an account of their own, is theirs: only an offer and a lent account can be taken back.
  const kept = (item) => item.state !== 'offer' && item.mode !== 'mine';
  const itemOf = (p, kind, ref) => p?.items.find((i) => i.kind === kind && i.ref === ref && live(i));
  const picker = createPicker(ui, {
    draw: () => app.draw(),
    given: (kind, ref) => { const item = itemOf(person(openId()), kind, ref); return !item ? '' : kept(item) ? 'kept' : item.mode === 'mine' ? 'mine' : 'own'; },
    change: (wanted) => give(openId(), wanted),
  });

  let line = Promise.resolve(); // one change after the other
  function give(id, wanted) {
    const was = person(id);
    if (!was || !wanted.length) return;
    // The list shows the new state at once.
    const items = was.items.filter((i) => !wanted.some((w) => w.kind === i.kind && w.ref === i.ref && !kept(i)));
    const added = wanted.filter((w) => w.mode).map((w) => ({ id: '', kind: w.kind, ref: w.ref, name: w.name, mode: w.kind === 'connection' ? w.mode : undefined, state: 'offer' }));
    app.set('people', { ...all(), people: all().people.map((p) => (p.id === id ? { ...p, items: [...items, ...added] } : p)) });
    app.draw();
    const base = `/api/people/${encodeURIComponent(id)}/items`;
    line = line.then(async () => {
      for (const w of wanted) {
        const item = itemOf(was, w.kind, w.ref);
        if (item?.id && !kept(item)) await ui.send('DELETE', `${base}/${encodeURIComponent(item.id)}`);
      }
      const next = wanted.filter((w) => w.mode).map(({ kind, ref, mode }) => ({ kind, ref, ...(kind === 'connection' ? { mode } : {}) }));
      if (next.length) await ui.send('POST', base, { items: next });
    }).catch((err) => { ui.toast(err.message, { kind: 'err' }); picker.load(); }).then(() => app.read('people'));
  }

  const logos = (items) => {
    const mcps = app.get('overview')?.mcps || [];
    const shown = items.slice(0, 6);
    return h`<span class="fx set-logos">${shown.map((i) => logo({ name: i.name, logo: mcps.find((m) => m.id === (i.connId || i.ref))?.logo }, 'ti'))}${items.length > shown.length ? h`<span class="E q">${items.length - shown.length} more</span>` : ''}</span>`;
  };
  const listOf = (items) => names(items.map((i) => i.name), 3);

  /* ---------- a person who uses your apps ---------- */

  const usesText = (p) => {
    const apps = p.items.filter((i) => isApp(i) && live(i) && i.state !== 'offer').length;
    const skills = p.items.filter((i) => !isApp(i) && live(i) && i.state !== 'offer').length;
    return apps ? `Uses ${apps} of your apps` : skills ? `Uses ${skills} of your skills` : p.items.some((i) => i.state === 'offer') ? 'Did not say yes yet' : 'Uses nothing now';
  };
  function personPanel(p) {
    const who = shortName(p.name);
    const apps = p.items.filter((i) => isApp(i) && live(i));
    const mine = apps.filter((i) => i.mode === 'mine').length;
    const offers = p.items.filter((i) => i.state === 'offer');
    const signIns = p.items.filter((i) => i.state === 'signin');
    const nos = p.items.filter((i) => i.state === 'no');
    return opened(h`
      <div class="KV nb"><s>Apps that ${who} can use</s>${choosing ? '' : logos(apps)}${all().canAdd === false ? '' : lk(choosing ? 'Done' : 'Change', 'person-choose')}</div>
      ${choosing ? h`<div class="set-choose">${picker.html(who, { head: false })}</div>` : ''}
      ${apps.length && !choosing ? kv('Whose accounts', all().canAdd === false ? h`<b>${whose(who, apps.length, mine)}</b>` : h`<button type="button" class="lk set-pick" data-act="person-choose">${whose(who, apps.length, mine)}${icon('down')}</button>`) : ''}
      ${offers.length ? kv(`${who} must say yes to`, h`<b class="w">${listOf(offers)}</b>`) : ''}
      ${signIns.length ? kv(`${who} must sign in to`, h`<b class="w">${listOf(signIns)}</b>`) : ''}
      ${nos.length ? kv(`${who} said no to`, h`<b>${listOf(nos)}</b>`) : ''}
      ${lastUse ? kv('The last use', h`<b>${when(lastUse)}</b>`) : ''}
      ${foot('', lk(`Remove ${who}`, 'person-remove', { kind: 'rd z' }))}`);
  }
  const whose = (who, apps, mine) => (!mine ? `${who} uses their own` : mine === apps ? `${who} uses yours` : 'Some are yours');

  /* ---------- an invite: it waits for the person, or its link ended ---------- */

  function invitePanel(i) {
    const apps = i.items.filter(isApp);
    const skills = i.items.filter((x) => !isApp(x));
    return opened(h`
      ${apps.length ? kv(`Apps that ${shortName(i.name)} can use`, logos(apps), { first: true }) : ''}
      ${skills.length ? kv(`Skills that ${shortName(i.name)} gets`, h`<b>${listOf(skills)}</b>`, { first: !apps.length }) : ''}
      ${kv(i.ended ? 'The link ended on' : 'The link ends on', h`<b>${day(i.expiresAt)}</b>`, { first: !i.items.length })}
      ${foot(links.has(i.id) && !i.ended ? lk('Copy the link again', 'invite-copy', { kind: 'm' }) : lk('New link', 'invite-new', { kind: i.ended ? '' : 'm' }), lk(i.ended ? 'Remove it' : 'Cancel the invite', 'invite-cancel', { kind: 'rd z' }))}`);
  }

  /* ---------- a person who lends you an app ---------- */

  const givesText = (f) => {
    const offers = f.items.filter((i) => i.state === 'offer');
    const lent = f.items.filter((i) => i.state === 'mine');
    const rest = f.items.filter((i) => live(i) && i.state !== 'offer' && i.state !== 'mine');
    if (offers.length) return h`<span class="w">Wants to ${offers.every((i) => i.mode === 'mine') ? 'lend' : 'give'} you ${listOf(offers)}</span>`;
    if (f.ended) return `Stopped lending you ${listOf(f.ended)}`;
    if (lent.length) return `Lends you ${listOf(lent)}`;
    return rest.length ? `Gave you ${listOf(rest)}` : 'Gives you nothing now';
  };
  const offerText = (i) => (i.problem ? i.problem
    : isApp(i) && i.mode !== 'mine' ? `You sign in${i.host ? ` at ${i.host}` : ''} with your own account.` : 'Your agents can use it when you say yes.');
  const SIGN_IN = { signin: 'Sign in', key: 'Type the key', open: 'Open it' };
  function giverPanel(f) {
    const offers = f.items.filter((i) => i.state === 'offer');
    const lent = f.items.filter((i) => i.state === 'mine');
    const rest = f.items.filter((i) => live(i) && i.state !== 'offer' && i.state !== 'mine');
    const news = [
      ...offers.map((i) => [`offer:${i.id}`, { icon: isApp(i) ? 'gift' : 'file', title: `${f.owner} wants to ${i.mode === 'mine' ? 'lend' : 'give'} you ${i.name}`, text: offerText(i), end: h`${btn(i.problem ? 'Try again' : 'Yes', { act: 'giver-yes', size: 'sm', data: { id: i.id } })}${btn('No', { act: 'giver-no', kind: 'g', size: 'sm', data: { id: i.id } })}` }]),
      ...(f.ended || []).map((e) => [`ended:${e.id}`, { icon: 'ban', title: `${f.owner} stopped lending you ${e.name}`, text: 'Your agents cannot use it now.', end: h`${btn('Use my own', { href: `#add?q=${encodeURIComponent(e.name)}`, size: 'sm' })}${btn('OK', { act: 'giver-ended', kind: 'g', size: 'sm', data: { id: e.id } })}` }]),
    ];
    return opened(h`
      ${news.map(([key, line], n) => h`<div class="KV set-tall ${n ? '' : 'nb'}" data-key="${key}">${say(line)}</div>`)}
      ${lent.length ? kv(`Apps that ${shortName(f.owner)} lends you`, logos(lent), { first: !news.length }) : ''}
      ${rest.map((i, n) => h`<div class="KV ${news.length || lent.length || n ? '' : 'nb'}" data-key="gave:${i.id}"><s>${i.name}</s>${i.state === 'signin' ? lk(SIGN_IN[i.step] || 'Sign in', 'giver-sign', { data: { id: i.id } }) : h`<b>${isApp(i) ? 'With your account' : 'A skill'}</b>`}</div>`)}
      ${f.over ? '' : foot('', lk(`Leave ${shortName(f.owner)}`, 'giver-leave', { kind: 'rd z' }), { first: !news.length && !f.items.some(live) })}`);
  }

  /* ---------- the rows ---------- */

  const face = (name) => personFace({ name }, 'set-f');
  const part = (id) => {
    const p = person(id); const f = giver(id); const i = invite(id);
    if (!p && !f && !i) return null;
    const title = p?.name || f?.owner || i.name;
    return {
      name: `people/${id}`,
      row: () => ({ lead: face(title), title, sub: p ? usesText(p) : f ? givesText(f) : i.ended ? h`<span class="n">The link ended</span>` : h`<i class="D w"></i> Loop waits for ${shortName(title)}`, strong: true }),
      panel: () => (p ? personPanel(p) : f ? giverPanel(f) : invitePanel(i)),
      closed: close,
      opened: async () => {
        if (!p?.items.some((x) => x.mode === 'mine' && x.state === 'mine')) return;
        const seen = await ui.api(`/api/activity?agent=${encodeURIComponent(`person_${id}`)}&limit=1`).catch(() => null);
        lastUse = seen?.entries?.[0]?.at || '';
        if (lastUse && openId() === id) app.draw();
      },
    };
  };
  const nobody = () => ({
    name: 'people/nobody',
    row: () => ({ lead: tile('plus'), title: 'Invite a person', sub: 'They use the apps that you choose.', strong: true, href: '#settings/people/invite', value: all().canAdd ? '' : 'With Loop Connect' }),
  });

  const change = async (hit, method, url, body) => {
    let answer = null;
    await app.busy(hit, async () => { try { answer = await ui.send(method, url, body) || {}; } catch (err) { ui.toast(err.message, { kind: 'err' }); } });
    await app.read('people');
    return answer;
  };

  return {
    names: () => {
      if (!all().available) return [];
      const ids = [...(all().people || []), ...(all().from || []), ...(all().invites || [])].map((x) => `people/${x.id}`);
      return ids.length ? ids : ['people/nobody'];
    },
    head: () => {
      const count = (all().people?.length || 0) + (all().from?.length || 0) + (all().invites?.length || 0);
      return count ? { note: count, action: secLink('Invite', '#settings/people/invite') } : {};
    },
    row: (name) => (name === 'people/nobody' ? nobody() : name.startsWith('people/') ? part(name.slice('people/'.length)) : null),
    changes: picker.changes,
    acts: {
      ...picker.acts,
      'person-choose': () => {
        choosing = !choosing;
        app.draw();
        if (choosing) picker.load();
        else picker.reset();
        app.panel()?.querySelector('[data-act="person-choose"]')?.focus({ preventScroll: true });
      },
      'person-remove': async (hit) => {
        const p = person(openId());
        const who = shortName(p.name);
        const lent = p.items.filter((i) => isApp(i) && i.mode === 'mine' && live(i));
        const text = `Remove ${who}? ${lent.length ? `${who} loses ${listOf(lent)}. ` : ''}What ${who} uses with their own accounts stays with ${who}.`;
        if (!await confirmIn(app.panel(), { text, yes: 'Remove', no: 'Cancel' })) return;
        if (await change(hit, 'DELETE', `/api/people/${encodeURIComponent(p.id)}`)) ui.toast(`${p.name} is removed`);
      },
      'invite-copy': () => ui.copy(links.get(openId()).url),
      'invite-new': async (hit) => {
        const id = openId();
        const made = await change(hit, 'POST', `/api/people/invites/${encodeURIComponent(id)}/link`, {});
        if (!made?.url) return;
        links.set(id, { url: made.url, name: made.invite.name });
        ui.go(`#settings/people/invite/${encodeURIComponent(id)}`);
      },
      'invite-cancel': async (hit) => {
        const i = invite(openId());
        if (!i.ended && !await confirmIn(app.panel(), { text: `Cancel the invite of ${shortName(i.name)}? The link ends.`, yes: 'Cancel it', no: 'Keep it' })) return;
        if (await change(hit, 'DELETE', `/api/people/invites/${encodeURIComponent(i.id)}`)) { links.delete(i.id); ui.toast(i.ended ? `${i.name} is removed` : 'The invite ended'); }
      },
      'giver-yes': async (hit) => {
        const f = giver(openId());
        const done = await change(hit, 'POST', `/api/people/from/${encodeURIComponent(f.id)}/items/${encodeURIComponent(hit.dataset.id)}`, {});
        if (done?.item && done.item.state !== 'signin') ui.toast(`Your agents can use ${done.item.name}`);
      },
      'giver-no': (hit) => change(hit, 'DELETE', `/api/people/from/${encodeURIComponent(openId())}/items/${encodeURIComponent(hit.dataset.id)}`),
      'giver-ended': (hit) => change(hit, 'DELETE', `/api/approvals/needs/${encodeURIComponent(hit.dataset.id)}`),
      'giver-sign': (hit) => {
        const item = giver(openId()).items.find((i) => i.id === hit.dataset.id);
        if (item.step === 'key' || item.step === 'open') ui.go(`#home?app=${encodeURIComponent(item.connId)}`);
        else signInAgain(ui, app.get('overview')?.mcps?.find((m) => m.id === (item.signInConnId || item.connId)) || { id: item.signInConnId || item.connId, name: item.name });
      },
      'giver-leave': async (hit) => {
        const f = giver(openId());
        const lent = f.items.filter((i) => i.state === 'mine');
        const text = `Leave ${f.owner}? ${lent.length ? `Your agents lose ${listOf(lent)}. ` : ''}Your own accounts stay.`;
        if (!await confirmIn(app.panel(), { text, yes: 'Leave', no: 'Cancel' })) return;
        await change(hit, 'DELETE', `/api/people/from/${encodeURIComponent(f.id)}`);
      },
    },
  };
}

/* ---------- the page that invites a person ---------- */

const PERSON = `data:image/svg+xml,${encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#0C1424" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>')}`;
const canText = () => /Mac|iPhone|iPad|Android/i.test(navigator.userAgent);

let called = ''; // the name of the person, from another page
/** Opens the page, with this name in its field. */
export function startInvite(ui, name) {
  called = name.slice(0, 60);
  ui.go('#settings/people/invite');
}

export async function invitePage(root, ui, route) {
  let id = route.path[2] || ''; // the invite that Loop waits for
  let name = links.get(id)?.name || called;
  called = '';
  let bad = ''; // what is wrong with the name
  let problem = null; // why Loop made no link: { title, text, end }
  let joined = null; // the person, when they came in
  let over = ''; // why its link does not work: 'ended' (nobody used it in time) or 'gone' (the invite is canceled)
  const picks = { connection: new Map(), skill: new Map() };

  ui.back('Settings', '#settings');
  ui.title('Invite a person');
  let data = null; // the answer of /api/people
  await ui.load('/api/people', (next) => { data = next; });
  if (!data.available) { ui.go('#settings'); return null; }
  const local = Boolean(data.local); // the Loop of one computer: its link is a list of apps that another Loop can add

  const picker = createPicker(ui, {
    draw: () => { if (!id) draw(); },
    given: (kind, ref) => picks[kind].get(ref) || '',
    change: (wanted) => {
      for (const w of wanted) if (w.mode) picks[w.kind].set(w.ref, w.mode); else picks[w.kind].delete(w.ref);
      problem = null;
      draw();
    },
  });

  /* ---------- drawing ---------- */

  const who = () => shortName(name.trim().replace(/\s+/g, ' '));
  const chooseView = () => {
    if (!data.canAdd) return sheet({ title: 'Invite a person', body: need({ lead: tile('zap', 'wb'), title: 'You can invite people with Loop Connect', sub: 'Each one gets a Loop of their own, with the apps that you choose.', end: btn('See the plans', { href: '#settings/plan', size: 'sm' }) }) });
    return sheet({
      title: 'Invite a person',
      body: h`<form class="X" data-form="invite" novalidate>
        <div class="XH set-who"><input name="person" type="text" value="${name}" maxlength="60" placeholder="The name of the person" aria-label="The name of the person" autocomplete="off" autocapitalize="words" spellcheck="false" data-1p-ignore data-lpignore="true" data-focus data-input="person"${attrs({ 'aria-invalid': bad ? 'true' : null })}>${bad ? h`<p class="er" role="alert">${bad}</p>` : ''}</div>
        <div class="PL set-pl">${picker.html(who())}</div>
        ${problem ? h`<div class="set-pl-n">${need({ bad: true, lead: tile('alert', 'nb'), title: problem.title, sub: problem.text, end: problem.end })}</div>` : ''}
        <div class="PF"><span>${who() || 'They'} cannot see your secrets or notes.</span>${btn('Make a link', { type: 'submit', kind: 'z' })}</div></form>
        ${local ? '' : h`<div class="set-l14">${list(row({ lead: tile('link'), title: `Do your agents need an account of ${who() || 'another person'}?`, sub: `${who() || 'This person'} signs in one time. Then your agents can use it.`, href: '#add', chev: true, wrap: true }))}</div>`}`,
    });
  };

  const inviteOf = () => data.invites?.find((i) => i.id === id);
  const endsIn = () => {
    const left = Math.ceil((Date.parse(inviteOf()?.expiresAt) - Date.now()) / 86400000);
    return `Only one person can use it. It ends in ${plural(Number.isFinite(left) ? Math.max(1, left) : 7, 'day')}.`;
  };
  const linkBox = (url) => {
    const text = local ? `Here is a Loop link for you. Open it on a computer that has Loop: ${url}` : `I made a Loop for you. It is yours: ${url}`;
    return h`<div class="CM set-gap20"><span class="set-url">${plainUrl(url)}</span>${btn('Copy', { act: 'copy', size: 'sm', data: { text: url } })}</div>
      <div class="ct set-gap16">${canText() ? btn('Messages', { kind: 'o', href: `sms:?&body=${encodeURIComponent(text)}` }) : ''}${btn('Email', { kind: 'o', href: `mailto:?subject=${encodeURIComponent(local ? 'A Loop link for you' : 'I made a Loop for you')}&body=${encodeURIComponent(text)}` })}</div>
      <p class="Q c set-gap18">${local ? 'It opens on a computer that has Loop. It holds names and addresses, no keys.' : endsIn()}</p>`;
  };
  const linkView = () => {
    const url = links.get(id)?.url;
    const uses = (joined?.items || []).filter((i) => isApp(i) && i.state !== 'gone').map((i) => i.name);
    return sheet({
      title: joined ? `${who()} is in your Loop` : over ? 'The link ended' : url ? `Send this link to ${who() || 'the person'}` : `Loop waits for ${who()}`,
      body: h`<div class="P set-p0 ${PRIVATE}"><div class="set-in">
        <div class="set-il" data-keep>${infinity({ logo: PERSON, name: who(), label: 'Loop waits' })}</div>
        ${joined ? h`<p class="set-done">${uses.length ? `${who()} uses ${names(uses, 3)} now.` : `${who()} has a Loop now.`}</p><div class="ct set-gap16">${btn('Good', { href: `#settings/people/${encodeURIComponent(joined.id)}` })}</div>`
          : over === 'gone' ? h`<p class="set-done">Nobody can use it any more.</p><div class="ct set-gap16">${btn('Invite a person', { href: '#settings/people/invite' })}</div>`
            : over ? h`<p class="set-done">${who()} did not use it in time.</p><div class="ct set-gap16">${btn('New link', { act: 'invite-again' })}</div>`
              : url ? linkBox(url)
                : h`<p class="set-done">Loop shows a link one time. A new one ends the old one.</p><div class="ct set-gap16">${btn('New link', { act: 'invite-again' })}</div>`}
        </div>${!joined && !over && !local ? h`<div class="PF"><span class="fx">${url ? h`<i class="D w"></i>Loop waits for ${who()}` : ''}</span>${lk('Cancel the invite', 'invite-stop', { kind: 'rd z' })}</div>` : ''}</div>`,
    });
  };

  function draw() {
    if (!ui.isCurrent()) return;
    paint(root, id ? linkView() : chooseView());
    if (!id) return;
    setInfinity(root, joined ? 'done' : over ? 'error' : 'loading');
  }

  /* ---------- the link ---------- */

  /** Did the person come in, or did the invite end? */
  function look() {
    const invite = inviteOf();
    if (!id || local) return;
    joined = data.people?.find((p) => p.inviteId === id) || null;
    over = joined ? '' : !invite ? 'gone' : invite.ended ? 'ended' : '';
    name = invite?.name || joined?.name || name;
  }
  async function makeLink(form) {
    const typed = form.elements.person.value.trim().replace(/\s+/g, ' ');
    name = typed;
    bad = typed ? '' : 'Type a name.';
    const items = [
      ...[...picks.connection].map(([ref, mode]) => ({ kind: 'connection', ref, mode })),
      ...[...picks.skill.keys()].map((ref) => ({ kind: 'skill', ref })),
    ];
    problem = local && !items.length ? { title: 'Choose an app first', text: 'The link holds the apps that you choose.' } : null;
    if (bad || problem) {
      draw();
      if (bad) form.elements.person.focus();
      return;
    }
    await busy(form.querySelector('[type=submit]'), async () => {
      try {
        const made = await ui.send('POST', '/api/people/invites', { name: typed, ownerName: ui.auth.name || undefined, items });
        id = made.invite.id;
        links.set(id, { url: made.url, name: made.invite.name });
        if (!local) data = { ...data, invites: [...(data.invites || []), made.invite] };
        history.replaceState(null, '', `#settings/people/invite/${encodeURIComponent(id)}`);
        ui.title(`Send this link to ${who()}`);
      } catch (err) {
        if (err.status === 402) data = { ...data, canAdd: false };
        else if (/in the list already/.test(err.message)) bad = `${typed} is in your list already.`;
        else if (/You can invite \d+ people/.test(err.message)) problem = { title: `${err.message.match(/\d+/)[0]} people are in your Loop`, text: 'That is the most that Loop can have now.', end: btn('Show them', { href: '#settings/people', size: 'sm' }) };
        else { problem = { title: 'Loop made no link', text: err.message }; if (err.status === 409) picker.load(); }
      }
    });
    root.scrollTop = 0;
    draw();
    if (id) { window.scrollTo(0, 0); root.querySelector('.sh-h')?.focus({ preventScroll: true }); }
    else if (bad) root.querySelector('[data-focus]')?.focus();
  }

  acts(root, {
    ...picker.acts,
    copy: (hit) => ui.copy(hit.dataset.text),
    'invite-again': (hit) => busy(hit, async () => {
      try {
        const made = await ui.send('POST', `/api/people/invites/${encodeURIComponent(id)}/link`, {});
        links.set(id, { url: made.url, name: made.invite.name });
        data = { ...data, invites: data.invites.map((i) => (i.id === id ? made.invite : i)) };
        look();
      } catch (err) { ui.toast(err.message, { kind: 'err' }); }
      draw();
    }),
    'invite-stop': async (hit) => {
      if (!await confirmIn(root.querySelector('.P'), { text: 'Cancel the invite? The link ends.', yes: 'Cancel it', no: 'Keep it' })) return;
      await busy(hit, async () => {
        try {
          await ui.send('DELETE', `/api/people/invites/${encodeURIComponent(id)}`);
          links.delete(id);
          ui.go('#settings/people');
        } catch (err) { ui.toast(err.message, { kind: 'err' }); }
      });
    },
  });
  root.addEventListener('submit', (e) => { e.preventDefault(); makeLink(e.target); });
  root.addEventListener('input', (e) => {
    if (e.target.dataset.input !== 'person') return;
    name = e.target.value;
    bad = '';
    draw();
  });
  root.addEventListener('change', (e) => picker.changes[e.target.dataset.change]?.(e.target));

  look();
  draw();
  if (!id && data.canAdd) picker.load();

  return {
    async refresh(kinds) {
      if (!id && (kinds.has('apps') || kinds.has('skills'))) picker.load();
      if (!kinds.has('people') && !kinds.has('all')) return;
      data = await ui.fresh('/api/people').catch(() => data);
      if (!ui.isCurrent()) return;
      look();
      draw();
    },
    busy: () => !id && Boolean(name || picks.connection.size || picks.skill.size),
    shown() {
      frame({ nav: 'add', back: { label: 'Settings', href: '#settings' }, close: '#settings' }); // the + of the menu closes this page
      root.querySelector('[data-focus]')?.focus({ preventScroll: true });
    },
  };
}
