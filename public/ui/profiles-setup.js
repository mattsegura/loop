// What a profile from a link still needs (#profiles/<id>/setup): the sign-in or the key of each app, and an agent. Loop
// knows what is left (POST /api/profiles/import/preview { profileId }); this page asks again after each step.
import { acts, btn, busy, choices, closeOpen, empty, face, h, icon, logo, note, openRow, paint, row, sec, sheet, tile } from './kit.js';
import { accountState, agentsOf, appName, appOf, appsOf, GENERAL, knownLogo, profileName } from './facts.js';
import { safeSignInUrl } from './signin.js';
import { accountTag, count, picker, waitsFor, whyOut, withProfile } from './profiles-parts.js';

const CHECK = h`<span class="E k">${icon('check')}</span>`;

export async function setup(root, ui, route) {
  const id = route.sub;
  const path = `#profiles/${encodeURIComponent(id)}`;
  const addAgent = `#agents/add?profile=${encodeURIComponent(id)}`;
  let overview = null;
  let list = null; // what is left and what is ready
  const signIns = new Map(); // ref → the sign-in that the person does now

  const name = () => list.profile.name;
  const accountOf = (r) => overview.mcps.find((m) => m.id === r.connectionId);
  const nameOf = (r) => { const account = accountOf(r); return account ? appName(account) : r.name; };
  const logoOf = (r) => { const account = accountOf(r); return logo({ name: nameOf(r), logo: account ? account.logo : r.kind === 'hub' ? knownLogo(r.name) : '' }); };
  const myAgents = () => agentsOf(overview).filter((a) => a.profile === id);
  const tagOf = (account) => accountTag(account, overview) || 'Main';
  /** The accounts that this app of the profile can use. */
  const accountsOf = (r) => (appOf(appsOf(overview), r.connectionId)?.accounts || []).filter((a) => a.id === r.connectionId || (!a.lent && accountState(a).state === 'works'));

  /* ---------- the page ---------- */

  /** One thing that is left: its row. */
  function thing(r) {
    const app = nameOf(r);
    const about = accountOf(r)?.description || (r.via ? `With ${r.via}` : r.host || '');
    const data = { id: r.ref };
    const job = signIns.get(r.ref);
    if (job) {
      const bad = job.state === 'problem';
      return h`<div class="R st" data-key="${r.ref}">${logoOf(r)}<div class="T wr"><b>${bad ? `${app} is not signed in` : `Sign in to ${app}`}</b><s class="${bad ? 'w' : ''}">${bad ? job.problem : 'Say yes in the other window.'}</s></div><span class="BS">${btn(bad ? 'Try again' : 'Open it again', { act: 'again', kind: bad ? '' : 'o', size: 'sm', data })}${btn('Stop', { act: 'stop', kind: 'g', size: 'sm', data })}</span></div>`;
    }
    const [title, sub, end] = {
      connect: () => (r.action.type === 'sign_in'
        ? [`Sign in to ${app}`, about, btn('Sign in', { act: 'sign-in', size: 'sm', data })]
        : [`${app} does not work yet`, accountOf(r) ? accountState(accountOf(r)).text : about, btn('Open it', { href: `#home?app=${encodeURIComponent(r.connectionId)}`, size: 'sm' })]),
      key_needed: () => [`Add your ${app} key`, about, r.keyRef ? btn('Add key', { act: 'key', size: 'sm', data }) : btn('Add key', { href: `#home?app=${encodeURIComponent(r.connectionId)}`, size: 'sm' })],
      hub_connect: () => [`Sign in to ${app}`, about, btn('Sign in', { act: 'hub', size: 'sm', data })],
      needs_hub: () => [`Add ${r.via || app}`, r.via ? `${app} comes with it` : '', btn('Add it', { href: `#add?q=${encodeURIComponent(r.via || app)}`, size: 'sm' })],
    }[r.state]();
    return h`<div class="R st" data-key="${r.ref}">${r.state === 'needs_hub' && r.via ? logo({ name: r.via, logo: knownLogo(r.via) }) : logoOf(r)}<div class="T"><b>${title}</b>${sub ? h`<s>${sub}</s>` : ''}</div>${end}</div>`;
  }

  /** An app that is ready. Of one with two accounts, the person picks the one that the profile uses. */
  function readyRow(r) {
    const account = accountOf(r);
    if (accountsOf(r).length < 2) return row({ lead: logoOf(r), title: nameOf(r), sub: account ? accountTag(account, overview) : '', end: CHECK, cls: 'st' });
    return row({ lead: logoOf(r), title: nameOf(r), sub: tagOf(account), act: 'account', data: { id: r.ref, key: `ready:${r.ref}` }, expanded: false, end: h`${CHECK}${icon('down')}`, label: `Choose an account of ${nameOf(r)}` });
  }

  function page() {
    const left = waitsFor(list);
    const alone = !myAgents().length;
    const n = left.length + (alone ? 1 : 0);
    const of = (state) => list.connections.filter((r) => r.state === state);
    const ready = of('ready');
    const here = of('local_setup');
    const out = of('blocked');
    return sheet({
      title: n ? `${name()} needs ${count(n, 'thing')}` : `${name()} is ready`,
      sub: n ? `It is in your Loop now. ${n === 1 ? 'This makes' : 'These make'} it work.` : 'It is in your Loop now.',
      body: h`${n ? h`<div class="L" data-key="left">${left.map(thing)}${alone ? h`<div class="R st" data-key="agent">${tile('bot')}<div class="T"><b>${agentsOf(overview).length ? 'Choose' : 'Add'} an agent</b><s>${list.connections.length ? 'It gets the apps and the skills' : 'It gets the skills'}</s></div>${agentsOf(overview).length ? btn('Choose', { act: 'agents', size: 'sm' }) : btn('Add it', { href: addAgent, size: 'sm' })}</div>` : ''}</div>` : h`<div class="ct" data-key="open">${btn(`Open ${name()}`, { href: path, size: 'lg' })}</div>`}
        ${here.length ? h`${sec('On your computer')}<div class="L" data-key="here">${here.map((r) => h`<div class="R st" data-key="${r.ref}">${logoOf(r)}<div class="T"><b>${nameOf(r)}</b><s>Your agent can set it up. Copy this, and paste it in your agent.</s></div>${btn('Copy', { act: 'copy', kind: 'o', size: 'sm', data: { id: r.ref } })}</div>`)}</div>` : ''}
        ${ready.length ? h`${sec('Ready', { note: ready.length })}<div class="L" data-key="ready">${ready.map(readyRow)}</div>` : ''}
        ${out.length ? h`${sec('Loop left these out', { note: out.length })}<div class="L" data-key="out">${out.map((r) => h`<div class="R st" data-key="${r.ref}">${tile('alert', 'nb')}<div class="T wr"><b>${r.name}</b><s>${whyOut(r)}</s></div></div>`)}</div>` : ''}
        ${n ? h`<p class="Q c pf-later" data-key="later">You can do this later. <a class="lk m" href="${path}">The page of ${name()}</a> shows what is left.</p>` : ''}`,
    });
  }
  const agentsView = () => picker({
    q: null,
    word: ['agent', 'agents'],
    cls: 'is-agents',
    foot: 'An agent has one profile. A change saves at once.',
    items: agentsOf(overview).map((a) => ({ key: a.id, name: a.name, on: a.profile === id, lead: face(a), end: a.profile === id ? '' : note(`In ${profileName(a.profile, overview)}`) })),
    last: h`<a class="R sm" data-key="new" href="${addAgent}">${icon('plus', 'pf-more')}<span class="T li"><b class="pf-mut">Another agent</b></span></a>`,
  });
  const notHere = () => sheet({ size: 'card', title: '', body: empty({ icon: 'layers', title: 'This profile is not here', text: 'Somebody deleted it, or the link is old.', action: btn('Go to Agents', { href: '#agents' }) }) });

  function draw() {
    if (!ui.isCurrent()) return;
    if (!list) { paint(root, notHere()); return; }
    ui.title(name());
    paint(root, page());
  }

  /* ---------- what is left now ---------- */

  async function ask() {
    const [checklist, answer] = await Promise.all([
      ui.send('POST', '/api/profiles/import/preview', { profileId: id }).catch((err) => { if (err.status === 404) return null; throw err; }),
      ui.fresh('/api/overview'),
    ]);
    list = checklist;
    overview = answer;
    for (const r of list?.connections || []) if (r.state === 'ready') signIns.delete(r.ref);
  }
  let asking = null;
  const look = () => { asking ||= ask().then(draw, () => {}).finally(() => { asking = null; }); return asking; };

  await ask();
  draw();

  /* ---------- clicks ---------- */

  const rowOf = (hit) => list.connections.find((r) => r.ref === hit.dataset.id);
  /** Opens the page that the server gives (the key form, the sign-in of a hub) in a new tab. Call it in the click. */
  const inNewTab = (hit, get) => busy(hit, async () => {
    const tab = window.open('about:blank', '_blank');
    try {
      const url = await get();
      if (!url) { tab?.close(); await look(); return; }
      const to = new URL(url, location.href).origin === location.origin ? url : safeSignInUrl(url);
      if (tab) { tab.opener = null; tab.location.replace(to); } else location.assign(to);
    } catch (err) {
      tab?.close();
      ui.toast(err.message, { kind: 'err' });
    }
  });

  acts(root, {
    'sign-in': (hit) => {
      const r = rowOf(hit);
      const account = r.action.connectionId || r.connectionId;
      ui.signIn({
        id: account,
        name: nameOf(r),
        onState(job) {
          if (!ui.isCurrent()) return;
          if (job.state === 'key' || job.state === 'client') { ui.go(`#add/${encodeURIComponent(account)}`); return; }
          if (job.state === 'done' || (job.state === 'problem' && !job.problem)) signIns.delete(r.ref);
          else signIns.set(r.ref, job);
          draw();
          if (job.state === 'done') look();
        },
      });
    },
    again: (hit) => signIns.get(hit.dataset.id)?.again(),
    stop: (hit) => { const job = signIns.get(hit.dataset.id); signIns.delete(hit.dataset.id); job?.cancel(); draw(); },
    key: (hit) => inNewTab(hit, async () => (await ui.send('POST', '/api/profiles/import/key-form', { profileId: id, keyRef: rowOf(hit).keyRef })).formUrl),
    hub: (hit) => inNewTab(hit, async () => {
      const r = rowOf(hit);
      return (await ui.send('POST', `/api/mcps/${encodeURIComponent(r.action.parentId)}/hub/extract`, { app: r.action.app, name: r.name, authorize: true, profiles: [id] })).signInUrl;
    }),
    copy: (hit) => {
      const r = rowOf(hit);
      ui.copy(`Use Loop. Read the connect-tool Skill. Then help me set up ${r.program || r.name} on this computer for the "${id}" Profile. Do not run a command before you show it to me.`, 'Copied. Paste it in your agent.');
    },
    account: (hit) => {
      const r = rowOf(hit);
      openRow(hit, () => h`<div class="OP pf-op">${choices(accountsOf(r).map((a) => [a.id, tagOf(a)]), r.connectionId, 'take', { data: { id: r.ref } })}</div>`);
    },
    async take(hit) {
      const now = accountOf(rowOf(hit));
      const next = overview.mcps.find((m) => m.id === hit.dataset.value);
      const put = (account, on) => ui.send('PATCH', `/api/mcps/${encodeURIComponent(account.id)}`, { profiles: withProfile(account.profiles, id, on) });
      closeOpen(root.querySelector('.sh-b'), { focus: true });
      if (next.id === now.id) return;
      try {
        await put(next, true);
        await put(now, false);
      } catch (err) { ui.toast(err.message, { kind: 'err' }); }
      await look();
    },
    agents: (hit) => openRow(hit, () => agentsView()),
    async pick(hit) {
      const agent = agentsOf(overview).find((a) => a.id === hit.dataset.id);
      try {
        await ui.send('PATCH', `/api/agents/${encodeURIComponent(agent.id)}`, { profile: agent.profile === id ? GENERAL : id });
        closeOpen(root.querySelector('.sh-b'));
      } catch (err) { ui.toast(err.message, { kind: 'err' }); }
      await look();
    },
    'pick-done': () => closeOpen(root.querySelector('.sh-b')),
  });

  // The person comes back from the page of a sign-in or of a key.
  window.addEventListener('focus', look);
  ui.onLeave(() => {
    window.removeEventListener('focus', look);
    for (const job of signIns.values()) job.cancel();
  });
  return {
    refresh: (kinds) => (['apps', 'agents', 'profiles', 'all'].some((k) => kinds.has(k)) ? look() : undefined),
  };
}
