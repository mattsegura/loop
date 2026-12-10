// Secrets that stay in 1Password (#vault/add/1password): the person checks the ones that agents can use. Loop asks
// 1Password when this page opens, and when an agent needs a secret (lib/one-password.mjs).
import { acts, askField, btn, busy, choices, command, confirmIn, empty, h, lk, logo, note, paint, plural, sheet, toggle } from './kit.js';
import { infinity, startInfinity } from './loader.js';
import { withPin } from './pin.js';
import { saveWho } from './vault-who.js';
import { logoFor, siteOf } from './vault-words.js';

const SOURCE = '/api/vault/sources/1password';
const PICTURE = '/catalog-logos/1password.svg';
const HERE = /Mac/i.test(navigator.platform) ? 'This Mac' : 'this computer';
export const onePasswordLogo = (cls = '') => logo({ name: '1Password', logo: PICTURE }, cls);

const KIND = { login: 'Login', api_key: 'Key', payment: 'Card', note: 'Note' };
const FEW = 5; // of the ones that agents cannot see
const MANY = 8; // more than these, and there is a field to find one

/** onePasswordView(root, ui, { facts, changed }) → { draw, busy, leave }, as addView() of ui/vault-add.js. */
export function onePasswordView(root, ui, { facts, changed }) {
  const v = { state: '', items: [], vaults: [], vault: null, on: true, q: '', all: false, choose: false };
  let dead = false;

  /* ----- how it looks ----- */

  function itemRow(item) {
    const src = logoFor(item.title, facts().overview, [siteOf(item.site).replace(/^www\./, '').split('/')[0]]) || PICTURE;
    return h`<button type="button" class="R sm" role="checkbox" aria-checked="${String(Boolean(item.key))}" data-act="pick" data-id="${item.id}" data-key="${item.id}"><i class="CK" aria-hidden="true"></i>${logo({ name: item.title, logo: src }, 'ti')}<span class="T li"><b>${item.title}</b></span>${note(item.gone ? 'Not in 1Password any more' : KIND[item.type], item.gone ? 'w' : 'q')}</button>`;
  }
  function rows() {
    const q = v.q.trim().toLowerCase();
    const hits = v.items.filter((i) => !q || `${i.title} ${siteOf(i.site)}`.toLowerCase().includes(q));
    const mine = hits.filter((i) => i.key);
    const rest = hits.filter((i) => !i.key);
    const some = q || v.all || rest.length <= FEW + 1 ? rest : rest.slice(0, FEW);
    if (!hits.length) return h`<p class="Q vt-none vt-pad">${v.items.length ? `Nothing in ${v.vault.name} has that name.` : `There is nothing in ${v.vault.name}.`}</p>`;
    return h`${mine.length ? h`<div class="K" data-key="k1">Your agents can use these</div>${mine.map(itemRow)}` : ''}
      ${rest.length ? h`<div class="K" data-key="k2">${mine.length || q ? 'They cannot see these' : 'Your agents cannot see these. Check the ones that they can use.'}</div>${some.map(itemRow)}` : ''}
      ${some.length < rest.length ? h`<button type="button" class="R sm" data-act="all" data-key="all"><i class="J more vt-more" aria-hidden="true"></i><span class="T li"><b class="vt-q">${rest.length - some.length} more</b></span></button>` : ''}`;
  }
  function ready() {
    const n = v.items.filter((i) => i.key).length;
    return h`${v.items.length > MANY ? h`<div data-key="field">${askField({ placeholder: 'Find one in 1Password', value: v.q })}</div>` : ''}
      <div class="P vt-cap ${v.on ? '' : 'vt-dim'}" data-key="card"><div class="PH">${onePasswordLogo('mb')}<div class="T wr"><b>1Password</b><s>${v.on ? 'Loop reads a secret when an agent needs it, and keeps no copy' : 'It is off. Your agents cannot use these now.'}</s></div>${toggle(v.on, 'on', { label: 'Your agents can use 1Password' })}</div>
        <div class="PG one"><div class="PL">${rows()}</div></div>
        ${v.choose ? h`<div class="vt-pad" data-key="vaults"><div class="vt-rows">${choices(v.vaults.map((one) => [one.id, one.name]), v.vault.id, 'vault')}</div></div>` : ''}
        <div class="PF" data-key="foot"><span>From the 1Password vault ${v.vault.name}, on ${HERE}</span><span class="BS z vt-links">${v.vaults.length > 1 ? lk('Choose another vault', 'choose', { kind: 'm' }) : ''}${n ? lk('Disconnect', 'disconnect', { kind: 'rd' }) : ''}</span></div></div>`;
  }

  const step = (n, title, body = '') => h`<div class="ag-step"><i class="F p" aria-hidden="true">${n}</i><b>${title}</b>${body ? h`<div>${body}</div>` : ''}</div>`;
  const again = btn('Try again', { act: 'again' });
  /** Loop cannot reach it yet: what the person does, in 1Password. */
  function setup(needsProgram) {
    return h`<div class="P vt-cap"><div class="PH">${onePasswordLogo('mb')}<div class="T wr"><b>Let Loop ask 1Password</b><s>You do this one time, on ${HERE}.</s></div></div>
      <div class="ag-steps">${step(1, 'Open 1Password, then Settings, then Developer')}${step(2, 'Turn on “Integrate with 1Password CLI”')}${needsProgram ? step(3, 'Put its small program on your computer', command('brew install 1password-cli')) : ''}</div>
      <div class="PF"><span>1Password asks you before Loop reads anything.</span><span class="z">${btn('Try again', { act: 'again', size: 'sm' })}</span></div></div>`;
  }
  const says = (title, text, action = again) => h`<div class="H">${onePasswordLogo('hg')}<b>${title}</b><p>${text}</p>${action}</div>`;
  function problem() {
    switch (v.state) {
      case 'no_program': return setup(true);
      case 'no_account': return setup(false);
      case 'locked': return says('1Password is locked', 'Open it, then try again.');
      case 'no_vault': return says('1Password is empty', 'Loop found no vault that it can read.');
      case 'elsewhere': return says('1Password is on your computer', 'Loop can ask it only there. Open Loop on that computer.', btn('Back to the Vault', { kind: 'o', href: '#vault' }));
      default: return says('1Password did not answer', 'Make sure that it is open, then try again.');
    }
  }
  const waits = () => h`<div class="P vt-cap"><div class="ag-loader">${infinity({ logo: PICTURE, name: '1Password', size: 'md' })}</div><div class="vt-to vt-ask1"><b>1Password can ask you now</b><p>Say yes in its window. Loop reads only the names.</p></div></div>`;

  function draw() {
    if (dead) return;
    paint(root, sheet({ title: 'From 1Password', body: v.state === 'ready' ? ready() : v.state === 'asks' ? waits() : problem() }));
    if (v.state === 'asks') startInfinity(root);
  }

  /* ----- what it does ----- */

  async function ask(body = {}) {
    v.state = 'asks';
    draw();
    try {
      const got = await ui.send('POST', SOURCE, body);
      Object.assign(v, { state: 'ready', items: got.items, vaults: got.vaults, vault: got.vault, on: got.on });
    } catch (err) {
      v.state = /^1password_(\w+)$/.exec(err?.data?.code || '')?.[1] || 'failed';
    }
    if (!dead) { root.replaceChildren(); draw(); }
  }
  const SAYS = { locked: '1Password is locked. Open it, then try again.', empty: 'There is no password or key in that one.', gone: 'It is not in 1Password any more.' };
  const fail = (err) => ui.toast(SAYS[/^1password_(\w+)$/.exec(err?.data?.code || '')?.[1]] || err?.message || 'Loop could not save this.', { kind: 'err' });
  const card = () => root.querySelector('.P');

  const off = [acts(root, {
    again: () => ask(),
    all: () => { v.all = true; draw(); },
    choose: () => { v.choose = !v.choose; draw(); },
    vault: (hit) => { v.choose = false; v.all = false; v.q = ''; if (hit.dataset.value !== v.vault.id) ask({ vault: hit.dataset.value }); else draw(); },
    'ask-clear': () => find(''),
    on: async (hit) => {
      v.on = !v.on;
      draw();
      try { await busy(hit, () => ui.send('PATCH', SOURCE, { on: v.on })); } catch (err) { v.on = !v.on; fail(err); }
      draw();
    },
    pick: async (hit) => {
      const item = v.items.find((i) => i.id === hit.dataset.id);
      try {
        await busy(hit, async () => {
          if (item.key) {
            const done = await withPin(card(), ui, (pin) => ui.send('POST', `${SOURCE}/items`, { key: item.key, on: false, ...(pin ? { password: pin } : {}) }), { text: 'Type your PIN to take it from your agents' });
            if (!done) return;
            item.key = '';
            if (item.gone || item.vault !== v.vault.id) v.items = v.items.filter((i) => i !== item);
          } else {
            const { secret } = await ui.send('POST', `${SOURCE}/items`, { item: item.id, on: true });
            item.key = secret.key;
            await saveWho(ui, card(), [secret], new Set((facts().overview?.agentKeys || []).map((a) => a.id)));
          }
        });
      } catch (err) { fail(err); }
      if (!dead) draw();
      changed();
    },
    disconnect: async (hit) => {
      const n = v.items.filter((i) => i.key).length;
      if (!(await confirmIn(card(), { text: `Disconnect 1Password? Your agents cannot use ${n === 1 ? 'its secret' : `its ${plural(n, 'secret')}`} any more.`, yes: 'Disconnect', no: 'Cancel' }))) return;
      try {
        if (!(await busy(hit, () => withPin(card(), ui, (pin) => ui.send('DELETE', SOURCE, pin ? { password: pin } : {}), { text: 'Type your PIN to disconnect it' })))) return;
        await changed();
        ui.go('#vault');
        ui.toast('1Password is not connected any more', { app: { name: '1Password', logo: PICTURE } });
      } catch (err) { fail(err); }
    },
  })];
  function find(text) {
    v.q = text;
    draw();
    const input = root.querySelector('[data-ask]');
    if (input && input.value !== text) input.value = text;
  }
  const onInput = (e) => { if (e.target.matches('[data-ask]')) find(e.target.value); };
  const onKey = (e) => { if (e.key === 'Escape' && v.q && e.target.matches('[data-ask]')) { e.preventDefault(); find(''); } };
  root.addEventListener('input', onInput);
  root.addEventListener('keydown', onKey);
  off.push(() => { root.removeEventListener('input', onInput); root.removeEventListener('keydown', onKey); });

  queueMicrotask(() => { if (!dead) ask(); });
  return {
    draw: () => { if (v.state === 'ready') draw(); },
    busy: () => v.state === 'asks' || Boolean(root.querySelector('[data-strip], [data-busy]')),
    leave() { dead = true; for (const stop of off) stop(); },
  };
}
