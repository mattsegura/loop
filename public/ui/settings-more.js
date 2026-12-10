// Settings, More: your data in a file, what was removed, the addresses that a developer needs, and help.
import { btn, confirmIn, field, h, icon, kv, lk, names, plural, PRIVATE, tile, when } from './kit.js';
import { withPin } from './pin.js';
import { opened, plainUrl, say, thisPlace } from './settings-parts.js';

/* ---------- your data ---------- */

const PARTS = [['connections', 'account'], ['skills', 'skill'], ['notes', 'note'], ['profiles', 'profile']]; // of a file
const countOf = (counts) => names(PARTS.map(([part, word]) => (counts[part] ? plural(counts[part], word) : '')), 4);

export function dataRow(app) {
  const { ui } = app;
  let file = null; // a file that the person picked: { name, backup }
  let move = null; // the Loop on this computer: { asks: 'password', bad } or { counts } or { done }
  let local = null; // what a Loop on this computer knows about the account it belongs to
  let said = null; // what the last step did: { icon, tone, title, text }
  const clear = () => { file = null; move = null; said = null; };
  const show = () => app.draw();
  // An account: this computer has a Loop of its own that nobody has taken into an account yet.
  const mine = () => ui.inAccount() && ui.auth.workspace === 'personal' && ui.auth.localAvailable === true;
  const canMove = () => mine() || Boolean(local?.linked);
  const here = thisPlace() === 'This phone' ? 'this computer' : thisPlace();

  const countText = (n) => names([
    n.httpConnections ? plural(n.httpConnections, 'app') : '', n.skills ? plural(n.skills, 'skill') : '',
    n.memory ? plural(n.memory, 'note') : '', n.vaultKeys ? plural(n.vaultKeys, 'secret') : '',
  ], 4);
  const total = (n) => Object.values(n || {}).reduce((sum, v) => sum + (Number(v) || 0), 0);

  const moveLine = () => {
    if (move?.asks) {
      return h`<div class="KV set-tall" data-key="move"><form class="set-fm ${PRIVATE}" data-form="data-move" novalidate>
        ${say({ icon: 'mac', title: `Move the Loop on ${here}?`, text: 'All that is in it goes to your account. It has a password of its own.' })}
        ${field({ label: `The password of the Loop on ${here}`, name: 'password', type: 'password', error: move.bad || '', data: { focus: true } })}
        <div class="BS">${btn('Move it', { type: 'submit', size: 'sm' })}${btn('Cancel', { act: 'data-cancel', kind: 'g', size: 'sm' })}</div></form></div>`;
    }
    if (move?.counts) {
      return h`<div class="KV set-tall" data-key="move">${total(move.counts)
        ? say({ icon: 'mac', title: `Move the Loop on ${here}?`, text: `${countText(move.counts)} go to your account.`, end: h`${btn('Move them', { act: 'data-move-go', size: 'sm' })}${btn('Cancel', { act: 'data-cancel', kind: 'g', size: 'sm' })}` })
        : say({ icon: 'check', tone: 'kb', title: 'Everything is in your account', text: `The Loop on ${here} is only a copy now.`, end: btn('Good', { act: 'data-cancel', kind: 'o', size: 'sm' }) })}</div>`;
    }
    return kv(`Move the Loop on ${here} to your account`, lk('Move it', 'data-move'));
  };

  return {
    name: 'data',
    row: () => ({ lead: tile('dl'), title: 'Your data' }),
    panel: () => opened(h`
      ${said ? h`<div class="KV nb set-tall" data-key="said">${say({ ...said, end: btn('Good', { act: 'data-cancel', kind: 'o', size: 'sm' }) })}</div>` : ''}
      ${kv('Everything in one file, without your secrets', lk('Download', 'data-download'), { first: !said })}
      ${file ? h`<div class="KV set-tall" data-key="file">${say({ icon: 'undo', tone: 'wb', title: 'Put this file back?', text: `It has ${file.has}. Loop adds what you do not have now. Nothing goes away.`, end: h`${btn('Put it back', { act: 'data-restore', size: 'sm' })}${btn('Cancel', { act: 'data-cancel', kind: 'g', size: 'sm' })}` })}</div>`
        : kv('Put it back from a file', lk('Choose a file', 'data-file'))}
      ${canMove() ? moveLine() : ''}
      <input type="file" accept="application/json,.json" data-change="data-file" hidden>`),
    opened: () => {
      if (app.get('people')?.local && !local) ui.api('/api/local/connect').then((got) => { local = got || {}; show(); }, () => { local = {}; });
    },
    closed: clear,
    acts: {
      'data-cancel': () => { clear(); show(); },
      'data-download': (hit) => app.busy(hit, async () => {
        try {
          const res = await ui.streamFetch('/api/export');
          if (!res.ok) throw new Error('Loop could not make the file. Try again.');
          const text = await res.text();
          const { leftOut = [] } = JSON.parse(text);
          const blob = new Blob([text], { type: 'application/json' });
          const kb = Math.max(1, Math.round(blob.size / 1024));
          const link = document.createElement('a');
          link.href = URL.createObjectURL(blob);
          link.download = `Loop ${new Date().toLocaleDateString('en-CA')}.json`;
          link.click();
          setTimeout(() => URL.revokeObjectURL(link.href), 10000);
          clear();
          said = { icon: 'check', tone: 'kb', title: 'Your data is ready', text: `One file, ${kb < 1000 ? `${kb} KB` : `${Math.round(kb / 1024)} MB`}. Your secrets are not in it.${leftOut.length ? ` Loop left out ${names(leftOut, 4)}: too large, or with a secret in it.` : ''}` };
          show();
        } catch (err) { ui.toast(err.message, { kind: 'err' }); }
      }),
      'data-file': () => app.panel()?.querySelector('input[type=file]').click(),
      'data-restore': (hit) => app.busy(hit, async () => {
        try {
          const { added, skipped, data } = await ui.send('POST', '/api/restore', { backup: file.backup });
          const here = skipped.filter((s) => s.reason === 'Already exists.').length + (data?.there || 0);
          const not = [...skipped.filter((s) => s.reason !== 'Already exists.'), ...(data?.skipped || [])];
          const back = { ...data, connections: added.length };
          const total = PARTS.reduce((sum, [part]) => sum + (back[part] || 0), 0);
          clear();
          said = {
            ...(not.length ? { icon: 'warnc', tone: 'wb' } : { icon: 'check', tone: 'kb' }),
            title: total ? `${countOf(back)} ${total === 1 ? 'is' : 'are'} back` : not.length ? 'Nothing came back' : 'You have all of it already',
            text: [
              total && here ? 'The rest was here already.' : '',
              not.length ? `Loop could not add ${not.length === 1 ? `${not[0].name}: ${not[0].reason}` : `${names(not.map((s) => s.name), 4)}.`}` : '',
              added.length ? `Sign in to the new ${added.length === 1 ? 'account' : 'accounts'} again.` : '',
            ].filter(Boolean).join(' '),
          };
        } catch (err) { ui.toast(err.message, { kind: 'err' }); }
        show();
      }),
      'data-move': (hit) => {
        clear();
        if (mine()) { move = { asks: 'password' }; show(); return; }
        app.busy(hit, async () => {
          try {
            const look = await ui.send('POST', '/api/local/connect/import-to-cloud', { dryRun: true });
            move = { counts: look.imported || {} };
          } catch (err) { ui.toast(err.message, { kind: 'err' }); }
          show();
        });
      },
      'data-move-go': (hit) => app.busy(hit, async () => {
        try {
          await ui.send('POST', '/api/local/connect/import-to-cloud', { dryRun: false });
          move = { counts: {} };
        } catch (err) { ui.toast(err.message, { kind: 'err' }); }
        show();
      }),
    },
    changes: {
      'data-file': async (input) => {
        const picked = input.files?.[0];
        input.value = '';
        if (!picked) return;
        clear();
        try {
          // The settings of the file do not count: what you have now stays as it is.
          const { settings, ...backup } = JSON.parse(await picked.text());
          const lists = { connections: Object.keys(backup.mcpServers || {}), ...backup };
          const has = countOf(Object.fromEntries(PARTS.map(([part]) => [part, lists[part]?.length])));
          if (!has) throw new Error('not ours');
          file = { has, backup };
        } catch { ui.toast('This file is not one that Loop made.', { kind: 'err' }); }
        show();
      },
    },
    forms: {
      'data-move': async (form) => {
        const password = form.elements.password.value;
        if (!password) { move = { asks: 'password', bad: 'Type the password.' }; show(); return; }
        try {
          await app.busy(form.querySelector('[type=submit]'), () => ui.send('POST', '/api/auth/claim-local', { password }));
          location.reload();
        } catch (err) { move = { asks: 'password', bad: err.message }; show(); }
      },
    },
  };
}

/* ---------- what was removed ---------- */

const KINDS = { note: ['note', 'Note'], skill: ['file', 'Skill'], secret: ['key', 'Secret'], profile: ['layers', 'Profile'], app: ['grid', 'App'], agent: ['bot', 'Agent'] };
const FIRST = 8; // more than these are behind a click

export function removedRow(app) {
  const { ui } = app;
  let all = false; // the whole list is open
  const things = () => app.get('removed')?.removed || [];
  const ago = (at) => when(at).replace('Now', 'just now').replace('Yesterday', 'yesterday');
  /** The list as it is now. The keyboard goes on where it was: at the thing in place `spot`. */
  const again = async (spot = 0) => {
    await app.read('removed');
    if (document.activeElement !== document.body) return;
    const links = app.panel()?.querySelectorAll('.set-rm .lk') || [];
    (links[Math.min(spot, links.length - 1)] || app.root.querySelector('.hit[data-row=data]'))?.focus({ preventScroll: true });
  };

  const thing = ({ id, kind, name, by, at }) => {
    const [picture, word] = KINDS[kind] || ['undo', 'Something'];
    return h`<div class="set-rm ${PRIVATE}" data-key="${id}"><div class="KV">${tile(picture)}<div class="T"><b>${name}</b><s>${word}, removed by ${by === 'You' ? 'you' : by} ${ago(at)}</s></div><button type="button" class="lk" data-act="bring-back" data-id="${id}" aria-label="Bring it back: ${name}">Bring it back</button></div></div>`;
  };

  return {
    name: 'removed',
    row: () => (things().length ? { lead: tile('trash'), title: 'Removed', value: plural(things().length, 'thing') } : null),
    panel: () => {
      const list = things();
      const shown = all ? list : list.slice(0, FIRST);
      return opened(h`${shown.map(thing)}
        ${shown.length < list.length ? h`<div class="KV" data-key="all">${lk(`Show all ${list.length}`, 'removed-all', { kind: 'm' })}</div>` : ''}
        ${kv('Loop keeps each one for 30 days.', lk(list.length === 1 ? 'Delete it now' : 'Delete them now', 'removed-clear', { kind: 'rd' }))}`);
    },
    closed: () => { all = false; },
    acts: {
      'removed-all': () => {
        all = true;
        app.draw();
        app.panel()?.querySelectorAll('.set-rm .lk')[FIRST]?.focus({ preventScroll: true });
      },
      'bring-back': async (hit) => {
        const { id } = hit.dataset;
        const spot = things().findIndex((t) => t.id === id);
        const restore = (pin) => app.busy(hit, () => ui.send('POST', `/api/removed/${encodeURIComponent(id)}/restore`, pin ? { password: pin } : undefined));
        try {
          // A secret on Guard comes back with the PIN only.
          const done = await withPin(hit.closest('.set-rm'), ui, restore, { text: 'Type your PIN to bring it back' });
          if (!done) { hit.focus({ preventScroll: true }); return; }
          ui.toast(done.value.say);
        } catch (err) { ui.toast(err.message, { kind: 'err' }); }
        again(spot);
      },
      'removed-clear': async function clear(hit) {
        const asked = new Set(things().map((t) => t.id));
        const [these, them] = asked.size === 1 ? ['this', 'it'] : [`these ${asked.size}`, 'them'];
        if (!await confirmIn(app.panel(), { text: `Delete ${these} for ever? You cannot get ${them} back.`, yes: `Delete ${them}`, no: `Keep ${them}` })) return;
        if (things().some((t) => !asked.has(t.id))) { clear(hit); return; } // a new one came: Loop asks again
        try {
          await app.busy(hit, () => ui.send('DELETE', '/api/removed'));
          ui.toast(asked.size === 1 ? 'It is gone for ever' : 'They are gone for ever');
        } catch (err) { ui.toast(err.message, { kind: 'err' }); }
        again();
      },
    },
  };
}

/* ---------- for developers ---------- */

export function developersRow(app) {
  const { ui } = app;
  let answer = null; // how long Loop took to answer: { ms } or { bad: true }
  const copyButton = (text, label) => h`<button type="button" class="J copy" data-act="copy" data-text="${text}" aria-label="${label}"></button>`;
  const endpoint = () => app.get('settings')?.endpoint || '';
  return {
    name: 'developers',
    row: () => (app.get('settings') ? { lead: tile('term'), title: 'For developers' } : null),
    panel: () => opened(h`<div class="${PRIVATE}">
      ${kv('The address of your Loop', h`<b class="mo">${plainUrl(endpoint())}</b>${copyButton(endpoint(), 'Copy the address')}`, { first: true })}
      ${kv('In a terminal', h`<b class="mo">loop status</b>${copyButton('loop status', 'Copy the command')}`)}
      ${kv(answer?.bad ? 'Loop does not work' : 'Loop works', h`<b class="${answer?.bad ? 'n' : ''}">${!answer ? 'Loop asks it' : answer.bad ? 'It does not answer' : `It answers in ${answer.ms} ms`}</b>`)}
      <a class="KV set-link" href="/inspector" target="_blank" rel="noopener"><s>Try a tool by hand</s>${icon('chev')}</a></div>`),
    opened: async () => {
      const from = performance.now();
      try {
        const res = await fetch('/health', { cache: 'no-store' });
        answer = res.ok ? { ms: Math.max(1, Math.round(performance.now() - from)) } : { bad: true };
      } catch { answer = { bad: true }; }
      if (ui.isCurrent()) app.draw();
    },
    closed: () => { answer = null; },
    acts: {},
  };
}

/* ---------- help ---------- */

const HELP = 'https://github.com/mattsegura/loop#readme';
export const helpRow = () => ({
  name: 'help',
  html: () => h`<a class="R" href="${HELP}" target="_blank" rel="noopener noreferrer" data-key="help">${tile('help')}<span class="T li"><b>Help</b></span>${icon('ext')}</a>`,
});
