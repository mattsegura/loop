// Share a profile, in its page: a link that anybody can add a copy with, a public page, and a file.
import { btn, busy, command, h, lk, need, PRIVATE, row, tile } from './kit.js';
import { count, everyoneSwitch, sureOfEveryone, upper } from './profiles-parts.js';

const SECRET_LINE = '[removed: looks like a secret]'; // what the server puts in the place of a secret (lib/profile-export.mjs)
let noLinks = false; // this Loop cannot make share links yet: the copy itself is in the link then

/** id, name(): the profile. draw() draws the row again. */
export function makeShare(ui, { id, name, draw }) {
  const path = `/api/profiles/${encodeURIComponent(id)}/export`;
  let share = null; // { token, url, at, on, added, listed (not where Loop has no page of everybody) }, or null = no link yet
  let pack = null; // what a copy holds: { bundle, installUrl, receipt, connections, skills }
  let problem = '';
  let stuck = ''; // the skill with a key that Loop cannot take out by itself

  const link = () => share?.url || (noLinks && pack?.installUrl) || '';
  const short = (url) => url.replace(/^https?:\/\//, '');

  async function look() {
    if (noLinks) return;
    try {
      share = (await ui.api(`/api/shares?kind=profile&id=${encodeURIComponent(id)}`)).share || null;
    } catch (err) {
      if (err.status === 404) noLinks = true;
    }
    draw();
  }
  async function change(body) {
    try {
      share = (body ? await ui.send('PATCH', `/api/shares/${encodeURIComponent(share.token)}`, body) : await ui.send('POST', '/api/shares', { kind: 'profile', id })).share;
      draw();
      return true;
    } catch (err) {
      ui.toast(err.message, { kind: 'err' });
      return false;
    }
  }

  /** What a copy does not hold, in words. */
  function missing() {
    if (!pack) return '';
    const parts = [['app', pack.connections?.length, pack.bundle?.connections?.length], ['skill', pack.skills?.length, pack.bundle?.skills?.length]]
      .filter(([, all, some]) => all > some).map(([word, all, some]) => `${some} of its ${all} ${word}s`);
    return parts.length ? ` A copy can have ${parts.join(' and ')}.` : '';
  }
  /** The first skill that has a key in it. */
  const leak = () => pack?.bundle?.skills?.find((s) => String(s.content).includes(SECRET_LINE)) || null;
  /** The key goes to the Vault, and the skill has its name there. */
  async function moveKey({ id: skillId }) {
    const url = `/api/skills/${encodeURIComponent(skillId)}`;
    try {
      const { skill } = await ui.api(url);
      const { texts: [content], keys } = await ui.send('POST', '/api/skills/keys', { texts: [skill.content], skill: skill.name, profiles: skill.profiles });
      if (keys.length) await ui.send('PATCH', url, { content });
      await load();
      if (leak()?.id !== skillId) { ui.toast(keys.length === 1 ? 'The key is in your Vault' : 'The keys are in your Vault'); return; }
    } catch (err) {
      ui.toast(err.message, { kind: 'err' });
    }
    stuck = skillId;
    draw();
  }

  /** Reads what a copy holds. */
  async function load() {
    look();
    try {
      pack = await ui.api(path);
      problem = '';
    } catch (err) {
      problem = err.message;
    }
    draw();
  }

  function html() {
    const skill = leak();
    const on = share?.on === true;
    const off = share?.on === false;
    const file = pack ? lk('Download a file', 'share-file') : '';
    return h`<div class="OP pf-op">${off
      ? h`<div class="pf-flat" data-key="off">${row({ lead: tile('link'), title: 'The link is off', sub: `Nobody new can add ${name()}.`, end: btn('Turn it on', { act: 'share-on', size: 'sm' }) })}</div>`
      : h`<p class="pf-say" data-key="say">Anyone with the link can add a copy of ${name()}. It has no keys, no accounts and no notes.${missing()}</p>`}
      ${problem ? h`<p class="er mt" role="alert" data-key="problem">${problem}</p>` : ''}
      ${skill && !off ? h`<div data-key="leak">${need({ lead: tile('key', 'wb'), title: 'There is a key in a skill', sub: `Take it out of ${skill.name} before you share ${name()}.`, end: stuck === skill.id ? btn('Open it', { href: `#skills/${encodeURIComponent(skill.id)}/edit`, size: 'sm' }) : btn('Move it to the Vault', { act: 'share-key', size: 'sm' }) })}</div>` : ''}
      ${link() && !off ? h`<div class="mt ${PRIVATE}" data-key="link">${command(short(link()), { act: 'share-copy' })}</div>` : ''}
      ${noLinks && pack && !pack.installUrl ? h`<p class="Q mt" data-key="big">${name()} is too big for a link. Send the file.</p>` : ''}
      ${on ? h`${everyoneSwitch(share)}<div class="KV" data-key="added"><s>${share.added ? `${upper(count(share.added, 'person', 'people'))} added it` : 'Nobody added it yet'}</s><a class="lk" href="/s/${encodeURIComponent(share.token)}" target="_blank" rel="noopener">Look at the page</a></div>` : ''}
      ${!share && !noLinks ? h`<div class="fx mt" data-key="make">${btn('Make a link', { act: 'share-make' })}${file}</div>` : on || file ? h`<div class="KV ${on ? '' : 'nb'}" data-key="file">${file}${on ? lk('Stop the link', 'share-off', { kind: 'rd z' }) : ''}</div>` : ''}</div>`;
  }

  return {
    word: () => (share?.on ? (share.listed ? 'Everyone' : 'Anyone with the link') : 'Only you'),
    look,
    html,
    load,
    acts: {
      'share-make': (hit) => busy(hit, () => change(null)),
      'share-copy': () => ui.copy(link(), 'The link is copied'),
      'share-on': (hit) => busy(hit, () => change({ on: true })),
      'share-off': (hit) => busy(hit, () => change({ on: false })),
      'share-key': (hit) => busy(hit, () => moveKey(leak())),
      async 'share-list'(hit) {
        if (await sureOfEveryone(hit, share, name())) await busy(hit, () => change({ listed: !share.listed }));
      },
      'share-file': () => {
        const a = document.createElement('a');
        a.href = URL.createObjectURL(new Blob([`${JSON.stringify(pack.bundle, null, 2)}\n`], { type: 'application/json' }));
        a.download = `${id}.loop-profile.json`;
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 10000);
      },
    },
  };
}
