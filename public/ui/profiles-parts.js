// What the pages of a profile share: number words, the account of an app, the profiles of a thing, the text
// that agents get, and a list to choose from.
import { confirmIn, h, icon, lk, toggle } from './kit.js';
import { GENERAL, placeOf } from './facts.js';
import { frame } from './shell.js';

const WORDS = ['no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten'];
/** count(3, 'app') → "three apps". More than ten is in digits. */
export const count = (n, one, many = `${one}s`) => `${WORDS[n] ?? n} ${n === 1 ? one : many}`;
/** "four apps" → "Four apps" */
export const upper = (text) => text.charAt(0).toUpperCase() + text.slice(1);

/** Which account of an app this is: "Work", "From Sam", "On This Mac", "With Composio", "Key". '' = the only one. */
export function accountTag(account, overview) {
  if (account.accountLabel) return account.accountLabel;
  if (account.lent || account.parentConnectionId || account.place === 'computer') return placeOf(account, overview);
  return account.hasAuth && !account.hasOAuth ? 'Key' : '';
}

/** Is a profile or a skill on the page of everybody (/profiles)? `share` is its link. Nothing where Loop has no such page. */
export const everyoneSwitch = (share) => (share.listed === undefined ? '' : h`<div class="pf-up pf-quiet" data-key="list"><div class="KV nb"><s>Show it on a <a class="lk" href="/profiles" target="_blank" rel="noopener">public page</a></s>${toggle(share.listed, 'share-list', { label: 'Show it on a public page' })}</div></div>`);
/** Loop asks before it shows something to everybody. */
export const sureOfEveryone = (hit, share, name) => share.listed || confirmIn(hit.closest('.pf-quiet'), { text: `Show ${name} to everyone? Anybody can find it and add it. Your accounts stay with you.`, yes: 'Show it', no: 'Cancel', red: false });

/** The profiles of an account or a skill, with this one put in or taken out. */
export function withProfile(profiles, id, on) {
  const next = (profiles || []).filter((p) => p !== GENERAL && p !== id);
  if (on) next.push(id);
  return next.length ? next : [GENERAL];
}

/** Git repo URLs stored on a profile, keeping older single-repo records working. */
export function profileRepos(profile) {
  if (Array.isArray(profile?.repositoryUrls) && profile.repositoryUrls.length) return profile.repositoryUrls;
  return profile?.repositoryUrl ? [profile.repositoryUrl] : [];
}

/** Splits one-per-line (or comma-separated) repo input into URLs, adding https:// to bare host/org/repo entries. */
export function parseRepoLines(text) {
  return String(text || '')
    .split(/[\r\n,]+/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => (!line.includes('://') && !line.includes('@') && /^[a-z0-9.-]+\.[a-z]{2,}\/\S+$/i.test(line) ? `https://${line}` : line));
}

/** Short label for the Git repos row: "None", "github.com/org/repo", or "2 repos". */
export function repoSummary(repos) {
  if (!repos.length) return 'None';
  if (repos.length > 1) return `${repos.length} repos`;
  return repos[0]
    .replace(/^[a-z]+:\/\//i, '')
    .replace(/^[^/@]+@/, '')
    .replace(/^([a-z0-9.-]+):/i, '$1/')
    .replace(/\.git$/i, '')
    .replace(/\/+$/, '');
}

/** The + of the menu is an X on this page, as on Add. The X and Escape go back to Agents. */
export const closeWithX = () => frame({ nav: 'add', back: { label: 'Agents', href: '#agents' }, close: '#agents' });

/** The apps of a profile from a link that still wait for the person. `list` is its checklist (POST /api/profiles/import/preview). */
export const waitsFor = (list) => (list?.connections || []).filter((r) => ['connect', 'key_needed', 'hub_connect', 'needs_hub'].includes(r.state));

const WHY = [
  [/carries a command/, 'It wants to run a command on your computer.'],
  [/did not find/, 'It is not in your Loop now.'],
  [/not share an address/, 'Its address did not come with the link.'],
  [/private or local/, 'Its address is in a private network.'],
  [/https|user name|valid address/, 'Its address is not safe.'],
  [/catalog|kind of item|valid name/, 'Loop does not know it.'],
];
/** Why Loop leaves this app of a link out. */
export const whyOut = (r) => WHY.find(([words]) => words.test(r.reason))?.[1] || r.reason;

/**
 * A list to choose from, in place: a field to find one, the rows, and Done.
 * items: [{ key, name, sub, lead, end, under, on, was }]; `was` = it was on when the list opened (those come first).
 * q: the text in the field (null = no field). all: show each one. word: ['app', 'apps']. cls: a class.
 * Clicks: data-act="pick" (data-id = the key), "pick-all", "pick-done".
 */
export function picker({ items, q = '', all = false, word, none = '', last = '', foot = 'A change saves at once.', cls = '' }) {
  const text = String(q || '').trim().toLowerCase();
  const found = text ? items.filter((i) => i.name.toLowerCase().includes(text)) : items;
  const few = Math.max(6, items.filter((i) => i.was).length + 2);
  const shown = text || all || found.length <= few + 1 ? found : found.slice(0, few);
  const rest = found.length - shown.length;
  const find = `Find ${/^[aeiou]/.test(word[0]) ? 'an' : 'a'} ${word[0]}`;
  return h`<div class="P ar pf-pick ${cls}">${q === null ? '' : h`<div class="pf-find"><label class="IN">${icon('search')}<input type="search" data-find value="${q}" placeholder="${find}" aria-label="${find}" autocomplete="off" spellcheck="false"></label></div>`}<div class="PL">${shown.map((i) => h`<div class="R sm" data-key="pick:${i.key}"><button type="button" class="hit" role="checkbox" aria-checked="${String(i.on)}" aria-label="${i.name}" data-act="pick" data-id="${i.key}"></button><i class="CK ${i.on ? 'on' : ''}" aria-hidden="true"></i>${i.lead}<div class="T li"><b>${i.name}</b>${i.sub ? h`<s>${i.sub}</s>` : ''}</div>${i.end || ''}</div>${i.under || ''}`)}${rest ? h`<button type="button" class="R sm" data-key="more" data-act="pick-all">${icon('more', 'pf-more')}<span class="T li"><b class="pf-mut">${rest} more ${word[1]}</b></span></button>` : ''}${found.length || !text ? '' : h`<p class="Q pf-none" data-key="none">${none}</p>`}${last}</div><div class="PF"><span>${foot}</span>${lk('Done', 'pick-done', { kind: 'z' })}</div></div>`;
}
