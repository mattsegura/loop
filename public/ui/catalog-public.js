// The public catalog (/catalog): apps, skills and profiles from github.com/mattsegura/loop-catalog, through
// GET /api/public-catalog (lib/public-catalog.mjs). Every "Add" opens a page of Loop that already adds that kind of thing,
// so the person sees what comes in before it does:
//   an app      /#add?q=<name>                 the Add field: sign in to the app, or the person's own hub key
//   a skill     /#skills/add?q=<SKILL.md link>  the skill is read first, then saved
//   a profile   /#install=v1.…                  the Profile install page and its checks
// Signed out, Loop keeps the address through sign-in (landing.js), and the page opens after.
// Text from the catalog goes in with textContent only. SKILL.md goes through skill-markdown.js (no HTML, no images).
import { renderSkillMarkdown } from '/skill-markdown.js';

const main = document.getElementById('main');
const ICON = {
  search: '<path d="m21 21-4.3-4.3"/><circle cx="11" cy="11" r="7"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>',
  skill: '<path d="m12 2 9 5-9 5-9-5 9-5Z"/><path d="m3 12 9 5 9-5"/><path d="m3 17 9 5 9-5"/>',
  box: '<path d="M21 8 12 3 3 8v8l9 5 9-5V8Z"/><path d="m3 8 9 5 9-5M12 13v8"/>',
  check: '<path d="m5 12 5 5 9-10"/>',
  github: '<path d="M9 19c-5 1.5-5-2.5-7-3m14 6v-3.9a3.4 3.4 0 0 0-.9-2.6c3-.3 6.2-1.5 6.2-6.7a5.2 5.2 0 0 0-1.4-3.6 4.8 4.8 0 0 0-.1-3.6s-1.2-.3-3.8 1.4a13 13 0 0 0-7 0C6.4.9 5.2 1.2 5.2 1.2a4.8 4.8 0 0 0-.1 3.6 5.2 5.2 0 0 0-1.4 3.6c0 5.2 3.2 6.4 6.2 6.7a3.4 3.4 0 0 0-.9 2.6V22"/>',
  server: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/>',
  link: '<path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7"/><path d="M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"/>',
};
const AGENTS = [['claude', 'Claude Code'], ['codex', 'Codex'], ['cursor', 'Cursor'], ['gemini', 'Gemini'], ['windsurf', 'Windsurf']];

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  return el;
}
function icon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.8');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  svg.innerHTML = ICON[name] || ''; // constant strings above, never catalog text
  return svg;
}
// Logos ship with Loop (/catalog-logos); the catalog names them as logos/<file>.
const logoSrc = (logo) => (typeof logo === 'string' && /^logos\/[a-z0-9-]+\.svg$/.test(logo) ? `/catalog-logos/${logo.slice(6)}` : '');
function logo(item, size = '') {
  const src = logoSrc(item?.logo) || (item?.id && PROVIDER_LOGO[item.id]) || '';
  const box = h('span', { class: `cp-lg ${size}` });
  if (src) box.append(h('img', { src, alt: '', loading: 'lazy' }));
  else box.append(String(item?.name || '?').slice(0, 1).toUpperCase());
  return box;
}
const PROVIDER_LOGO = { composio: '/catalog-logos/composio.svg', treg: '/catalog-logos/treg.svg' };
const tile = (name, size = '') => h('span', { class: `cp-lg cp-ic ${size}` }, icon(name));
const go = (path) => { history.pushState(null, '', path); route(); };
const link = (path, ...kids) => h('a', { href: path, onclick: (e) => { if (e.metaKey || e.ctrlKey || e.shiftKey) return; e.preventDefault(); go(path); } }, ...kids);
const count = (n, one, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

let DATA = null;
async function load() {
  if (DATA) return DATA;
  const res = await fetch('/api/public-catalog', { cache: 'no-cache' });
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || 'The catalog is not available right now.');
  DATA = await res.json();
  DATA.appById = new Map(DATA.apps.map((a) => [a.id, a]));
  DATA.providerById = new Map(DATA.providers.map((p) => [p.id, p]));
  DATA.shelfById = new Map(DATA.shelves.map((s) => [s.id, s]));
  return DATA;
}

const NEEDS = {
  'app-sign-in': 'Sign in to the app',
  'user-key': 'Your own key',
  none: 'Nothing',
  varies: 'Depends',
};
function wayLine(app) {
  const w = app.ways[0];
  const p = DATA.providerById.get(w?.provider);
  if (!p) return h('span', { class: 'cp-dot cp-fa' }, 'Listed');
  if (p.kind === 'official') return h('span', { class: 'cp-dot cp-ok' }, app.ways.length > 1 ? `${app.ways.length} ways in · official server first` : 'Official server');
  return h('span', { class: 'cp-dot cp-wn' }, `${app.ways.length > 1 ? `${app.ways.length} ways in · ` : ''}Through ${p.name} · your own key`);
}
const appAdd = (app) => `/#add?q=${encodeURIComponent(app.name)}`;
const skillSource = (skill) => `${DATA.repo}/blob/main/${skill.path}`;
const skillAdd = (skill) => `/#skills/add?q=${encodeURIComponent(skillSource(skill))}`;
// "image.generate" -> "generate images"
const capText = (id) => { const [noun, verb] = String(id).split('.'); return verb ? `${verb} ${noun.endsWith('s') ? noun : noun.endsWith('y') ? `${noun.slice(0, -1)}ies` : `${noun}s`}` : noun; };
const needsOf = (skill) => (skill.requires || []).map((r) => (r.kind === 'app' ? DATA.appById.get(r.id)?.name || r.id : `an app to ${capText(r.id)}`) + (r.optional ? ' (optional)' : ''));
const owner = (o) => (o === 'loop' ? 'Loop' : `@${o}`);

function appRow(app) {
  return h('div', { class: 'cp-r' },
    logo(app),
    h('div', { class: 't' }, link(`/catalog/apps/${app.id}`, h('b', {}, app.name)), h('span', {}, app.summary), h('div', { class: 'cp-src' }, wayLine(app))),
    h('a', { class: 'cp-btn cp-line cp-sm', href: appAdd(app) }, 'Add'));
}
function skillRow(skill) {
  const needs = needsOf(skill);
  return h('div', { class: 'cp-r' },
    tile('skill'),
    h('div', { class: 't' }, link(`/catalog/skills/${skill.id}`, h('b', {}, skill.name.replace(/-/g, ' ').replace(/^./, (c) => c.toUpperCase()))),
      h('span', {}, skill.description), h('div', { class: 'cp-src' }, `${owner(skill.owner)} · ${needs.length ? `needs ${needs.join(', ')}` : 'needs nothing'}`)),
    h('a', { class: 'cp-btn cp-line cp-sm', href: skillAdd(skill) }, 'Add'));
}
function profileCard(p) {
  return link(`/catalog/profiles/${p.id}`, h('div', { class: 'cp-card' },
    h('div', { class: 'cp-stack' }, p.apps.slice(0, 4).map((id) => logo(DATA.appById.get(id) || { name: id }, 'sm'))),
    h('div', {}, h('b', {}, p.name), h('p', {}, p.summary)),
    h('small', {}, `${owner(p.owner)} · ${count(p.apps.length, 'app')}, ${count(p.skills.length, 'skill')}`)));
}
function shelfName(id) { return DATA.shelfById.get(id)?.name || id; }

/* ---------- Home ---------- */
const state = { q: '', kind: 'all', shelf: '' };
function home() {
  const params = new URLSearchParams(location.search);
  state.q = params.get('q') || state.q;
  state.shelf = params.get('shelf') || '';
  const input = h('input', { type: 'search', placeholder: 'Try "send an email", "post to Instagram", "release notes"', value: state.q, 'aria-label': 'Search the catalog' });
  const tabs = h('div', { class: 'cp-tabs', role: 'tablist' });
  const rail = h('aside', { class: 'cp-rail' });
  const col = h('div', { class: 'cp-col' });
  const KINDS = [['all', 'All'], ['apps', 'Apps', DATA.apps.length], ['skills', 'Skills', DATA.skills.length], ['profiles', 'Profiles', DATA.profiles.length]];

  const matches = (item, words) => {
    if (state.shelf && item.shelf !== state.shelf) return false;
    if (!words.length) return true;
    const hay = [item.name, item.summary, item.description, item.owner, ...(item.keywords || []), ...(item.capabilities || []),
      ...(item.apps || []).map((id) => DATA.appById.get(id)?.name || id)].join(' ').toLowerCase();
    return words.every((w) => hay.includes(w));
  };
  function draw() {
    const words = state.q.toLowerCase().split(/\s+/).filter(Boolean);
    const apps = DATA.apps.filter((a) => matches(a, words));
    const skills = DATA.skills.filter((s) => matches(s, words));
    const profiles = DATA.profiles.filter((p) => matches(p, words));
    tabs.replaceChildren(...KINDS.map(([k, label, n]) => h('button', { class: `cp-tab${state.kind === k ? ' on' : ''}`, role: 'tab', 'aria-selected': state.kind === k, onclick: () => { state.kind = k; draw(); } }, label, n != null ? h('em', {}, n) : null)));
    const shelfCount = (id) => [...DATA.apps, ...DATA.skills, ...DATA.profiles].filter((i) => i.shelf === id).length;
    rail.replaceChildren(h('h4', {}, 'What it does'),
      h('button', { class: state.shelf ? '' : 'on', onclick: () => { state.shelf = ''; draw(); } }, 'Everything'),
      ...DATA.shelves.filter((s) => shelfCount(s.id)).map((s) => h('button', { class: state.shelf === s.id ? 'on' : '', onclick: () => { state.shelf = s.id; draw(); } }, s.name, h('em', {}, shelfCount(s.id)))));
    const show = (k) => state.kind === 'all' || state.kind === k;
    const parts = [];
    if (show('profiles')) {
      parts.push(h('div', { class: 'cp-sec' }, h('b', {}, 'Start with a setup'), h('span', {}, 'Apps and skills that work together, added in one go')));
      parts.push(profiles.length ? h('div', { class: 'cp-cards' }, profiles.map(profileCard)) : h('p', { class: 'cp-empty' }, 'No setup matches.'));
    }
    if (show('apps')) {
      parts.push(h('div', { class: 'cp-sec' }, h('b', {}, 'Apps'), h('span', {}, 'One listing per app. Loop picks the best way in.')));
      parts.push(apps.length ? h('div', { class: 'cp-rows' }, apps.map(appRow)) : h('p', { class: 'cp-empty' }, 'No app matches. Loop can still add any MCP server by its address.'));
    }
    if (show('skills')) {
      parts.push(h('div', { class: 'cp-sec' }, h('b', {}, 'Skills'), h('span', {}, 'Ways of working. Each one says which apps it needs.')));
      parts.push(skills.length ? h('div', { class: 'cp-rows' }, skills.map(skillRow)) : h('p', { class: 'cp-empty' }, 'No skill matches.'));
    }
    if (state.kind === 'all') {
      parts.push(h('div', { class: 'cp-sec' }, h('b', {}, 'Providers'), h('span', {}, 'Where the apps come from. Loop keeps them in one list.'), link('/catalog/providers', 'How listings get here')));
      parts.push(h('div', { class: 'cp-rows' }, DATA.providers.filter((p) => p.kind !== 'custom').map((p) => h('div', { class: 'cp-r' },
        p.kind === 'official' ? tile('check') : logo(p),
        h('div', { class: 't' }, h('b', {}, p.name), h('s', {}, p.summary))))));
      parts.push(h('div', { class: 'cp-cta' }, h('div', {}, h('h3', {}, 'Made a skill that works? Publish it.'),
        h('p', {}, 'Any skill in your Loop can go in the catalog. Your keys stay home.')), link('/catalog/publish', h('span', { class: 'cp-btn cp-fill cp-big' }, 'Publish from your Loop'))));
    }
    col.replaceChildren(...parts);
    const qs = new URLSearchParams();
    if (state.q) qs.set('q', state.q);
    if (state.shelf) qs.set('shelf', state.shelf);
    history.replaceState(null, '', `/catalog${qs.size ? `?${qs}` : ''}`);
  }
  input.addEventListener('input', () => { state.q = input.value; draw(); });
  main.replaceChildren(
    h('section', { class: 'cp-hero' },
      h('h1', {}, 'Everything your agent can use.', h('br'), 'One click to add it.'),
      h('p', {}, 'Apps, skills and whole setups from every provider, checked and sorted in one place. Add one to your Loop and every agent you use can call it.'),
      h('div', { class: 'cp-works' }, 'Works with', AGENTS.map(([id, name]) => h('span', { class: 'cp-lg sm', title: name }, h('img', { src: `/agent-logos/${id}.svg`, alt: name }))), 'and any MCP client'),
      h('label', { class: 'cp-search' }, icon('search'), input),
      tabs),
    h('div', { class: 'cp-body' }, rail, col));
  draw();
}

/* ---------- An app ---------- */
function appPage(id) {
  const app = DATA.appById.get(id);
  if (!app) return missing();
  const copyText = `Add ${app.name} from the Loop catalog: ${location.origin}/catalog/apps/${app.id}`;
  const msg = h('p', { class: 'cp-msg cp-fa' });
  const skills = DATA.skills.filter((s) => (s.requires || []).some((r) => r.kind === 'app' && r.id === app.id));
  const profiles = DATA.profiles.filter((p) => p.apps.includes(app.id));
  main.replaceChildren(
    h('div', { class: 'cp-crumb' }, link('/catalog', 'Catalog'), ' / ', link(`/catalog?shelf=${app.shelf}`, shelfName(app.shelf)), ' / ', app.name),
    h('div', { class: 'cp-page' },
      h('div', { class: 'cp-col' },
        h('div', { class: 'cp-head' }, logo(app, 'big'), h('div', {}, h('h1', {}, app.name), h('p', {}, app.summary))),
        h('div', { class: 'cp-acts' },
          h('a', { class: 'cp-btn cp-fill cp-big', href: appAdd(app) }, icon('plus'), 'Add to Loop'),
          h('button', { class: 'cp-btn cp-line cp-big', onclick: () => copy(copyText, msg) }, icon('copy'), 'Copy for your agent')),
        msg,
        h('div', { class: 'cp-h2' }, 'Ways in'),
        h('div', { class: 'cp-sub' }, 'Every source for this app, best first. Loop uses the first one you can use, and you can switch later.'),
        h('div', { class: 'cp-list' }, app.ways.map((w, i) => {
          const p = DATA.providerById.get(w.provider) || { name: w.provider, kind: 'custom', access: { auth: 'varies' } };
          const what = p.kind === 'official' ? `The ${app.maker || app.name} server${w.remote?.url ? ` at ${new URL(w.remote.url).host}` : ''}. You sign in to ${app.name}; Loop stores no password.`
            : `${p.summary || ''}${w.note ? ` ${w.note}` : ''}`;
          return h('div', { class: 'cp-r' }, p.kind === 'official' ? tile('check') : logo(p),
            h('div', { class: 't' }, h('b', {}, p.kind === 'official' ? 'Official server' : p.name, i === 0 ? h('em', {}, 'Loop picks this') : null), h('s', {}, what)),
            h('span', { class: `cp-dot ${p.access.auth === 'user-key' ? 'cp-wn' : 'cp-ok'}` }, NEEDS[p.access.auth] || 'Depends'));
        }), h('div', { class: 'cp-r' }, tile('link'), h('div', { class: 't' }, h('b', {}, 'Your own server'), h('s', {}, `Paste the address of any ${app.name} MCP server you run or trust, in Loop's Add field.`)), h('span', { class: 'cp-dot cp-fa' }, 'Advanced'))),
        skills.length || profiles.length ? h('div', { class: 'cp-h2' }, 'Goes well with') : null,
        h('div', { class: 'cp-rows' }, skills.map(skillRow), profiles.map((p) => h('div', { class: 'cp-r' }, tile('box'), h('div', { class: 't' }, link(`/catalog/profiles/${p.id}`, h('b', {}, p.name)), h('span', {}, `Setup · ${count(p.apps.length, 'app')}, ${count(p.skills.length, 'skill')}`)))))),
      h('aside', { class: 'cp-aside' },
        h('div', { class: 'cp-side' },
          h('div', { class: 'cp-kv' }, h('span', {}, 'Shelf'), h('span', {}, shelfName(app.shelf))),
          app.maker ? h('div', { class: 'cp-kv' }, h('span', {}, 'Made by'), h('span', {}, app.maker)) : null,
          h('div', { class: 'cp-kv' }, h('span', {}, 'Can do'), h('span', {}, app.capabilities.join(', '))),
          h('div', { class: 'cp-kv' }, h('span', {}, 'Listing'), h('a', { href: `${DATA.repo}/blob/main/apps/${app.id}.json`, target: '_blank', rel: 'noopener' }, 'On GitHub'))),
        h('div', { class: 'cp-side' }, h('h4', {}, 'Or let your agent do it'),
          h('div', { class: 'cp-mono' }, `"Add ${app.name} from the Loop catalog."`),
          h('p', { class: 'cp-note' }, 'Agents on Loop search the catalog. They ask you before anything is added.')))));
}

/* ---------- A skill ---------- */
async function skillPage(id) {
  const skill = DATA.skills.find((s) => s.id === id);
  if (!skill) return missing();
  const title = skill.name.replace(/-/g, ' ').replace(/^./, (c) => c.toUpperCase());
  const body = h('div', { class: 'cp-md' }, h('p', { class: 'cp-fa' }, 'Loading the skill…'));
  const appsNeeded = (skill.requires || []).filter((r) => r.kind === 'app').map((r) => DATA.appById.get(r.id)).filter(Boolean);
  const profiles = DATA.profiles.filter((p) => p.skills.includes(skill.id));
  main.replaceChildren(
    h('div', { class: 'cp-crumb' }, link('/catalog', 'Catalog'), ' / ', link(`/catalog?shelf=${skill.shelf}`, shelfName(skill.shelf)), ' / ', title),
    h('div', { class: 'cp-page' },
      h('div', { class: 'cp-col' },
        h('div', { class: 'cp-head' }, tile('skill', 'big'), h('div', {}, h('h1', {}, title), h('p', {}, skill.description))),
        h('div', { class: 'cp-by' }, `${owner(skill.owner)} · version ${skill.version}${skill.license ? ` · ${skill.license}` : ''}`),
        h('div', { class: 'cp-acts' },
          h('a', { class: 'cp-btn cp-fill cp-big', href: skillAdd(skill) }, icon('plus'), 'Add to Loop'),
          h('a', { class: 'cp-btn cp-line cp-big', href: skillSource(skill), target: '_blank', rel: 'noopener' }, icon('github'), 'Source')),
        h('p', { class: 'cp-note' }, 'Loop shows you the whole skill before it is saved. It goes to every agent unless you choose otherwise.'),
        h('div', { class: 'cp-h2' }, 'What it needs'),
        h('div', { class: 'cp-sub' }, (skill.requires || []).length ? 'Add these too, if your Loop doesn\'t have them yet.' : 'Nothing. It works on its own.'),
        h('div', { class: 'cp-list' }, (skill.requires || []).map((r) => {
          const app = r.kind === 'app' ? DATA.appById.get(r.id) : null;
          if (app) return h('div', { class: 'cp-r' }, logo(app), h('div', { class: 't' }, link(`/catalog/apps/${app.id}`, h('b', {}, app.name)), h('div', { class: 'cp-src' }, wayLine(app))), h('a', { class: 'cp-btn cp-line cp-sm', href: appAdd(app) }, 'Add'));
          const by = (r.satisfiedBy || []).map((x) => DATA.appById.get(x)?.name || x);
          return h('div', { class: 'cp-r' }, tile('box'), h('div', { class: 't' }, h('b', {}, `Any app that can ${capText(r.id)}`), h('s', {}, by.length ? `For example ${by.join(', ')}.` : r.optional ? 'Optional. Without one, the skill does the rest and tells you what it skipped.' : 'None in the catalog yet.')), h('span', { class: `cp-dot ${r.optional ? 'cp-fa' : 'cp-wn'}` }, r.optional ? 'Optional' : 'Needed'));
        })),
        h('div', { class: 'cp-h2' }, 'The skill'),
        h('div', { class: 'cp-sub' }, 'What your agent follows, word for word.'),
        body),
      h('aside', { class: 'cp-aside' },
        h('div', { class: 'cp-side' },
          h('h4', {}, 'Checked before it was listed'),
          ['No keys, passwords or personal data inside', 'Follows the Agent Skills format', 'Names every app it uses', 'Passed every catalog check'].map((t) => h('div', { class: 'cp-kv chk' }, h('span', { class: 'cp-ok' }, '✓'), h('span', {}, t)))),
        h('div', { class: 'cp-side' },
          h('div', { class: 'cp-kv' }, h('span', {}, 'Format'), h('span', {}, 'Agent Skill (SKILL.md)')),
          h('div', { class: 'cp-kv' }, h('span', {}, 'Works without Loop'), h('span', {}, 'Yes')),
          appsNeeded.length ? h('div', { class: 'cp-kv' }, h('span', {}, 'Apps'), h('span', {}, appsNeeded.map((a) => a.name).join(', '))) : null),
        profiles.length ? h('div', { class: 'cp-side' }, h('h4', {}, 'Part of a setup'), profiles.map((p) => h('div', { class: 'cp-kv' }, link(`/catalog/profiles/${p.id}`, p.name), h('span', {}, owner(p.owner))))) : null)));
  try {
    const res = await fetch(`/api/public-catalog/skill?id=${encodeURIComponent(skill.id)}`);
    const got = res.ok ? await res.json() : null;
    if (typeof got?.text !== 'string') throw new Error('offline');
    body.innerHTML = renderSkillMarkdown(got.text); // skill-markdown.js renders without HTML or images
  } catch {
    body.replaceChildren(h('p', {}, 'Read it on ', h('a', { href: skillSource(skill), target: '_blank', rel: 'noopener' }, 'GitHub'), '. Loop shows it to you again before it is saved.'));
  }
}

/* ---------- A profile ---------- */
function profilePage(id) {
  const p = DATA.profiles.find((x) => x.id === id);
  if (!p) return missing();
  const msg = h('p', { class: 'cp-msg cp-fa' });
  const add = h('button', { class: 'cp-btn cp-fill cp-big', onclick: async () => {
    add.disabled = true;
    msg.textContent = 'Getting it ready…';
    try {
      const res = await fetch(`/api/public-catalog/install-link?profile=${encodeURIComponent(p.id)}`);
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.link) throw new Error(body.error || 'Loop could not make the link. Try again.');
      location.href = `/#install=${body.link}`;
    } catch (err) {
      msg.textContent = err.message;
      add.disabled = false;
    }
  } }, icon('plus'), 'Add to Loop');
  main.replaceChildren(
    h('div', { class: 'cp-crumb' }, link('/catalog', 'Catalog'), ' / Setups / ', p.name),
    h('div', { class: 'cp-page' },
      h('div', { class: 'cp-col' },
        h('div', { class: 'cp-head' }, tile('box', 'big'), h('div', {}, h('h1', {}, p.name), h('p', {}, p.summary))),
        h('div', { class: 'cp-by' }, `${owner(p.owner)} · ${count(p.apps.length, 'app')}, ${count(p.skills.length, 'skill')}`),
        h('div', { class: 'cp-acts' }, add, h('small', {}, 'One page shows every part before anything is added.')),
        msg,
        h('div', { class: 'cp-h2' }, 'Apps'),
        h('div', { class: 'cp-sub' }, 'Each one signs in, or asks for your own key, once.'),
        h('div', { class: 'cp-rows' }, p.apps.map((a) => DATA.appById.get(a)).filter(Boolean).map(appRow)),
        h('div', { class: 'cp-h2' }, 'Skills'),
        h('div', { class: 'cp-rows' }, p.skills.map((s) => DATA.skills.find((x) => x.id === s)).filter(Boolean).map(skillRow))),
      h('aside', { class: 'cp-aside' },
        h('div', { class: 'cp-side' },
          h('div', { class: 'cp-kv' }, h('span', {}, 'Shelf'), h('span', {}, shelfName(p.shelf))),
          h('div', { class: 'cp-kv' }, h('span', {}, 'Changes'), h('span', {}, p.approvals?.writes === 'allow' ? 'Allowed' : 'Ask you first')),
          h('div', { class: 'cp-kv' }, h('span', {}, 'Listing'), h('a', { href: `${DATA.repo}/blob/main/profiles/${p.id}.json`, target: '_blank', rel: 'noopener' }, 'On GitHub'))),
        h('div', { class: 'cp-side' }, h('h4', {}, 'What comes in'), h('p', { class: 'cp-note' }, 'A new Profile with these skills, and a place for each app. No accounts or keys come with it: you sign in to each app yourself.')))));
}

/* ---------- Providers ---------- */
function providersPage() {
  const inCatalog = (p) => DATA.apps.filter((a) => a.ways.some((w) => w.provider === p.id)).length;
  main.replaceChildren(
    h('div', { class: 'cp-crumb' }, link('/catalog', 'Catalog'), ' / Providers'),
    h('div', { class: 'cp-head' }, h('div', {}, h('h1', {}, 'Where everything comes from'),
      h('p', {}, 'Loop doesn\'t make the apps. It keeps every provider in one list, puts the same app from different places on one page, and checks each listing before you see it.'))),
    h('div', { class: 'cp-pipe' },
      [['1', 'Proposed', 'A pull request to the public catalog repository.'], ['2', 'Merged', 'Gmail from Google and Gmail from Composio become one Gmail.'], ['3', 'Checked', 'Schema, names, needs, and a scan for keys, on every change.'], ['4', 'Listed', 'Published on every merge, sorted by what it does.']]
        .map(([n, b, p]) => h('div', {}, h('em', {}, n), h('b', {}, b), h('p', {}, p)))),
    h('div', { class: 'cp-table' },
      h('div', { class: 'cp-r cp-hd' }, h('div', {}, 'Provider'), h('div', {}, 'What you need'), h('div', {}, 'Who bills you'), h('div', {}, 'Apps here')),
      DATA.providers.map((p) => h('div', { class: 'cp-r' },
        h('div', {}, p.kind === 'official' ? tile('check') : p.kind === 'custom' ? tile('link') : logo(p), h('div', { class: 't' }, h('b', {}, p.name), h('span', {}, p.summary))),
        h('div', { class: 'cp-fa' }, p.access.keyLabel ? `Your own ${p.access.keyLabel}` : NEEDS[p.access.auth] || 'Depends'),
        h('div', { class: 'cp-fa' }, { 'app-bills-user': 'The app', 'provider-bills-user': p.name, free: 'Nobody', varies: 'Depends' }[p.billing] || '—'),
        h('div', {}, p.kind === 'custom' ? 'Any' : inCatalog(p))))),
    h('p', { class: 'cp-note' }, 'Loop never lends its own keys or pays for a provider. You sign in, or bring your own key, the first time. ',
      h('a', { href: `${DATA.repo}/issues/new?template=new-app.md`, target: '_blank', rel: 'noopener' }, 'Suggest an app or provider'), '.'));
}

/* ---------- Publish ---------- */
async function publishPage() {
  const msg = h('p', { class: 'cp-msg cp-fa' });
  const out = h('div', {});
  const form = h('form', { class: 'cp-form' });
  main.replaceChildren(
    h('div', { class: 'cp-crumb' }, link('/catalog', 'Catalog'), ' / Publish'),
    h('div', { class: 'cp-head' }, h('div', {}, h('h1', {}, 'Publish a skill'),
      h('p', {}, 'Pick a skill from your Loop. Loop takes out your keys, Vault references, email addresses and folders, then opens it on GitHub as a proposal to the catalog. When every check passes it merges itself and is live within minutes.'))),
    form, msg, out);
  let skills = [];
  try {
    const res = await fetch('/api/skills', { credentials: 'same-origin', cache: 'no-store' });
    if (res.status === 401 || res.status === 403) {
      form.replaceChildren(h('p', {}, 'Sign in to your Loop to publish one of your skills.'), h('div', { class: 'cp-acts' },
        h('a', { class: 'cp-btn cp-fill cp-big', href: '/?loop-auth=sign-in' }, 'Sign in'),
        h('a', { class: 'cp-btn cp-line cp-big', href: `${DATA.repo}/blob/main/CONTRIBUTING.md`, target: '_blank', rel: 'noopener' }, 'Or add one by hand on GitHub')));
      return;
    }
    const body = await res.json();
    skills = (body.skills || body.items || []).filter((s) => !s.bundled && !String(s.id).startsWith('system:'));
  } catch { /* shown below */ }
  if (!skills.length) {
    form.replaceChildren(h('p', { class: 'cp-fa' }, 'Your Loop has no skills of its own yet. Make one in Loop, then come back.'));
    return;
  }
  const pick = h('select', { name: 'skill' }, skills.map((s) => h('option', { value: s.id }, s.name || s.id)));
  const gh = h('input', { name: 'github', placeholder: 'your-github-username', autocomplete: 'username', required: true });
  const shelf = h('select', { name: 'shelf' }, DATA.shelves.map((s) => h('option', { value: s.id }, s.name)));
  const apps = h('div', { class: 'cp-checks' }, DATA.apps.map((a) => h('label', {}, h('input', { type: 'checkbox', value: a.id }), a.name)));
  const send = h('button', { class: 'cp-btn cp-fill cp-big', type: 'submit' }, icon('github'), 'Open it on GitHub');
  form.replaceChildren(
    h('label', {}, 'Skill', pick),
    h('label', {}, 'Your GitHub username (the skill goes in your folder)', gh),
    h('label', {}, 'Shelf', shelf),
    h('label', {}, 'Apps it needs', apps),
    h('div', { class: 'cp-acts' }, send));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    send.disabled = true;
    msg.textContent = 'Checking the skill…';
    out.replaceChildren();
    try {
      const requires = [...apps.querySelectorAll('input:checked')].map((i) => i.value);
      const res = await fetch('/api/public-catalog/publish-link', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ skillId: pick.value, github: gh.value, shelf: shelf.value, requires }) });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.error || 'Loop could not get it ready.');
      const r = body.removed || {};
      const took = [[r.secrets, 'secret'], [r.vaultRefs, 'Vault reference'], [r.emails, 'email address'], [r.paths, 'folder']].filter(([n]) => n).map(([n, w]) => count(n, w));
      msg.textContent = took.length ? `Loop took out ${took.join(', ')}. Read it once more on GitHub, then propose it.` : 'Nothing private found. Read it once more on GitHub, then propose it.';
      out.replaceChildren(h('div', { class: 'cp-acts' }, h('a', { class: 'cp-btn cp-fill cp-big', href: body.url, target: '_blank', rel: 'noopener' }, icon('github'), `Propose ${body.filename}`)), h('div', { class: 'cp-h2' }, 'What goes public'), h('div', { class: 'cp-out' }, body.text));
    } catch (err) {
      msg.textContent = err.message;
    } finally {
      send.disabled = false;
    }
  });
}

function missing() {
  main.replaceChildren(h('div', { class: 'cp-wait' }, h('p', {}, 'That is not in the catalog.'), link('/catalog', 'See everything in the catalog')));
}
async function copy(text, msg) {
  try { await navigator.clipboard.writeText(text); msg.textContent = 'Copied. Paste it to your agent.'; } catch { msg.textContent = text; }
}

async function route() {
  const parts = location.pathname.replace(/\/+$/, '').split('/').slice(2).filter(Boolean);
  for (const a of document.querySelectorAll('.cp-nav a[data-nav]')) a.classList.toggle('on', a.dataset.nav === (parts[0] === 'providers' || parts[0] === 'publish' ? parts[0] : 'home'));
  try {
    await load();
  } catch (err) {
    main.replaceChildren(h('p', { class: 'cp-wait' }, err.message));
    return;
  }
  const titles = { apps: () => DATA.appById.get(parts[1])?.name, skills: () => parts[2], profiles: () => DATA.profiles.find((p) => p.id === `${parts[1]}/${parts[2]}`)?.name, providers: () => 'Providers', publish: () => 'Publish' };
  document.title = `${parts[0] && titles[parts[0]]?.() ? `${titles[parts[0]]()} · ` : ''}Catalog · Loop`;
  window.scrollTo(0, 0);
  if (!parts.length) return home();
  if (parts[0] === 'apps' && parts[1]) return appPage(parts[1]);
  if (parts[0] === 'skills' && parts[2]) return skillPage(`${parts[1]}/${parts[2]}`);
  if (parts[0] === 'profiles' && parts[2]) return profilePage(`${parts[1]}/${parts[2]}`);
  if (parts[0] === 'providers') return providersPage();
  if (parts[0] === 'publish') return publishPage();
  return missing();
}
window.addEventListener('popstate', route);
route();
