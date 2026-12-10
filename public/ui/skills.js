// Skills (#skills): how the agents do a job. The used ones first, then the others, then the ones that come with Loop.
// One skill, the editor, adding one and the skills that agents saved are modules of their own, loaded when they open.
import { acts, btn, chip, empty, faces, h, icon, list, note, paint, plural, row, sec, sheet, tile } from './kit.js';
import { hasWords, looksLikeLink, makeAsk, wordsOf } from './skills-ask.js';
import { OVERVIEW, SKILLS, USES, appsNeeded, capital, coreFirst, dayOf, hrefOf, inWords, isCore, newsOf, sayNow, titleOf, useOfSkill, usesFrom } from './skills-text.js';

export default async function page(root, ui, route) {
  const [id, what] = route.path;
  if (id === 'add') return (await import('./skills-add.js')).default(root, ui, route);
  if (id && what === 'edit') return (await import('./skills-edit.js')).default(root, ui, route);
  if (id) return (await import('./skills-one.js')).default(root, ui, route);
  if (route.params.has('new')) return (await import('./skills-new.js')).default(root, ui, route);
  return all(root, ui, route);
}

const USED_MAX = 5; // rows of "In use"
const OTHER_MAX = 20; // cells of "Other skills", with "Show more"
const FOUND_MAX = 8;

async function all(root, ui, route) {
  let skills = null;
  let overview = ui.peek(OVERVIEW) || null;
  let uses = new Map();
  const more = { used: false, other: false };

  const ask = makeAsk(root, { placeholder: 'Add a skill, or find one', draw: () => draw(), q: route.params.get('q') || '' });

  const cell = (skill) => h`<a class="skl-t" href="${hrefOf(skill)}" data-key="${hrefOf(skill)}" title="${titleOf(skill)}">${icon(isCore(skill) ? 'star' : 'file')}<span>${titleOf(skill)}</span></a>`;
  const needsChip = (skill) => {
    const app = skill.notReady ? appsNeeded(skill, overview).find((a) => a.state !== 'works') : null;
    return app ? chip(`Needs ${app.name}`, 'w') : '';
  };

  /** Skills for the text in the field, the best first. */
  function find(text) {
    const words = wordsOf(text);
    const score = (s) => {
      const name = titleOf(s).toLowerCase();
      if (name.startsWith(words.join(' '))) return 0;
      if (hasWords(words, name)) return 1;
      return hasWords(words, `${name} ${s.id} ${s.description || ''}`) ? 2 : 9;
    };
    return skills.map((s) => [score(s), s]).filter(([n]) => n < 9).sort((a, b) => a[0] - b[0] || titleOf(a[1]).localeCompare(titleOf(b[1]))).map(([, s]) => s);
  }
  function found() {
    const hits = looksLikeLink(ask.q) ? [] : find(ask.q);
    const text = ask.q.trim();
    const rows = hits.slice(0, FOUND_MAX).map((s) => ({ lead: tile(isCore(s) ? 'star' : 'file'), title: titleOf(s), sub: s.description || '', href: hrefOf(s), chev: true, data: { key: hrefOf(s) } }));
    const add = looksLikeLink(text)
      ? { lead: tile('link'), title: 'Add the skill at this link', sub: text, act: 'add', chev: true }
      : { lead: tile('plus'), title: `Make a new skill: “${text}”`, sub: 'You write it, or an agent does', act: 'add', chev: true };
    return [...rows, hits.length > FOUND_MAX ? h`<div class="K">${capital(inWords(hits.length - FOUND_MAX))} more. Type more of the name.</div>` : '', add];
  }

  function view() {
    const mine = skills.filter((s) => !isCore(s));
    const core = skills.filter(isCore).sort(coreFirst);
    const used = mine.map((skill) => ({ skill, use: useOfSkill(skill, uses, overview) })).filter((s) => s.use).sort((a, b) => b.use.at - a.use.at);
    const others = mine.filter((s) => !used.some((u) => u.skill === s)).sort((a, b) => titleOf(a).localeCompare(titleOf(b)));
    const news = newsOf(mine);
    const usedShown = more.used || used.length <= USED_MAX + 1 ? used : used.slice(0, USED_MAX);
    const otherShown = more.other || others.length <= OTHER_MAX ? others : others.slice(0, OTHER_MAX - 1);
    const rest = h`
      ${news.length ? h`<div class="skl-new" data-key="new">${list([row({ lead: faces(writers(news), 3), title: `Your agents saved ${inWords(news.length)} ${news.length === 1 ? 'skill' : 'skills'}`, sub: 'Look at what is new, and keep it or not', href: '#skills?new=1', chev: true })])}</div>` : ''}
      ${used.length ? h`${sec('In use', { note: 'Your agents used these in the last 30 days' })}${list([
    ...usedShown.map(({ skill, use }) => row({ lead: tile('file'), title: titleOf(skill), sub: skill.description || '', end: h`${needsChip(skill)}${faces(use.agents)}${note(dayOf(use.at))}`, href: hrefOf(skill), chev: true })),
    usedShown.length < used.length ? row({ lead: tile('more'), title: h`<span class="skl-mut">Show ${used.length - usedShown.length} more</span>`, act: 'more-used', cls: 'sm', strong: false }) : '',
  ])}` : ''}
      ${others.length ? h`${sec(used.length ? 'Other skills' : 'Your skills', { note: others.length })}<div class="GR tt c4 m2">${otherShown.map(cell)}${otherShown.length < others.length ? h`<button type="button" class="skl-t more" data-act="more-other">${icon('down')}<span>Show ${others.length - otherShown.length} more</span></button>` : ''}</div>` : ''}
      ${mine.length ? '' : empty({ icon: 'file', title: 'No skills yet', text: 'A skill is a way to work that all your agents keep.', action: btn('Add the first one', { href: '#skills/add' }) })}
      ${core.length ? h`${sec('Core', { note: `${core.length} that come with Loop` })}<div class="GR tt c4 m2">${core.map(cell)}</div>` : ''}`;
    return sheet({
      title: mine.length ? `Your agents have ${skills.length === 1 ? 'one skill' : plural(skills.length, 'skill')}` : 'Your agents know the basics',
      body: h`${ask.box(ask.q.trim() ? found() : [])}${ask.q.trim() ? '' : rest}`,
    });
  }
  const writers = (news) => [...new Set(news.map((s) => s.addedBy.name || 'An agent'))].map((name) => (overview?.agentKeys || []).find((a) => a.name === name) || { name });
  const draw = () => { if (skills) paint(root, view()); };

  const loadUses = () => Promise.all(USES.map((url) => ui.load(url, () => { uses = usesFrom(USES.map(ui.peek)); draw(); }))).catch(() => {});
  const loadSkills = () => ui.load(SKILLS, (got) => { skills = got.skills || []; draw(); });
  const loadOverview = () => ui.load(OVERVIEW, (got) => { overview = got; draw(); }).catch(() => {});

  acts(root, {
    add: () => ui.go(ask.q.trim() ? `#skills/add?q=${encodeURIComponent(ask.q.trim())}` : '#skills/add'),
    'more-used': () => { more.used = true; draw(); },
    'more-other': () => { more.other = true; draw(); },
  });
  await Promise.all([loadSkills(), loadOverview(), loadUses()]);

  let usesAt = Date.now();
  return {
    refresh(kinds) {
      if (kinds.has('all') || kinds.has('skills') || kinds.has('apps')) loadSkills(); // a skill that an agent saves comes as a change of the apps
      if (kinds.has('all') || kinds.has('agents') || kinds.has('apps')) loadOverview();
      if (Date.now() - usesAt > 15000) { usesAt = Date.now(); loadUses(); }
    },
    route: () => false,
    shown: sayNow,
  };
}
