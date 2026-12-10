// What agents saved lately (#skills?new=1): the skills that the person did not look at yet. A skill that an agent
// saves is there at once; here the person keeps it, changes it, or puts the old one back.
import { PRIVATE, acts, btn, busy, chip, empty, face, h, lk, paint, sheet } from './kit.js';
import { changesIn, compare, compareView, plainOf, skillText } from './skills-file.js';
import { OVERVIEW, SKILLS, apiOf, capital, dayOf, hrefOf, inWords, markSeen, newsOf, sayNow, textBefore, titleOf } from './skills-text.js';
import { remove } from './undo.js';

const CARDS = 8; // at a time

export default async function page(root, ui) {
  ui.back('Skills', '#skills');
  let news = null; // rows of the list, the newest first
  const whole = new Map(); // id → { skill (with its text), versions (null = this Loop keeps none) }
  let agents = ui.peek(OVERVIEW)?.agentKeys || [];

  /** { was } = the text before. No `was` and `sure`: the agent made this skill. */
  function changeOf(skill) {
    const { versions } = whole.get(skill.id);
    return { was: versions ? textBefore(versions, skill) : null, sure: Boolean(versions) };
  }
  function card(row) {
    const { skill } = whole.get(row.id);
    const { was, sure } = changeOf(skill);
    const agent = agents.find((a) => a.name === row.addedBy.name) || { name: row.addedBy.name || 'An agent' };
    const lines = was ? compare(plainOf(was), plainOf(skill)) : [];
    const changed = was && changesIn(lines).places > 0;
    const data = { id: row.id };
    return h`<div class="P" data-key="${row.id}">
      <div class="PH">${face(agent, 'skl-f44')}<div class="T wr"><b>${agent.name} ${was ? 'changed' : sure ? 'added' : 'saved'} “${titleOf(skill)}”</b><s>${[dayOf(skill.importedAt), skill.description].filter(Boolean).join('. ')}</s></div>${was ? chip('Change') : sure ? chip('New') : ''}</div>
      ${changed ? compareView(lines) : h`<div class="skl-card"><div class="skl-md ${PRIVATE}">${skillText(skill.content, { title: skill.name })}</div></div>`}
      <div class="PF">${lk('Edit it first', 'edit', { kind: 'm', data })}${sure ? btn('No', { act: 'no', kind: 'g z', data }) : h`<span class="z"></span>`}${btn('Keep it', { act: 'keep', data })}</div>
    </div>`;
  }
  function view() {
    const ready = news.filter((s) => whole.has(s.id)).slice(0, CARDS);
    if (!news.length) return sheet({ title: '', body: empty({ icon: 'check', title: 'You looked at all of them', text: 'What your agents save next shows here.', action: btn('All skills', { href: '#skills' }) }) });
    const who = [...new Set(news.map((s) => s.addedBy.name))];
    return sheet({
      title: `${who.length === 1 && who[0] ? who[0] : 'Your agents'} saved ${news.length === 1 ? 'one skill' : `${inWords(news.length)} skills`}`,
      body: h`<div class="skl-cards">${ready.map(card)}</div>${news.length > ready.length ? h`<p class="Q c">${capital(inWords(news.length - ready.length))} more</p>` : ''}`,
    });
  }
  const draw = () => paint(root, view());

  /** The text and the older texts of the cards on the page. */
  async function load() {
    news = newsOf((await ui.fresh(SKILLS)).skills);
    await Promise.all(news.slice(0, CARDS).map(async (s) => {
      if (whole.get(s.id)?.skill.importedAt === s.importedAt) return;
      const [one, old] = await Promise.all([ui.api(apiOf(s)), ui.api(`${apiOf(s)}/versions`).catch(() => null)]);
      whole.set(s.id, { skill: one.skill, versions: old?.versions || null });
    }));
    if (ui.isCurrent()) draw();
  }
  const of = (hit) => whole.get(hit.dataset.id).skill;
  function answered(skill) {
    markSeen(ui, skill);
    return load();
  }
  async function no(hit) {
    const skill = of(hit);
    const { was } = changeOf(skill);
    const { versions } = whole.get(skill.id);
    await busy(hit, async () => {
      try {
        if (!was) { await remove(ui, apiOf(skill), { text: `${titleOf(skill)} is gone`, after: load }); return; }
        const put = (id) => ui.send('POST', `${apiOf(skill)}/versions/${encodeURIComponent(id)}/restore`);
        await put(was.id);
        const now = versions.find((v) => v.current);
        ui.toast('The old one is back', now ? { undo: () => put(now.id).then(load, (err) => ui.toast(err.message, { kind: 'err' })) } : {});
        await answered(skill);
      } catch (err) { ui.toast(err.message, { kind: 'err' }); }
    });
  }

  acts(root, {
    keep: (hit) => answered(of(hit)),
    no,
    edit: (hit) => ui.go(`${hrefOf(of(hit))}/edit`),
  });
  await Promise.all([load(), ui.load(OVERVIEW, (got) => { agents = got.agentKeys || []; })]);
  return {
    refresh(kinds) { if (kinds.has('all') || kinds.has('skills') || kinds.has('apps')) load().catch(() => {}); },
    route: () => false,
    shown: sayNow,
  };
}
