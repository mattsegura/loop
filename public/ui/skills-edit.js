// The editor of a skill (#skills/<id>/edit), and a new skill (#skills/add/write): its name, when an agent uses it,
// what the agent does. The head of the file stays as it is, but for the name and the description.
import { PRIVATE, acts, btn, busy, confirmIn, face, h, icon, need, paint, sheet, tile, when } from './kit.js';
import { bodyOf, hasHead, headOf, setBody, setHead, splitTitle } from './skills-file.js';
import { makeParts } from './skills-needs.js';
import { SKILLS, hrefOf, idFor, isCore, markSeen, niceName, saveProblem, sayNext } from './skills-text.js';

const PLAIN_OVER = 60000; // a longer text has no bold headings while the person types
const focus = matchMedia('(pointer: fine)').matches ? h` data-focus` : ''; // on a phone the keyboard would take half of the page

const kept = new Map(); // a text that was not saved, for the next time the editor opens: id → { name, when, what, parts }
let draft = null; // the start of a new skill: { name, description, content, files, from, saved }
/** Opens the editor for a new skill: startNew(ui, { name, description, content, files, from, saved }). `content` can have a head; `from` is the link that it is from; saved() runs when it is saved. */
export function startNew(ui, start = {}) {
  draft = start;
  ui.go('#skills/add/write');
}

export default async function page(root, ui, route) {
  const isNew = route.path[0] === 'add';
  const url = `${SKILLS}/${encodeURIComponent(route.path[0])}`;
  ui.back('Skills', '#skills');
  let file = ''; // the text of SKILL.md that the person started from
  let base = null; // { name, when, what, title } of that text (title: its first line, when that is only the name)
  let skill = null;
  let other = null; // the skill as another one saved it in the meantime
  let wrong = {};
  let secret = false; // there is a key in it
  let keeps = false; // Loop keeps the old text
  let done = false;
  const parts = makeParts(root, ui, { draw: () => draw() });

  const form = () => root.querySelector('form');
  const read = () => ({ name: form().elements.name.value.trim(), when: form().elements.when.value.replace(/\s+/g, ' ').trim(), what: form().elements.what.value });
  const dirty = () => {
    if (done || !base || !form()) return false;
    const now = read();
    return now.name !== base.name || now.when !== base.when || now.what.trim() !== base.what.trim() || parts.changed();
  };

  function start(text, name, description) {
    const head = headOf(text);
    const called = name || head.name;
    const { title, rest } = splitTitle(bodyOf(text), called);
    file = text;
    base = { name: niceName(called), when: String(description ?? head.description).replace(/\s+/g, ' ').trim(), what: rest.trimEnd(), title };
  }

  /* ---------- the page ---------- */

  /** The text under the field: the same letters, with its headings bold. The field on top has clear letters. */
  function shade(text) {
    let code = false;
    return h`${text.split('\n').map((line) => {
      if (/^\s*(```|~~~)/.test(line)) code = !code;
      const head = code ? null : /^(#{1,6}\s+)(.*)$/.exec(line);
      return h`${head ? h`<em>${head[1]}</em><b>${head[2]}</b>` : line}${'\n'}`;
    })}`;
  }
  const label = (text, name, box) => h`<div class="FD"><label><span>${text}</span>${box}</label>${wrong[name] ? h`<p class="er" role="alert">${wrong[name]}</p>` : ''}</div>`;

  function view(now) {
    const by = other?.addedBy?.kind === 'agent' ? other.addedBy.name || 'An agent' : '';
    return sheet({
      title: isNew ? 'A new skill' : base.name,
      body: h`<form class="P skl-f" novalidate>
        <div class="skl-fb">
          ${label('Name', 'name', h`<span class="IN ${wrong.name ? 'er' : ''}"><input name="name" value="${now.name}" maxlength="80" autocomplete="off" placeholder="Weekly report"${isNew ? focus : ''}></span>`)}
          ${label('When should an agent use it?', 'when', h`<span class="IN skl-when ${wrong.when ? 'er' : ''}"><textarea name="when" rows="1" maxlength="1024" autocomplete="off" placeholder="When I ask for the report of the week">${now.when}</textarea></span>`)}
          ${label('What should the agent do?', 'what', h`<span class="IN ta skl-ed ${now.what.length > PLAIN_OVER ? 'plain' : ''} ${wrong.what ? 'er' : ''}"><span class="skl-ed-u ${PRIVATE}" aria-hidden="true">${shade(now.what)}</span><textarea name="what" autocapitalize="sentences" placeholder="1. Read what we did this week.
2. Write it in five short lines.
3. Send it to me."${isNew ? '' : focus}>${now.what}</textarea></span>`)}
          ${parts.view()}
          ${secret ? need({ lead: tile('key', 'wb'), title: 'There is a key in it', sub: 'Each agent could read it.', end: btn('Put it in the Vault', { act: 'to-vault', size: 'sm' }) }) : ''}
          ${other ? need({ lead: by ? face({ name: by }, 'mb') : icon('user'), title: by ? `${by} changed this skill, too` : 'You changed this skill in another window', sub: `${when(other.importedAt)}. Which one stays?`, end: h`<span class="BS">${btn('Mine', { act: 'mine', size: 'sm' })}${btn(by ? `From ${by}` : 'The other one', { act: 'theirs', kind: 'o', size: 'sm' })}</span>` }) : ''}
        </div>
        <div class="PF"><span>${isNew ? 'Your agents can use it at once.' : keeps ? 'Loop keeps the old version.' : ''}</span>${btn('Cancel', { act: 'cancel', kind: 'g z' })}${btn('Save', { type: 'submit' })}</div>
      </form>`,
    });
  }
  function draw(now = form() ? read() : base) {
    if (!now) return; // the skill is not here yet
    paint(root, view(now));
    parts.drawn();
    fit();
  }
  /** The fields grow with their text. */
  function fit() {
    const line = form()?.elements.when;
    if (!line?.offsetParent) return;
    line.style.height = 'auto';
    line.style.height = `${line.scrollHeight}px`;
  }
  function mirror() {
    const area = form().elements.what;
    const plain = area.value.length > PLAIN_OVER;
    area.parentElement.classList.toggle('plain', plain);
    if (plain) area.parentElement.querySelector('.skl-ed-u').textContent = `${area.value}\n`;
    else paint(area.parentElement.querySelector('.skl-ed-u'), shade(area.value));
  }

  /* ---------- saving ---------- */

  function check(now) {
    wrong = {};
    if (!now.name) wrong.name = 'Give it a name.';
    if (!now.when && (isNew || base.when)) wrong.when = 'Say when to use it. An agent reads this line first.';
    if (!now.what.trim()) wrong.what = 'Say what the agent should do.';
    const first = Object.keys(wrong)[0];
    draw();
    if (first) form().elements[first].focus();
    return !first;
  }
  /** The whole text of the file, with what the person changed in it. */
  function textOf(now) {
    const named = now.name !== base.name;
    const body = base.title ? `${named ? `# ${now.name}` : base.title}\n\n${now.what}` : now.what;
    if (!hasHead(file)) return body;
    const had = headOf(file);
    const head = {};
    if (named || !had.name) head.name = now.name;
    if (now.when && (now.when !== base.when || !had.description)) head.description = now.when;
    const same = now.what.trim() === base.what.trim() && !(named && base.title);
    return same ? setHead(file, head) : setBody(setHead(file, head), body);
  }
  async function save({ mine = false } = {}) {
    const now = read();
    if (!check(now)) return;
    await busy(form().querySelector('[type=submit]'), async () => {
      try {
        const body = { name: now.name, description: now.when, content: textOf(now) };
        secret = false;
        let got;
        if (isNew) got = await ui.send('POST', SKILLS, { ...body, ...parts.body(), ...idFor(now.name), ...(draft?.from ? { from: draft.from } : {}), ...(draft?.profiles ? { profiles: draft.profiles } : {}) });
        else {
          const there = mine ? null : (await ui.api(url)).skill;
          if (there && there.content !== file) { other = there; draw(); return; }
          got = await ui.send('PATCH', url, { ...(hasHead(file) ? { content: body.content } : body), ...parts.body() });
        }
        done = true;
        if (isNew) draft?.saved?.();
        draft = null;
        markSeen(ui, got.skill);
        if (!isNew) await ui.fresh(url).catch(() => {}); // so that its page does not show the old text first
        sayNext(() => ui.toast(isNew ? `${niceName(now.name)} is ready for your agents` : 'Saved'));
        ui.go(hrefOf(got.skill));
      } catch (err) {
        const text = saveProblem(err);
        if (err.data?.code === 'SECRET_IN_SKILL') { secret = true; draw(); form().querySelector('[data-act=to-vault]').focus(); } else if (/name/.test(text)) { wrong = { name: text }; draw(); form().elements.name.focus(); } else ui.toast(text, { kind: 'err' });
      }
    });
  }

  /** The keys in the text go to the Vault, and the text gets their names. Then it saves. */
  async function keysToVault(hit) {
    const now = read();
    const files = parts.texts();
    try {
      const { texts } = await busy(hit, () => ui.send('POST', `${SKILLS}/keys`, { texts: [now.what, now.when, now.name, ...files.map((file) => file.text)], skill: now.name, profiles: skill?.profiles || draft?.profiles }));
      parts.put(files.map((file, i) => ({ ...file, text: texts[3 + i] })));
      secret = false;
      draw({ ...now, what: texts[0], when: texts[1], name: texts[2] });
      for (const [name, text] of [['what', texts[0]], ['when', texts[1]], ['name', texts[2]]]) form().elements[name].value = text; // paint() leaves the field that the person is in
      mirror();
      fit();
      await save();
    } catch (err) { ui.toast(err.message, { kind: 'err' }); }
  }

  /* ---------- a person who leaves with a text that is not saved ---------- */

  let to = '';
  async function onLeave(e) {
    const hash = new URL(e.destination.url).hash;
    if (!e.hashChange || !e.cancelable || hash === location.hash || !dirty()) return;
    e.preventDefault();
    const asks = to !== '';
    to = hash || '#home';
    if (asks) return;
    const leave = await confirmIn(form(), { text: 'Your changes are not saved.', yes: 'Leave', no: 'Stay' });
    const next = to;
    to = '';
    if (!leave) return;
    done = true;
    ui.go(next);
  }
  const onClose = (e) => { if (dirty()) e.preventDefault(); };
  window.navigation?.addEventListener('navigate', onLeave);
  window.addEventListener('beforeunload', onClose);
  ui.onLeave(() => {
    window.navigation?.removeEventListener('navigate', onLeave);
    window.removeEventListener('beforeunload', onClose);
    if (dirty()) kept.set(route.path[0], { ...read(), parts: parts.keep() }); // a browser that cannot ask first
  });

  /* ---------- keys ---------- */

  root.addEventListener('submit', (e) => { e.preventDefault(); save(); });
  root.addEventListener('input', (e) => {
    if (wrong[e.target.name]) { delete wrong[e.target.name]; draw(); }
    if (e.target.name === 'what') mirror();
    if (e.target.name === 'when') fit();
  });
  root.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && (e.key === 's' || e.key === 'Enter')) { e.preventDefault(); save(); return; }
    if (e.key !== 'Enter' || e.isComposing || e.shiftKey || e.altKey) return;
    if (e.target.name === 'name' || e.target.name === 'when') { e.preventDefault(); form().elements[e.target.name === 'name' ? 'when' : 'what'].focus(); }
    if (e.target.name === 'what') nextStep(e);
  });
  /** Enter in a list starts the next step: "1." then "2.", and "-" then "-". Enter in an empty step ends the list. */
  function nextStep(e) {
    const { value, selectionStart: at, selectionEnd: end } = e.target;
    const top = value.lastIndexOf('\n', at - 1) + 1;
    const got = /^(\s*)(?:(\d+)([.)])|([-*]))(\s+)(.*)$/.exec(value.slice(top, at));
    if (!got || at !== end) return;
    e.preventDefault();
    if (got[6].trim()) document.execCommand('insertText', false, `\n${got[1]}${got[2] ? `${Number(got[2]) + 1}${got[3]}` : got[4]}${got[5]}`);
    else {
      e.target.setSelectionRange(top, at);
      document.execCommand(value[at] === '\n' || at === value.length ? 'delete' : 'insertText', false, '');
    }
  }

  acts(root, {
    ...parts.acts,
    'to-vault': keysToVault,
    cancel: () => ui.go(isNew ? '#skills/add' : `#skills/${encodeURIComponent(route.path[0])}`),
    mine: () => { other = null; draw(); save({ mine: true }); },
    theirs: () => { skill = other; other = null; start(skill.content, skill.name, skill.description); parts.load(skill); draw(base); },
  });

  /* ---------- the start ---------- */

  if (isNew) {
    const from = draft || {};
    start(from.content || '', from.name, from.description);
  } else {
    let got;
    try { got = await ui.fresh(url); } catch (err) {
      if (err.status !== 404) throw err;
    }
    if (!got || isCore(got.skill)) { location.replace(`#skills/${encodeURIComponent(route.path[0])}`); return null; }
    skill = got.skill;
    start(skill.content, skill.name, skill.description);
    ui.api(`${url}/versions`).then(() => { keeps = true; draw(); }, () => {});
    markSeen(ui, skill);
  }
  ui.title(isNew ? 'A new skill' : base.name);
  parts.load(isNew ? null : skill, { needs: draft?.needs, files: draft?.files, kept: kept.get(route.path[0])?.parts });
  draw(kept.get(route.path[0]) || base);
  kept.delete(route.path[0]);
  return {
    async refresh(kinds) {
      if (isNew || done || dirty() || !(kinds.has('all') || kinds.has('skills'))) return;
      const got = await ui.fresh(url);
      if (done || dirty() || got.skill.content === file) return;
      start(got.skill.content, got.skill.name, got.skill.description);
      parts.load(got.skill);
      draw(base);
    },
    route: () => false,
    busy: dirty,
    shown: () => {
      fit();
      if (!isNew) form().elements.what.setSelectionRange(0, 0);
    },
  };
}
