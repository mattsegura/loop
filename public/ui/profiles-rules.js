// "Which app for which job", in the page of a profile: "For email, use Gmail Work". Each agent of the profile
// gets these rules when it starts. The rules of General hold in each profile that has no rule for the same job.
import { btn, busy, field, h, lk } from './kit.js';
import { accountTag } from './profiles-parts.js';
import { GENERAL } from './facts.js';

const JOBS = ['Email', 'Calendar', 'Web search', 'A website where I am signed in', 'Files', 'Code', 'Payments', 'Pictures'];
const VERB = /^(answer|ask|book|browse|build|buy|check|create|draw|edit|find|fix|get|make|open|pay|post|read|run|send|write)\s/i; // "To read a web page, use …"
const low = (job) => (/^.[A-Z]/.test(job) ? job : job.charAt(0).toLowerCase() + job.slice(1)); // "SEO" stays "SEO"
const same = (a, b) => String(a).trim().toLowerCase() === String(b).trim().toLowerCase();

/** id, name(): the profile. rules(): the answer of GET /api/defaults. apps(): each app, with `mine`, its accounts in this profile. */
export function makeRules(ui, { id, name, rules, apps, overview, look, draw }) {
  let form = null; // the rule that the person writes: { id, job, target, note }

  const mine = () => rules().filter((r) => (id === GENERAL ? !r.profile : r.profile === id));
  const others = () => (id === GENERAL ? [] : rules().filter((r) => !r.profile && !mine().some((m) => same(m.job, r.job))));
  const nameOf = (app, account) => [app.name, accountTag(account, overview())].filter(Boolean).join(' ');
  /** The account that a rule names (by its id or by its name): { id, text }. */
  function useOf(target) {
    for (const app of apps()) {
      const account = app.accounts.find((a) => same(a.id, target) || same(a.name, target));
      if (account) return { id: account.id, text: nameOf(app, account) };
    }
    return { id: target, text: target };
  }
  const text = (r) => `${VERB.test(r.job) ? 'To' : 'For'} ${low(r.job)}, use ${useOf(r.target).text}`;
  const body = (r) => ({ ...(r.id ? { id: r.id } : {}), job: r.job, target: r.target, ...(r.note ? { note: r.note } : {}), ...(id === GENERAL ? {} : { profile: id }) });

  function write() {
    const all = apps();
    const here = all.some((app) => app.mine.length) ? all.filter((app) => app.mine.length).map((app) => ({ ...app, accounts: app.mine })) : all;
    const options = here.flatMap((app) => app.accounts.map((a) => [a.id, nameOf(app, a)]));
    const chosen = form.target ? useOf(form.target) : { id: '', text: '' };
    if (chosen.id && !options.some(([key]) => key === chosen.id)) options.push([chosen.id, chosen.text]);
    return h`<form class="pf-rule" data-key="form" data-form="rule"><div class="GR c2 m1"><div class="FD"><label><span>For which job?</span><span class="IN"><input name="job" list="pf-jobs" value="${form.job}" placeholder="Email" maxlength="80" required autocomplete="off"></span></label></div>${field({ label: 'Use which app?', name: 'target', value: chosen.id, options: [['', 'Choose an app'], ...options], required: true })}</div><datalist id="pf-jobs">${JOBS.map((j) => h`<option value="${j}"></option>`)}</datalist>${field({ label: 'What else should they know?', name: 'note', value: form.note || '', placeholder: 'For example: only for customers', max: 200 })}<div class="fx mt">${btn('Save', { type: 'submit' })}${btn('Cancel', { act: 'rule-no', kind: 'g' })}</div></form>`;
  }
  function focus(what) {
    const el = document.querySelector(`.pf-op ${what}`);
    el?.focus({ preventScroll: true });
    (el?.form || el)?.scrollIntoView({ block: 'nearest' });
  }
  const line = (r, own) => h`<div class="KV nb pf-line" data-key="${r.id}"><div class="T wr"><b class="${own ? '' : 'pf-mut'}">${text(r)}</b><s>${!own ? 'This is a rule of General.' : r.note || (id === GENERAL ? 'Every agent does this.' : `Every agent in ${name()} does this.`)}</s></div>${own ? h`${lk('Change', 'rule-change', { kind: 'm', data: { id: r.id } })}${lk('Remove', 'rule-remove', { kind: 'm', data: { id: r.id } })}` : ''}</div>`;

  return {
    count: () => mine().length,
    closed: () => { form = null; },
    html: () => h`<div class="OP pf-op">${mine().map((r) => (form?.id === r.id ? write() : line(r, true)))}${others().map((r) => line(r, false))}${!form
      ? h`<div class="KV nb" data-key="add">${apps().length ? lk('Add a rule', 'rule-add') : h`<a class="lk" href="#add">Add an app first</a>`}${mine().length || others().length ? '' : h`<span class="Q">For example: for email, use Gmail Work.</span>`}</div>`
      : form.id ? '' : write()}</div>`,
    acts: {
      'rule-add': () => { form = { job: '', target: '', note: '' }; draw(); focus('[name=job]'); },
      'rule-change': (hit) => { form = { ...mine().find((r) => r.id === hit.dataset.id) }; draw(); focus('[name=job]'); },
      'rule-no': () => { form = null; draw(); focus('[data-act=rule-add]'); },
      'rule-remove': (hit) => busy(hit, async () => {
        const rule = mine().find((r) => r.id === hit.dataset.id);
        const back = async () => {
          try { await ui.send('POST', '/api/defaults', body(rule)); ui.toast('It is back'); await look(); } catch (err) { ui.toast(err.message, { kind: 'err' }); }
        };
        try {
          await ui.send('DELETE', `/api/defaults/${encodeURIComponent(rule.id)}`);
          ui.toast('The rule is gone', { undo: back });
          await look();
          focus('[data-act=rule-add]');
        } catch (err) { ui.toast(err.message, { kind: 'err' }); }
      }),
    },
    submit: (el) => busy(el.querySelector('[type=submit]'), async () => {
      const value = (what) => el.elements[what].value.trim();
      try {
        await ui.send('POST', '/api/defaults', body({ id: form?.id, job: value('job'), target: value('target'), note: value('note') }));
        form = null;
        await look();
        focus('[data-act=rule-add]');
      } catch (err) { ui.toast(err.message, { kind: 'err' }); }
    }),
  };
}
