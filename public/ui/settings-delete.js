// Settings, You: "Delete your Loop". It opens in place and goes in three steps, so that nobody does it by mistake:
// what goes, the PIN (or the password), and a word that the person types. A sign-in brings the Loop back
// (getin.js, deletedLoop). The server asks for all of it again at the end: lib/routes/delete-loop.mjs.
import { btn, field, h, lk, names, plural, PRIVATE } from './kit.js';
import { askPin } from './pin.js';
import { foot, say } from './settings-parts.js';

const URL = '/api/auth/delete-loop';
const codeOf = (err) => err?.data?.code || '';
/** The sign-in page says what happened, for some minutes (getin.js). */
const SAID = 'loop.deleted';

/** "40 accounts, 24 skills and 13 notes go, and your 5 agents stop at once." */
function whatGoes({ accounts, skills, notes, secrets, agents }) {
  const all = [[accounts, 'account'], [skills, 'skill'], [notes, 'note'], [secrets, 'secret']].filter(([n]) => n);
  const go = all.length === 1 && all[0][0] === 1 ? 'goes' : 'go';
  const stop = agents ? `${agents === 1 ? 'your agent stops' : `your ${agents} agents stop`} at once` : '';
  if (!all.length) return stop ? `${stop[0].toUpperCase()}${stop.slice(1)}.` : '';
  return `${names(all.map(([n, word]) => plural(n, word)), 4)} ${go}${stop ? `, and ${stop}` : ''}.`;
}

export function deleteLoop(app) {
  const { ui } = app;
  let step = ''; // ask, password, word, signin
  let look = null; // what goes, and what Loop asks for
  let proof = ''; // the PIN or the password: here only, and only until the end
  let bad = '';
  // With an account, the Loop of this computer itself is a folder on the computer.
  const can = () => !(ui.inAccount() && ui.auth.workspace === 'local');
  const go = (next, problem = '') => { step = next; bad = problem; if (!next) proof = ''; app.draw(); };
  const keep = btn('Keep it', { act: 'loop-keep', kind: 'g', size: 'sm' });
  const line = (body) => h`<div class="KV set-tall" data-key="loop-delete">${body}</div>`;

  /** Is it the right PIN or password, or a new sign-in? */
  const check = async (password) => {
    await ui.send('POST', URL, { password });
    proof = password || '';
    return true;
  };

  return {
    view: () => {
      if (step === 'ask' && look.planRuns) {
        return line(say({ icon: 'receipt', tone: 'wb', title: 'End your plan first', text: 'Else you pay for a Loop that is gone.', end: h`${btn('Your plan', { href: '#settings/plan', size: 'sm' })}${btn('Cancel', { act: 'loop-keep', kind: 'g', size: 'sm' })}` }));
      }
      if (step === 'ask') {
        return line(h`${say({ icon: 'trash', tone: 'nb', title: 'Delete your Loop?', text: h`${whatGoes(look.goes)} You can bring it back for 30 days. <a class="lk" href="#settings/data">Download your data first</a>` })}
          <div class="BS set-ask">${keep}${btn('Go on', { act: 'loop-go', kind: 'rd', size: 'sm' })}</div>`);
      }
      if (step === 'signin') {
        return line(say({ icon: 'login', title: "Confirm it's you", text: 'Sign in again, then come back here in less than 10 minutes.', end: h`${btn('Sign in again', { act: 'sign-out', size: 'sm' })}${btn('Cancel', { act: 'loop-keep', kind: 'g', size: 'sm' })}` }));
      }
      if (step === 'password' || step === 'word') {
        const word = step === 'word';
        return line(h`<form class="set-fm ${PRIVATE}" data-form="loop-delete" data-key="loop-${step}" novalidate>
          ${say({ icon: 'trash', tone: 'nb', title: 'Delete your Loop?', text: word ? 'This is the last step.' : 'Loop must know that it is you.' })}
          ${word ? field({ label: 'Type the word delete', name: 'value', error: bad, data: { focus: true } }) : field({ label: 'Your password', name: 'value', type: 'password', auto: 'current-password', error: bad, data: { focus: true } })}
          <div class="BS">${btn(word ? 'Delete your Loop' : 'Go on', { type: 'submit', kind: 'rd', size: 'sm' })}${keep}</div></form>`);
      }
      return foot(lk('Sign out', 'sign-out', { kind: 'm' }), can() ? lk('Delete your Loop', 'loop-delete', { kind: 'rd' }) : '');
    },
    stop: () => { step = ''; proof = ''; bad = ''; },
    open: () => Boolean(step),
    close: () => go(''),
    acts: {
      'loop-delete': (hit) => app.busy(hit, async () => {
        try {
          look = await ui.fresh(URL);
          go('ask');
        } catch (err) { ui.toast(err.message, { kind: 'err' }); }
      }),
      'loop-keep': () => go(''),
      'loop-go': async (hit) => {
        try {
          if (look.asks === 'password') { go('password'); return; }
          const done = look.asks === 'pin' ? await askPin(app.panel(), ui, { onPin: check }) : await app.busy(hit, check);
          if (done) go('word');
        } catch (err) {
          if (codeOf(err) === 'fresh_sign_in') go('signin');
          else ui.toast(err.message, { kind: 'err' });
        }
      },
    },
    forms: {
      'loop-delete': async (form) => {
        const { value } = form.elements.value;
        const button = form.querySelector('[type=submit]');
        if (step === 'password') {
          if (!value) { go('password', 'Type your password.'); return; }
          try {
            await app.busy(button, () => check(value));
            go('word');
          } catch (err) { go('password', err.message); }
          return;
        }
        if (value.trim().toLowerCase() !== 'delete') { go('word', 'Type delete to go on.'); return; }
        try {
          await app.busy(button, () => ui.send('POST', URL, { password: proof, word: value }));
        } catch (err) { go('word', err.message); return; }
        proof = '';
        try { sessionStorage.setItem(SAID, String(Date.now())); } catch { /* the sign-in page says nothing then */ }
        ui.signOut();
      },
    },
  };
}
