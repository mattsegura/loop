// Add: the one field that adds and finds (#add), and the page of an app on its way into Loop (#add/<account id>).
//   add-ask.js      the field (#add, #add?q=mail): what is typed (find.js) and what is pasted (add-paste.js)
//   add-works.js    the sign-ins that run: addApp() and signInAgain() start one from any page
//   add-account.js  the page of one: it waits, it works, it has a problem, it wants a key
//   add-found.js    what the agents of this computer have already (#add/found)
//   add-own.js      your own server, API or command (#add/own)
import { frame } from './shell.js';

export { addApp, signInAgain } from './add-works.js';

// A phone opens its keyboard only in the tap itself: a small field takes the focus until the field of Add is there.
document.addEventListener('click', ({ target }) => {
  if (!(target instanceof Element) || !target.closest('a[href="#add"]') || !matchMedia('(hover: none)').matches) return;
  const hold = Object.assign(document.createElement('input'), { className: 'sr-only', ariaLabel: 'What do you need?' });
  hold.style.fontSize = '16px';
  document.body.append(hold);
  hold.focus({ preventScroll: true });
  setTimeout(() => hold.remove(), 1500);
});

const VIEWS = {
  ask: () => import('./add-ask.js'),
  found: () => import('./add-found.js'),
  own: () => import('./add-own.js'),
  account: () => import('./add-account.js'),
};
const viewOf = ({ sub }) => ({ undefined: 'ask', '': 'ask', found: 'found', added: 'found', own: 'own' }[sub] || 'account');

export default async function page(root, ui, route) {
  let view = null; // what is on screen: { kind, refresh, route, busy, shown, destroy }
  let turn = 0;
  let seen = false; // the page is on screen
  let isReady = false; // an app works now: the menu shows Home and the +, not the X

  function menu() {
    if (seen) frame({ nav: isReady ? 'home' : 'add', back: ui.backLink || null, close: ui.lastPlace() });
  }
  const tools = { ready(on) { if (on !== isReady) { isReady = on; menu(); } } };

  async function show(next) {
    const mine = (turn += 1);
    const kind = viewOf(next);
    const { default: make } = await VIEWS[kind]();
    const box = document.createElement('div');
    const made = await make(box, ui, next, tools);
    if (mine !== turn || !ui.isCurrent()) { made?.destroy?.(); return; }
    if (!made) { // nothing has this address
      history.replaceState(null, '', '#add');
      await show({ ...next, sub: '', path: [], params: new URLSearchParams(), hash: '#add' });
      return;
    }
    view?.destroy?.();
    view = { ...made, kind };
    if (kind !== 'account') tools.ready(false);
    root.replaceChildren(box);
    if (seen) arrived();
  }
  function arrived() {
    menu();
    window.scrollTo(0, 0);
    (root.querySelector('[data-focus]') || root.querySelector('.sh-h'))?.focus({ preventScroll: true });
    view.shown?.();
  }

  await show(route);
  return {
    refresh: (kinds) => view?.refresh?.(kinds),
    route(next) {
      if (!view?.route?.(next)) show(next).catch((err) => ui.toast(err.message, { kind: 'err' }));
      return true;
    },
    busy: () => view?.busy?.() === true,
    shown() {
      seen = true;
      menu();
      view?.shown?.();
      VIEWS.account().catch(() => {}); // the page that waits is here before the click
    },
    destroy() { turn += 1; view?.destroy?.(); },
  };
}
