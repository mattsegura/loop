// A yes or no in place, not in a pop-up: the actions of a row give way to one line that asks, and come back after.
// Used where Settings removes or ends something (Team, People). Resolves true for yes, false for no or Escape.

let seq = 0;

/**
 * `host` is the element that holds the actions (it hides while the question is open). `message` says what
 * happens; `yes` and `no` are the two buttons. The question is a sibling of `host` of the same kind, so a
 * list item stays a list item.
 */
export function confirmHere(host, { message = '', yes = 'Remove', no = 'Keep', danger = true } = {}) {
  return new Promise((resolve) => {
    if (!host?.isConnected) return resolve(false);
    const back = document.activeElement instanceof HTMLElement && host.contains(document.activeElement) ? document.activeElement : null;
    const ask = document.createElement(host.tagName === 'LI' ? 'li' : 'div');
    const id = `ch-msg-${++seq}`;
    ask.className = 'ch-ask';
    ask.setAttribute('role', 'group');
    ask.setAttribute('aria-labelledby', id);
    const msg = document.createElement('p');
    msg.className = 'ch-msg';
    msg.id = id;
    msg.textContent = message;
    const acts = document.createElement('div');
    acts.className = 'pp-acts';
    const noBtn = document.createElement('button');
    noBtn.type = 'button';
    noBtn.className = 'pp-soft';
    noBtn.textContent = no;
    const yesBtn = document.createElement('button');
    yesBtn.type = 'button';
    yesBtn.className = `pp-soft${danger ? ' is-no' : ''}`;
    yesBtn.textContent = yes;
    acts.append(noBtn, yesBtn);
    ask.append(msg, acts);
    host.hidden = true;
    host.after(ask);
    let done = false;
    const finish = (answer) => {
      if (done) return;
      done = true;
      ask.remove();
      host.hidden = false;
      if (!answer && back?.isConnected) back.focus({ preventScroll: true });
      resolve(answer);
    };
    noBtn.addEventListener('click', (e) => { e.stopPropagation(); finish(false); });
    yesBtn.addEventListener('click', (e) => { e.stopPropagation(); finish(true); });
    ask.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape') return;
      e.preventDefault();
      e.stopPropagation();
      finish(false);
    });
    noBtn.focus({ preventScroll: true });
  });
}
