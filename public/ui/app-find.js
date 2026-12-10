// The field at the top of a page that finds: all apps, the apps of a hub, the tools of an app.

/**
 * const ask = finder(root, ui, { q, changed, first })
 *   ask.q          what is in the field
 *   ask.set(text)  puts a text in it
 * changed() runs at each change. Enter clicks the first thing that fits `first` (a CSS selector). Escape and the
 * X empty the field. ⌘K goes to it: the field says so.
 */
export function finder(root, ui, { q = '', changed, first = '' }) {
  const input = () => root.querySelector('[data-ask]');
  const ask = {
    q,
    set(text) {
      ask.q = text;
      if (input()) input().value = text;
      changed();
    },
  };
  const isAsk = (e) => e.target instanceof Element && e.target.matches('[data-ask]');
  root.addEventListener('input', (e) => { if (isAsk(e)) { ask.q = e.target.value; changed(); } });
  root.addEventListener('keydown', (e) => {
    if (!isAsk(e) || e.isComposing) return;
    if (e.key === 'Enter' && ask.q.trim() && first) { e.preventDefault(); root.querySelector(first)?.click(); }
    if (e.key === 'Escape' && ask.q) { e.preventDefault(); ask.set(''); }
  });
  root.addEventListener('click', (e) => {
    if (!(e.target instanceof Element) || !e.target.closest('[data-act=ask-clear]')) return;
    ask.set('');
    input()?.focus();
  });
  const onKey = (e) => {
    if (!(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey || e.key.toLowerCase() !== 'k' || !input()) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    input().focus();
    input().select();
  };
  window.addEventListener('keydown', onKey, true);
  ui.onLeave(() => window.removeEventListener('keydown', onKey, true));
  return ask;
}
