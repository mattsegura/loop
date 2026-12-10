// The panel of a page where Loop waits for an agent or a computer: the loader, the words under it, and a foot.
import { el, h, paint } from './kit.js';
import { infinity, setInfinity, startInfinity } from './loader.js';

/** waitPanel({ logo, name }) → { el, draw({ state, body, foot }), start() }. state: loading, done, error, idle, or '' for no loader. */
export function waitPanel({ logo = '', name = '' }) {
  const box = el(h`<div class="P ag-wait"><div class="ag-loader">${infinity({ logo, name, size: matchMedia('(max-width: 600px)').matches ? 'md' : '' })}</div><div class="ag-body"></div><div class="ag-foot"></div></div>`);
  const [loader, body, foot] = box.children;
  return {
    el: box,
    draw({ state, body: words, foot: end = '' }) {
      box.dataset.state = state;
      loader.hidden = !state;
      if (state) setInfinity(loader, state);
      paint(body, words);
      paint(foot, end);
    },
    /** The line runs only when the page is on screen. */
    start: () => startInfinity(loader),
  };
}

/** Puts the panel in a page that paint() draws: `body: spotOf('cursor')`, then putIn(root, panel). */
export const spotOf = (key) => h`<div class="ag-spot" data-key="spot:${key}" data-keep></div>`;
export function putIn(root, panel) {
  const spot = root.querySelector('.ag-spot');
  if (spot.firstChild !== panel.el) spot.replaceChildren(panel.el);
}
