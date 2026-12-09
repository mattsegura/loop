// Shared page header, side rail scroll-spy, side column alignment, and the top bar's ⋯ menu.

import { esc } from '../core/utils.js';

const SIDE_MENU_TOP = 28;
const SIDE_MENU_HEIGHT = 440;
const SIDE_MENU_GAP = 24; // clear space between the menu's box and the bottom of the window
const SIDE_NEXT_ARROW = '<svg width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 2.5v7M3 6.5l3 3 3-3"/></svg>';

// Runs fn once el is on screen. A page is drawn out of sight first; showView() tells it when it is shown.
export function whenShown(el, fn) {
  if (el.clientHeight) return fn();
  el.closest('.view')?.addEventListener('view-shown', () => fn(), { once: true });
}

// The header every tab shares: a serif title and one line under it. Only Home puts Connect on the right.
// hideTitle keeps the title for screen readers only (the Library page shows no visible title).
export function pageTop({ title, sub, right = '', hideTitle = false }) {
  return `
    <div class="lib-top">
      <div class="lib-top-c">
        <h1 class="${hideTitle ? 'sr-only' : 'lib-t'}">${esc(title)}</h1>
        ${sub ? `<p class="lib-sub">${sub}</p>` : ''}
      </div>
      ${right ? `<div class="lib-top-r">${right}</div>` : ''}
    </div>`;
}

// A side menu: the page's name, then the rows in the part that scrolls (.hm-rail-list).
export function railHtml(items, label = 'On this page') {
  return `<div class="hm-rail-k">${esc(label)}</div><div class="hm-rail-list">${items.map((it) => `
    <button type="button" class="hm-jump ${it.count === 0 ? 'is-empty' : ''}" data-rail-jump="${esc(it.id)}" aria-current="false"><span>${esc(it.label)}</span>${it.count === undefined ? '' : `<span class="hm-jump-n">${esc(it.count)}</span>`}</button>`).join('')}</div>`;
}

// Clicking a line scrolls to its group; scrolling lights the group at the top of the list.
// Groups are the [data-rail-group] elements inside the scroller.
export function wireSideRail(scroller, rail) {
  if (!scroller || !rail) return;
  const mark = (id) => rail.querySelectorAll('[data-rail-jump]').forEach((b) => b.setAttribute('aria-current', String(b.dataset.railJump === id)));
  // Where a group sits in the scrolled list, wherever it is nested.
  const topOf = (el) => el.getBoundingClientRect().top - scroller.getBoundingClientRect().top + scroller.scrollTop;
  const spy = () => {
    if (Date.now() < (scroller.railLockUntil || 0) || !scroller.clientHeight) return;
    const groups = [...scroller.querySelectorAll('[data-rail-group]')];
    if (!groups.length) return;
    let current = groups[0].dataset.railGroup;
    const atEnd = scroller.scrollTop > 0 && scroller.scrollTop + scroller.clientHeight >= scroller.scrollHeight - 2;
    if (atEnd) current = groups[groups.length - 1].dataset.railGroup;
    else for (const g of groups) if (topOf(g) <= scroller.scrollTop + 24) current = g.dataset.railGroup;
    mark(current);
  };
  rail.querySelectorAll('[data-rail-jump]').forEach((b) => b.addEventListener('click', () => {
    const target = scroller.querySelector(`[data-rail-group="${CSS.escape(b.dataset.railJump)}"]`);
    if (!target) return;
    scroller.railLockUntil = Date.now() + 900;
    mark(b.dataset.railJump);
    scroller.scrollTo({ top: topOf(target), behavior: 'smooth' });
  }));
  if (!scroller.railWired) {
    scroller.railWired = true;
    scroller.addEventListener('scroll', spy, { passive: true });
  }
  whenShown(scroller, spy);
}

export function createSideChromeController(deps) {
  const {
    reducedMotion,
    setLatestProfileRecords,
    setProfileRecordsLoaded,
    getApprovalsOnHome,
    signOutOfLoop,
  } = deps;

  const SIDE_MQ = typeof matchMedia === 'function' ? matchMedia('(min-width: 980px)') : null;

  // Every page's side menu (Settings, Vault). Home has none.
  function sideRails() {
    return [...document.querySelectorAll('#main .view .hm-rail')].filter((rail) => !rail.closest('.hm-home'));
  }

  // The top bar has no profile switcher: each page has its own profile filter. This keeps the records
  // that the pages read, so a page that loads them tells the others.
  function syncTopChrome(profileRecords, { loaded = false } = {}) {
    if (!Array.isArray(profileRecords)) return;
    setLatestProfileRecords(profileRecords);
    if (loaded) setProfileRecordsLoaded(true);
  }

  let queueAlign = () => {};

  // What a side menu's list hides: app.css fades an edge with rows past it (data-more), and a small
  // button at the bottom counts the rows below and scrolls to them.
  function markSideScroll(rail) {
    const list = rail.querySelector(':scope > .hm-rail-list');
    let next = rail.querySelector(':scope > .hm-rail-next');
    if (!list) {
      next?.remove();
      return;
    }
    const up = list.scrollTop > 1;
    const down = list.scrollTop + list.clientHeight < list.scrollHeight - 1;
    const more = [up ? 'up' : '', down ? 'down' : ''].filter(Boolean).join(' ');
    if ((rail.dataset.more || '') !== more) rail.dataset.more = more;
    if (!next) {
      next = document.createElement('button');
      next.type = 'button';
      next.className = 'hm-rail-next';
      next.innerHTML = `${SIDE_NEXT_ARROW}<span></span>`;
      next.addEventListener('click', () => {
        const to = rail.querySelector(':scope > .hm-rail-list');
        to?.scrollBy({ top: Math.max(60, to.clientHeight - 90), behavior: reducedMotion?.matches ? 'auto' : 'smooth' });
      });
      rail.append(next);
    }
    const edge = list.getBoundingClientRect().bottom - 30;
    const hidden = down ? [...list.querySelectorAll('.hm-jump')].filter((row) => {
      const r = row.getBoundingClientRect();
      return r.height && r.top + r.height / 2 > edge;
    }).length : 0;
    const label = `${hidden} more`;
    if (hidden && next.lastElementChild.textContent !== label) next.lastElementChild.textContent = label;
    if (next.hidden !== !hidden) next.hidden = !hidden;
  }

  // Wide windows: every side menu is one box of the same height (SIDE_MENU_HEIGHT, less in a short
  // window), from the line of the search box down to the bottom of the window.
  function alignSideColumn() {
    for (const rail of sideRails()) {
      if (!SIDE_MQ?.matches) {
        rail.style.top = '';
        rail.style.height = '';
        continue;
      }
      const view = rail.closest('.view');
      if (!view) continue;
      const start = view.getBoundingClientRect().top + SIDE_MENU_TOP;
      const end = window.innerHeight - SIDE_MENU_GAP;
      const height = Math.round(Math.max(Math.min(SIDE_MENU_HEIGHT, end - start), 0));
      if (rail.style.height !== `${height}px`) rail.style.height = `${height}px`;
      markSideScroll(rail);
    }
  }

  // The selected row of each side menu is in view when its page opens.
  function showSideCurrent() {
    for (const rail of sideRails()) {
      const list = rail.querySelector(':scope > .hm-rail-list');
      const row = list?.querySelector('.hm-jump[aria-current=true]');
      if (!row || !list.clientHeight) continue;
      const l = list.getBoundingClientRect();
      const r = row.getBoundingClientRect();
      if (r.top < l.top + 8) list.scrollTop += r.top - l.top - 8;
      else if (r.bottom > l.bottom - 40) list.scrollTop += r.bottom - l.bottom + 40;
      markSideScroll(rail);
    }
  }

  // The ⋯ menu at the top right: Sign out. Settings is the gear beside it.
  function wireTopMore() {
    const slot = document.getElementById('top-more-slot');
    const btn = document.getElementById('top-more');
    const menu = document.getElementById('top-more-menu');
    if (!slot || !btn || !menu || slot.dataset.wired) return;
    slot.dataset.wired = '1';
    const setOpen = (open, { focus = false } = {}) => {
      menu.hidden = !open;
      btn.setAttribute('aria-expanded', String(open));
      if (open && focus) menu.querySelector('.top-more-i')?.focus();
      if (!open && focus) btn.focus();
    };
    btn.addEventListener('click', () => setOpen(menu.hidden, { focus: menu.hidden }));
    document.getElementById('top-sign-out')?.addEventListener('click', (e) => {
      setOpen(false);
      signOutOfLoop(e.currentTarget);
    });
    document.addEventListener('pointerdown', (e) => { if (!menu.hidden && !slot.contains(e.target)) setOpen(false); });
    slot.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !menu.hidden) { e.preventDefault(); setOpen(false, { focus: true }); return; }
      if (menu.hidden || !['ArrowDown', 'ArrowUp'].includes(e.key)) return;
      e.preventDefault();
      const items = [...menu.querySelectorAll('.top-more-i')];
      const at = items.indexOf(document.activeElement);
      items[(at + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length]?.focus();
    });
    window.addEventListener('hashchange', () => setOpen(false));
  }

  function startChrome() {
    SIDE_MQ?.addEventListener?.('change', () => getApprovalsOnHome()?.());
    // Scroll events do not bubble; the capture phase sees each menu's, also after a page redraws it.
    document.addEventListener('scroll', (e) => {
      if (e.target instanceof Element && e.target.matches('.hm-rail-list')) markSideScroll(e.target.parentElement);
    }, { capture: true, passive: true });
    if (typeof MutationObserver === 'function') {
      let queued = false;
      queueAlign = () => {
        if (queued) return;
        queued = true;
        const later = document.hidden ? (fn) => setTimeout(fn, 0) : requestAnimationFrame;
        later(() => { queued = false; alignSideColumn(); });
      };
      new MutationObserver(queueAlign).observe(document.getElementById('main') || document.body, { childList: true, subtree: true });
      addEventListener('resize', queueAlign);
      document.fonts?.ready?.then(queueAlign);
    }
    wireTopMore();
  }

  return {
    SIDE_MQ,
    sideRails,
    syncTopChrome,
    alignSideColumn,
    markSideScroll,
    showSideCurrent,
    wireTopMore,
    startChrome,
  };
}
