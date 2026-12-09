// Inline expansion: nothing in Loop opens as a pop-up over the page. A connection, an agent, a
// profile or a Vault form opens right under the row you clicked and pushes the rest of the list
// down as an inline disclosure row. Clicking the same control again, the close button,
// or Esc folds it back up.
//
// placeInline(el) puts a panel (the old .st-root popups) under the row that opened it.
// Every <dialog>.showModal() in the app is routed through the same placement, so dialogs open
// inline too; their own open/close/submit code is unchanged.

const ROW_SEL = '.st-row, .row, li:not(.xp-row), tr, summary, [role="listitem"], .hm-conn, .secret-row';
const PANEL_SEL = '.xp-panel';
const ANCHOR_FRESH_MS = 2500;

let lastClick = null; // { anchor, opener, t }

const isList = (el) => Boolean(el && (el.tagName === 'UL' || el.tagName === 'OL'));
const isListItem = (el) => Boolean(el && el.tagName === 'LI' && isList(el.parentElement));

function unwrapPanel(el) {
  const wrap = el?.__xpWrap;
  if (!wrap) return;
  el.__xpWrap = null;
  if (wrap.contains(el)) wrap.removeChild(el);
  if (wrap.isConnected) wrap.remove();
}

function wrapForList(el) {
  const wrap = document.createElement('li');
  wrap.className = 'xp-row';
  wrap.setAttribute('role', 'presentation');
  wrap.appendChild(el);
  el.__xpWrap = wrap;
  return wrap;
}

function insertAfterAnchor(anchor, el) {
  unwrapPanel(el);
  if (isListItem(anchor)) {
    const slot = anchor.querySelector(':scope > [data-xp-slot]');
    if (slot) {
      slot.appendChild(el);
      return;
    }
    anchor.after(wrapForList(el));
    return;
  }
  anchor.after(el);
}

function insertBeforeNode(node, el) {
  unwrapPanel(el);
  const host = node.__xpWrap?.isConnected ? node.__xpWrap : node;
  if (isListItem(host)) {
    host.before(wrapForList(el));
    return;
  }
  host.before(el);
}

function prependInto(container, el) {
  unwrapPanel(el);
  if (isList(container)) {
    container.prepend(wrapForList(el));
    return;
  }
  container.prepend(el);
}

function observeScope(el) {
  const host = el.__xpWrap?.isConnected ? el.__xpWrap : el;
  const parent = host.parentElement;
  if (!parent || parent === document.body) {
    return host.closest?.('.ctl-scroll, .view, .am-dock, main') || parent || document.body;
  }
  return parent.closest?.('.ctl-scroll, .view, .am-dock, main') || parent;
}

function isSideBySide(parent) {
  const cs = getComputedStyle(parent);
  if (cs.display.includes('flex')) return !cs.flexDirection.startsWith('column');
  if (cs.display.includes('grid')) return cs.gridTemplateColumns.trim().split(/\s+/).length > 1;
  return cs.display.includes('inline');
}

// The row (or block) the click came from. A panel goes after it, so it must sit in a column of blocks:
// climb out of flex rows and multi-column grids until the panel can take the full width.
function anchorFor(target) {
  if (!(target instanceof Element)) return null;
  const inPanel = target.closest(PANEL_SEL);
  // A click inside an open panel that opens another panel replaces it in the same place.
  if (inPanel) return inPanel.__xpAnchor?.isConnected ? inPanel.__xpAnchor : inPanel;
  if (target.closest('.nav, .top, .pf-menu, .pf-side, .toast, #toast')) return null;
  // A row, or a section heading's own + button (the form opens under the heading).
  let a = target.closest(ROW_SEL) || target.closest('h2, h3, .hm-lib');
  // Not a row (a page header button, say): the panel opens at the top of the page's list instead.
  if (!a || a.closest('.lib-top, .hm-bar, .ctl-search')) return null;
  while (a.parentElement && a.parentElement !== document.body && isSideBySide(a.parentElement)) a = a.parentElement;
  if (a.matches('main, .view, body')) return null;
  return a;
}

document.addEventListener('click', (e) => {
  const opener = e.target instanceof Element ? e.target.closest('button, a, [role="button"], summary, [tabindex]') : null;
  // Clicking the control that opened a panel folds it back up.
  if (opener && opener.classList.contains('xp-opener')) {
    const panel = [...document.querySelectorAll(PANEL_SEL)].find((p) => p.__xpOpener === opener);
    if (panel) {
      e.preventDefault();
      e.stopImmediatePropagation();
      collapse(panel);
      return;
    }
  }
  lastClick = { anchor: anchorFor(e.target), opener, target: e.target, t: Date.now() };
}, true);

function visibleView() {
  return [...document.querySelectorAll('main .view')].find((v) => v.style.display !== 'none') || document.querySelector('main');
}

// No row was clicked (a page header button, or nothing at all): open at the top of the page's list,
// or right under the page header when the page has no list.
function fallbackSpot(target) {
  const view = visibleView();
  if (!view) return null;
  const list = view.querySelector('.ctl-scroll');
  if (list) return { prepend: list };
  if (target instanceof Element && view.contains(target)) {
    let block = target;
    while (block.parentElement && block.parentElement !== view && !(block.parentElement.parentElement === view && block.parentElement.children.length > 1)) {
      block = block.parentElement;
    }
    if (block.parentElement) return { after: block };
  }
  return { prepend: view.firstElementChild || view };
}

function collapse(panel) {
  if (panel.tagName === 'DIALOG') {
    const ev = new Event('cancel', { cancelable: true });
    if (panel.dispatchEvent(ev)) panel.close();
    return;
  }
  const x = panel.querySelector('.st-x, [data-cp-close]:not(.st-veil), [data-ap-close]:not(.st-veil)');
  if (x) x.click();
  else {
    const wrap = panel.__xpWrap;
    panel.remove();
    if (wrap?.isConnected && !wrap.childElementCount) {
      wrap.remove();
      panel.__xpWrap = null;
    }
  }
}

function markAnchor(panel, anchor, opener) {
  panel.__xpCleanup?.();
  panel.__xpAnchor = anchor;
  panel.__xpOpener = opener;
  anchor?.classList.add('xp-anchor');
  if (opener) {
    opener.classList.add('xp-opener');
    opener.setAttribute('aria-expanded', 'true');
  }
  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    if (anchor && ![...document.querySelectorAll(PANEL_SEL)].some((p) => p !== panel && p.__xpAnchor === anchor && isOpen(p))) {
      anchor.classList.remove('xp-anchor');
    }
    if (opener) {
      opener.classList.remove('xp-opener');
      opener.setAttribute('aria-expanded', 'false');
    }
  };
  const cleanupWrap = () => {
    const wrap = panel.__xpWrap;
    if (!wrap) return;
    if (!panel.isConnected || !wrap.contains(panel)) {
      panel.__xpWrap = null;
      if (wrap.isConnected && !wrap.childElementCount) wrap.remove();
    } else if (panel.tagName === 'DIALOG' && !panel.open) {
      wrap.hidden = true;
    }
  };
  let mo = null;
  let gone = null;
  let wrapGone = null;
  const stopAll = () => {
    mo?.disconnect();
    mo = null;
    gone?.disconnect();
    gone = null;
    wrapGone?.disconnect();
    wrapGone = null;
    panel.removeEventListener('close', onClose);
    if (panel.__xpCleanup === stopAll) panel.__xpCleanup = null;
  };
  const watchWrapRemoval = () => {
    const wrap = panel.__xpWrap;
    if (!wrap || !wrap.isConnected || panel.tagName === 'DIALOG') return;
    if (!panel.isConnected || !wrap.contains(panel)) {
      cleanupWrap();
      return;
    }
    wrapGone = new MutationObserver(() => {
      if (!panel.isConnected || !wrap.contains(panel)) {
        cleanupWrap();
        wrapGone?.disconnect();
        wrapGone = null;
      }
    });
    wrapGone.observe(wrap, { childList: true });
  };
  const finish = () => {
    release();
    cleanupWrap();
    stopAll();
    if (panel.__xpWrap && panel.isConnected && panel.tagName !== 'DIALOG') watchWrapRemoval();
  };
  function onClose() {
    finish();
  }
  panel.__xpCleanup = stopAll;
  if (panel.tagName === 'DIALOG') panel.addEventListener('close', onClose, { once: true });
  mo = new MutationObserver(() => {
    // Closed, or opened again from another row.
    if (!panel.isConnected || !isOpen(panel) || panel.__xpOpener !== opener) finish();
  });
  mo.observe(panel, { attributes: true, attributeFilter: ['class', 'open'] });
  // Removal from the container (a re-render) also ends it.
  const scope = observeScope(panel);
  gone = new MutationObserver(() => {
    if (!panel.isConnected || (panel.__xpWrap && !panel.__xpWrap.contains(panel))) finish();
  });
  if (scope) gone.observe(scope, { childList: true, subtree: true });
}

function isOpen(panel) {
  return panel.tagName === 'DIALOG' ? panel.open : panel.classList.contains('is-open') || !panel.classList.contains('xp-seen');
}

// Puts a panel under the row that was just clicked, or where the panel before it was (`was`), or at
// the top of the page. `at` is a row that the caller names: the panel goes under it, whatever was clicked.
export function placeInline(el, was = null, at = null) {
  const fresh = lastClick && Date.now() - lastClick.t < ANCHOR_FRESH_MS ? lastClick : null;
  const named = at?.isConnected ? at : null;
  let anchor = named || (fresh?.anchor?.isConnected ? fresh.anchor : was?.isConnected ? was : null);
  let opener = !named && fresh?.opener?.isConnected ? fresh.opener : null;
  // Replacing a panel that is being torn down: take over its spot.
  if (anchor && anchor.matches?.(PANEL_SEL)) {
    const old = anchor;
    anchor = old.__xpAnchor?.isConnected ? old.__xpAnchor : null;
    opener = old.__xpOpener?.isConnected ? old.__xpOpener : null;
    if (!anchor) {
      insertBeforeNode(old, el);
      anchor = null;
    }
  }
  if (opener && el.contains(opener)) opener = null;
  el.classList.add('xp-panel');
  if (anchor) insertAfterAnchor(anchor, el);
  else if (!el.isConnected || el.parentElement === document.body) {
    const spot = fallbackSpot(fresh?.target);
    if (spot?.after) insertAfterAnchor(spot.after, el);
    else if (spot?.prepend) {
      prependInto(spot.prepend, el);
      if (spot.prepend.scrollTop) spot.prepend.scrollTop = 0;
    } else {
      unwrapPanel(el);
      document.body.appendChild(el);
    }
  } else if (el.__xpWrap) {
    el.__xpWrap.hidden = false;
  }
  markAnchor(el, anchor, opener && !opener.matches(PANEL_SEL) ? opener : null);
  lastClick = null;
  // Once it has opened, keep the row in view and show as much of the panel as fits.
  setTimeout(() => {
    el.classList.add('xp-seen', 'is-done');
    if (!el.isConnected) return;
    const r = el.getBoundingClientRect();
    if (r.bottom > window.innerHeight - 90) {
      (anchor || el).scrollIntoView({ block: 'start', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
    }
  }, 280);
  return el;
}

/* ---------- dialogs ---------- */

let dialogTitles = 0;

// An inline dialog is still a dialog to a screen reader: its role, and a name from its own heading.
function nameDialog(dlg) {
  if (!dlg.getAttribute('role')) dlg.setAttribute('role', 'dialog');
  if (dlg.getAttribute('aria-label') || dlg.getAttribute('aria-labelledby')) return;
  const heading = dlg.querySelector('h1, h2, h3, h4');
  if (!heading) return;
  if (!heading.id) heading.id = `xp-dialog-title-${++dialogTitles}`;
  dlg.setAttribute('aria-labelledby', heading.id);
}

// The browser returns the focus only for the dialogs it opened as modals. Closing an inline one puts
// the focus back on what opened it, unless the person has already moved on to something else.
function returnFocus(dlg, opener) {
  dlg.__xpFocusCleanup?.();
  if (!opener || opener === document.body || dlg.contains(opener)) return;
  const back = () => {
    if (dlg.open && dlg.isConnected) return;
    done();
    const now = document.activeElement;
    if (opener.isConnected && (!now || now === document.body || dlg.contains(now))) opener.focus({ preventScroll: true });
  };
  // Closed with close(), or taken off the page without it.
  const scope = observeScope(dlg);
  const gone = new MutationObserver(() => { if (!dlg.isConnected) back(); });
  function done() {
    dlg.removeEventListener('close', back);
    gone.disconnect();
    if (dlg.__xpFocusCleanup === done) dlg.__xpFocusCleanup = null;
  }
  dlg.__xpFocusCleanup = done;
  dlg.addEventListener('close', back);
  if (scope) gone.observe(scope, { childList: true, subtree: true });
}

const nativeShowModal = HTMLDialogElement.prototype.showModal;
HTMLDialogElement.prototype.showModal = function showModalInline() {
  if (this.dataset.modal === 'keep') return nativeShowModal.call(this);
  if (this.open) return undefined;
  const clicked = lastClick && Date.now() - lastClick.t < ANCHOR_FRESH_MS ? lastClick.opener : null;
  const opener = clicked?.isConnected ? clicked : document.activeElement;
  placeInline(this);
  this.classList.add('xp-dialog');
  nameDialog(this);
  this.show();
  returnFocus(this, opener);
  if (!this.__xpKeys) {
    this.__xpKeys = true;
    // Non-modal dialogs get no Esc handling from the browser; keep Esc closing them.
    this.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape' || e.defaultPrevented) return;
      e.preventDefault();
      collapse(this);
    });
  }
  return undefined;
};
