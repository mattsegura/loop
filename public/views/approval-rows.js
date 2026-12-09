// Approval rows in Home "Needs you" that the user opened. They stay open when Home is drawn again.
// home-view.js draws the rows; approval-dialog.js opens one for a link to an approval. This small
// module lets both share it without approval-dialog.js loading all of Home.
const openRows = new Set();

export function isHomeApprovalOpen(id) {
  return openRows.has(id);
}

/** Opens or closes the row of an approval on Home. Returns the row, or null when it is not on the page. */
export function setHomeApprovalOpen(id, open = true) {
  if (open) openRows.add(id); else openRows.delete(id);
  const li = [...document.querySelectorAll('[data-hm-ap]')].find((el) => el.dataset.hmAp === id) || null;
  if (!li) return null;
  li.classList.toggle('is-open', open);
  li.querySelector('[data-hm-ap-open]')?.setAttribute('aria-expanded', String(open));
  const d = li.querySelector('.hm-ap-d');
  if (d) d.hidden = !open;
  // A request that sends a Vault secret: its button says Review while the row is closed.
  const ok = li.hasAttribute('data-needs-look') ? li.querySelector('[data-hm-approve]') : null;
  if (ok) {
    ok.toggleAttribute('data-hm-review', !open);
    ok.textContent = open ? (ok.dataset.okLabel || 'Approve') : 'Review';
  }
  return li;
}
