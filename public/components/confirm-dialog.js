// Accessible native <dialog> replacements for window.confirm() and window.prompt().
import { esc } from '../core/utils.js';

let dialogSeq = 0;

export function confirmDialog({
  title = 'Confirm action',
  message = '',
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  danger = false,
} = {}) {
  return new Promise((resolve) => {
    const prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const titleId = `loop-confirm-title-${++dialogSeq}`;
    const dlg = document.createElement('dialog');
    dlg.className = 'loop-dialog cmd-confirm-dlg';
    dlg.setAttribute('data-modal', 'keep');
    dlg.setAttribute('aria-labelledby', titleId);
    dlg.innerHTML = `
      <div class="cat-add-head">
        <h3 id="${titleId}">${esc(title)}</h3>
      </div>
      ${message ? `<p class="sub">${esc(message)}</p>` : ''}
      <div class="acts acts-end">
        <button type="button" class="btn sm ghost" data-confirm-no>${esc(cancelLabel)}</button>
        <button type="button" class="btn sm ${danger ? 'danger' : 'fill'}" data-confirm-yes>${esc(confirmLabel)}</button>
      </div>
    `;
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      if (typeof dlg.close === 'function') dlg.close();
      else dlg.removeAttribute('open');
      dlg.remove();
      if (prevFocus && prevFocus.isConnected) {
        try { prevFocus.focus(); } catch { /* ignore */ }
      }
      resolve(val);
    };
    dlg.addEventListener('cancel', (e) => {
      e.preventDefault();
      finish(false);
    });
    dlg.querySelector('[data-confirm-no]')?.addEventListener('click', () => finish(false));
    dlg.querySelector('[data-confirm-yes]')?.addEventListener('click', () => finish(true));
    document.body.appendChild(dlg);
    if (typeof dlg.showModal === 'function') dlg.showModal();
    else dlg.setAttribute('open', '');
    dlg.querySelector(danger ? '[data-confirm-no]' : '[data-confirm-yes]')?.focus();
  });
}

export function promptDialog({
  title = 'Enter value',
  message = '',
  label = 'Value',
  placeholder = '',
  defaultValue = '',
  confirmLabel = 'Save',
  cancelLabel = 'Cancel',
} = {}) {
  return new Promise((resolve) => {
    const prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const titleId = `loop-prompt-title-${++dialogSeq}`;
    const dlg = document.createElement('dialog');
    dlg.className = 'loop-dialog cmd-confirm-dlg';
    dlg.setAttribute('data-modal', 'keep');
    dlg.setAttribute('aria-labelledby', titleId);
    dlg.innerHTML = `
      <div class="cat-add-head">
        <h3 id="${titleId}">${esc(title)}</h3>
      </div>
      ${message ? `<p class="sub">${esc(message)}</p>` : ''}
      <form class="form-grid" data-prompt-form>
        <label class="field">
          <span class="lbl">${esc(label)}</span>
          <input type="text" name="value" value="${esc(defaultValue)}" placeholder="${esc(placeholder)}" autocomplete="off" required>
        </label>
        <div class="acts acts-end">
          <button type="button" class="btn sm ghost" data-prompt-no>${esc(cancelLabel)}</button>
          <button type="submit" class="btn sm fill">${esc(confirmLabel)}</button>
        </div>
      </form>
    `;
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      if (typeof dlg.close === 'function') dlg.close();
      else dlg.removeAttribute('open');
      dlg.remove();
      if (prevFocus && prevFocus.isConnected) {
        try { prevFocus.focus(); } catch { /* ignore */ }
      }
      resolve(val);
    };
    dlg.addEventListener('cancel', (e) => {
      e.preventDefault();
      finish(null);
    });
    dlg.querySelector('[data-prompt-no]')?.addEventListener('click', () => finish(null));
    dlg.querySelector('[data-prompt-form]')?.addEventListener('submit', (e) => {
      e.preventDefault();
      const input = dlg.querySelector('input[name="value"]');
      finish(input ? input.value : '');
    });
    document.body.appendChild(dlg);
    if (typeof dlg.showModal === 'function') dlg.showModal();
    else dlg.setAttribute('open', '');
    const inp = dlg.querySelector('input[name="value"]');
    if (inp) {
      inp.focus();
      inp.select();
    }
  });
}

// A saved key in the Vault is bound to the website it belongs to. When the owner points a connection somewhere
// else, the server answers 409 VAULT_BINDING_MISMATCH and saves nothing; this asks the owner in plain words and,
// on yes only, sends the same change again with rebindSecrets: true. On no, nothing is saved and no key is sent.
export function keyMoveMessage(data = {}) {
  const keys = Array.isArray(data.keys) ? data.keys.filter((k) => typeof k === 'string') : [];
  const named = keys.length ? keys.map((k) => `"${k}"`).join(', ') : 'a saved key';
  const site = typeof data.website === 'string' && data.website ? data.website : 'the new address';
  const one = keys.length <= 1;
  return `This connection uses your saved ${one ? 'key' : 'keys'} ${named}. ${one ? 'It is' : 'They are'} only allowed to go to the website ${one ? 'it was' : 'they were'} saved for. ` +
    `If you continue, Loop will send ${one ? 'it' : 'them'} to ${site}. Continue only if you trust ${site} with ${one ? 'this key' : 'these keys'}.`;
}

export async function sendWithKeyMoveConfirm(send, body = {}) {
  try {
    return await send(body);
  } catch (err) {
    if (err?.data?.code !== 'VAULT_BINDING_MISMATCH') throw err;
    const site = typeof err.data.website === 'string' && err.data.website ? err.data.website : 'a new website';
    const ok = await confirmDialog({
      title: `Send your saved key to ${site}?`,
      message: keyMoveMessage(err.data),
      confirmLabel: `Send it to ${site}`,
      cancelLabel: 'Keep it where it is',
      danger: true,
    });
    if (!ok) {
      throw Object.assign(new Error('Nothing was saved. Your saved key was not sent to the new website.'), { cancelled: true });
    }
    return send({ ...body, rebindSecrets: true });
  }
}
