import { askPassword, modeGlyph, newPinInputAttrs } from '../approval-modes.js';
import { renderJsonRenderDom } from '../json-render-dom.js';
import { setHomeApprovalOpen } from './approval-rows.js';
import { canAllowOtherComputers, setOtherComputersAllow } from './approval-row.js';

const SECRET_TYPE_WORDS = {
  payment: 'a saved payment card',
  login: 'a saved login',
  api_key: 'a saved API key',
  note: 'a secure note',
};

// A key that Loop made for a secret it took in (capture_<hex>) says nothing to a person.
export function isGeneratedSecretKey(key) {
  return /^capture_[0-9a-f]{16,}$/i.test(String(key || ''));
}

// The words for a Vault item on the Guard page: the owner's own description, else its key, else its kind.
export function friendlySecretName(secret) {
  const label = String(secret?.label || secret?.description || '').trim();
  if (label) return label;
  const key = String(secret?.key || '').trim();
  if (key && !isGeneratedSecretKey(key)) return key;
  return SECRET_TYPE_WORDS[secret?.type] || 'a saved secret';
}

export function createApprovalDialogController(deps) {
  let activeApprovalDialog = null;
  let approvalsSeq = 0;

  function closeActiveApprovalDialog({ clearHash = false } = {}) {
    const dlg = activeApprovalDialog;
    if (dlg) {
      activeApprovalDialog = null;
      dlg.__xpAnchor?.classList.remove('xp-anchor');
      try { if (dlg.open) dlg.close(); } catch { /* ignore */ }
      dlg.remove();
    }
    if (clearHash && /^#\/?approvals\b/i.test(location.hash)) {
      history.replaceState(null, '', '#home');
    }
  }

  // Under its row in Needs you; at the top of the list when that row is gone (then it returns true).
  function placeApprovalDialog(dlg, root) {
    const row = [...root.querySelectorAll('[data-hm-approve]')]
      .find((btn) => btn.dataset.hmApprove === dlg.dataset.approvalId)?.closest('li');
    if (row?.getClientRects().length) {
      row.after(dlg);
      row.classList.add('xp-anchor');
      dlg.__xpAnchor = row;
      return false;
    }
    (root.querySelector('.ctl-scroll') || root).prepend(dlg);
    dlg.__xpAnchor = null;
    return true;
  }

  // Home is drawn again when an approval comes or goes. An open one keeps its place, and the
  // password being typed. Call the result after the redraw.
  function holdApprovalDialog(root) {
    const dlg = activeApprovalDialog;
    if (!dlg || !root.contains(dlg)) return () => false;
    const focused = dlg.contains(document.activeElement) ? document.activeElement : null;
    return () => {
      const onTop = placeApprovalDialog(dlg, root);
      focused?.focus({ preventScroll: true });
      return onTop;
    };
  }

  async function openApprovalFocusDialog(approvalId) {
    const {
      api,
      auth,
      esc,
      toast,
      passwordName,
      isAddQuestion,
      isInternalApprovalTarget = (t) => Boolean(t && !String(t).includes('__') && /^[a-z_]+:[a-z0-9_:-]+$/i.test(String(t).trim())),
      humanApprovalReason = (r) => String(r || '').trim(),
      alwaysAllowActionName = () => null,
      alwaysAllowActionLabel = () => 'Always allow',
      extractApprovalDestination,
      renderApprovalDetail,
      canAlwaysAllowApproval,
      canAlwaysAllowConnection,
      approvalConnectionName,
      renderApprovalBanner,
      getPendingApprovals,
      setPendingApprovals,
      getShownSection,
    } = deps;
    const id = String(approvalId || '').trim();
    if (!id || !auth.signedIn) return;
    // On Home a request is one line in Needs you. It opens there, with its details, so they show
    // once. Only a Guard request needs this panel: the yes needs a password.
    const pendingItem = getPendingApprovals?.()?.find((p) => p.id === id);
    // Home shows the first approvals as lines. For one of the others, open Needs you: its row is there.
    if (pendingItem && getShownSection?.() === 'home' && ![...document.querySelectorAll('[data-hm-ap]')].some((el) => el.dataset.hmAp === id)) {
      document.querySelector('[data-hm-needs]:not(.is-on)')?.click();
    }
    if (getShownSection?.() === 'home' && !pendingItem?.guard) {
      const row = setHomeApprovalOpen(id, true);
      if (row) {
        closeActiveApprovalDialog();
        row.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
        row.querySelector('[data-hm-ap-open]')?.focus({ preventScroll: true });
        return;
      }
    }
    if (pendingItem?.guard) setHomeApprovalOpen(id, false);
    closeActiveApprovalDialog();

    const dlg = document.createElement('dialog');
    dlg.id = 'approval-focus-dialog';
    dlg.className = 'loop-dialog approval-focus-dialog';
    dlg.dataset.modal = 'keep';
    dlg.dataset.approvalId = id;
    dlg.setAttribute('aria-labelledby', 'approval-focus-title');
    activeApprovalDialog = dlg;
    document.body.appendChild(dlg);
    let decisionStarted = false;
    let settled = false;

    const renderSettled = (status, label) => {
      settled = true;
      const isOk = status === 'approved' || status === 'consumed';
      const heading = status === 'approved'
        ? 'Allowed once'
        : status === 'consumed'
          ? 'Already allowed and run'
          : status === 'denied'
            ? 'Denied'
            : status === 'expired'
              ? 'Approval expired'
              : 'Approval not found';
      const note = status === 'approved'
        ? 'Your agent can go on.'
        : status === 'consumed'
          ? ''
          : status === 'denied'
            ? 'Nothing was run.'
            : status === 'expired'
              ? 'Ask your agent again.'
              : 'This approval link is no longer active.';
      const summary = [heading, label, note].filter(Boolean).join(' · ');
      dlg.classList.add('is-settled');
      dlg.innerHTML = `
        <div class="apf-settled">
          <div class="apf-settled-copy" title="${esc(summary)}">
            <span id="approval-focus-title" class="apf-state${isOk ? ' is-ok' : ''}">${esc(heading)}</span>
            ${label ? `<span class="apf-sep" aria-hidden="true">·</span><span class="apf-title">${esc(label)}</span>` : ''}
            ${note ? `<span class="apf-sep" aria-hidden="true">·</span><span class="apf-sub">${esc(note)}</span>` : ''}
          </div>
          <button type="button" class="btn sm" data-apf-close>Done</button>
        </div>
      `;
      dlg.querySelector('[data-apf-close]')?.addEventListener('click', () => closeActiveApprovalDialog({ clearHash: true }));
    };

    const renderGuardItem = (item, title) => {
      const detail = item.detail && typeof item.detail === 'object' ? item.detail : {};
      const agent = String(item.agentName || 'An agent');
      const held = (Array.isArray(detail.referencedSecrets) ? detail.referencedSecrets : [])
        .find((s) => detail.rule === `secret:${s?.key}` || detail.rule === `vaultType:${s?.type}`);
      const heldKey = String(held?.key || '');
      const heldName = held ? friendlySecretName(held) : '';
      const heading = heldName ? `${agent} wants to use ${heldName}` : `${agent} wants your OK`;
      const showKey = heldKey && heldName !== heldKey && !isGeneratedSecretKey(heldKey);
      const destination = extractApprovalDestination(item.detail);
      const row = (label, value) => (value ? `<div class="apg-row"><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>` : '');
      const detailHtml = renderApprovalDetail(item.detail);
      const mins = Math.max(1, Math.round((Date.parse(item.expiresAt) - Date.now()) / 60000)) || 10;
      dlg.innerHTML = `
        <div class="apg ph-no-record ph-no-capture">
          <div class="apg-k">${modeGlyph('guard')}Guard</div>
          <h2 id="approval-focus-title" class="apg-h">${esc(heading)}</h2>
          <dl class="apg-rows">
            ${row('To', title)}
            ${row('At', destination)}
            ${showKey ? row('Vault key', heldKey) : ''}
            ${row('Good for', `One use. You have ${mins} ${mins === 1 ? 'minute' : 'minutes'}.`)}
          </dl>
          ${detailHtml ? `<details class="apg-more"><summary>Details</summary>${item.reason ? `<p>${esc(item.reason)}</p>` : ''}${detailHtml}</details>` : ''}
          <div data-apg-pass></div>
          <div class="apg-acts">
            <button type="button" class="btn danger-outline" data-apg-deny>Deny</button>
          </div>
          <p class="apg-foot">An agent cannot answer this page for you.</p>
        </div>`;
      dlg.querySelector('[data-apg-deny]').addEventListener('click', async (e) => {
        decisionStarted = true;
        e.currentTarget.disabled = true;
        try {
          await api(`/api/approvals/${encodeURIComponent(item.id)}/deny`, { method: 'POST' });
          settle('denied');
        } catch (err) {
          e.target.disabled = false;
          toast(err.message, 'err');
        }
      });
      const settle = (status) => {
        settled = true;
        setPendingApprovals(getPendingApprovals().filter((p) => p.id !== item.id));
        renderApprovalBanner();
        refreshApprovals();
        renderSettled(status, title);
      };
      const host = dlg.querySelector('[data-apg-pass]');
      const approveWith = (password) => {
        decisionStarted = true;
        return api(`/api/approvals/${encodeURIComponent(item.id)}/approve`, { method: 'POST', body: JSON.stringify({ password }) });
      };
      // Every Guard yes needs the Vault PIN, typed on this Loop page for this one request.
      const askExistingPin = (initialError = '') => {
        host.innerHTML = '';
        const pending = askPassword(host, {
          passwordName: passwordName(),
          submitLabel: 'Allow once',
          send: approveWith,
        });
        if (initialError) {
          const errEl = host.querySelector('.vm-err');
          if (errEl) {
            errEl.textContent = initialError;
            errEl.hidden = false;
          }
        }
        pending.then(
          (res) => {
            if (res) settle('approved');
          },
          (err) => {
            if (err?.data?.code === 'guard_no_password' && activeApprovalDialog === dlg) {
              auth.vaultPinSet = false;
              setUpHere();
              return;
            }
            toast(err.message, 'err');
            if (activeApprovalDialog === dlg) openApprovalFocusDialog(item.id);
          },
        );
      };
      // No Vault PIN yet: the owner makes one here and approves with it, without leaving this request.
      const setUpHere = () => {
        host.innerHTML = '';
        const form = document.createElement('form');
        form.className = 'vm-pass ph-no-record ph-no-capture';
        form.setAttribute('autocomplete', 'off');
        form.dataset.apgSetup = '';
        form.innerHTML = `
          <p class="vm-msg">Guard needs a Vault PIN of 6 digits. Create one now; you type it for each Guard request.</p>
          <span class="vf-f"><input name="next" ${newPinInputAttrs()} required placeholder="New Vault PIN (6 digits)" aria-label="New Vault PIN"></span>
          <span class="vf-f"><input name="again" ${newPinInputAttrs()} required placeholder="Type the 6 digits again" aria-label="Type the new Vault PIN again"></span>
          <p class="vm-err" role="alert" hidden></p>
          <button type="submit" class="btn fill vm-big">Create PIN &amp; allow once</button>`;
        host.append(form);
        const err = form.querySelector('.vm-err');
        const fail = (message) => {
          err.textContent = message;
          err.hidden = false;
        };
        form.querySelector('input')?.focus();
        form.addEventListener('submit', async (e) => {
          e.preventDefault();
          const next = form.elements.next.value;
          if (!/^[0-9]{6}$/.test(next)) {
            fail('Enter 6 digits for your Vault PIN.');
            form.elements.next.focus();
            return;
          }
          if (next !== form.elements.again.value) {
            fail('The two PINs are not the same.');
            form.elements.again.value = '';
            form.elements.again.focus();
            return;
          }
          const button = form.querySelector('button[type="submit"]');
          button.disabled = true;
          err.hidden = true;
          if (!auth.vaultPinSet) {
            try {
              await api('/api/auth/vault-pin', { method: 'POST', body: JSON.stringify({ next }) });
              auth.vaultPinSet = true;
              auth.vaultPinDigits = 6;
            } catch (failed) {
              // A PIN exists already (this page knew an old state): ask for it as usual.
              if (failed?.status === 401) {
                const status = await api('/api/auth/status').catch(() => null);
                auth.vaultPinSet = status ? status.vaultPinSet === true : true;
                if (activeApprovalDialog === dlg) askExistingPin();
                return;
              }
              button.disabled = false;
              fail(failed?.message || 'Could not save the PIN.');
              return;
            }
          }
          button.textContent = 'Allowing…';
          try {
            const res = await approveWith(next);
            if (res) settle('approved');
          } catch (failed) {
            // The PIN is saved: go to the normal Guard step, so a failed yes never keeps the owner on "Create PIN".
            if (activeApprovalDialog !== dlg) return;
            askExistingPin(`Vault PIN saved. ${failed?.message || 'Enter your Vault PIN to allow it once.'}`);
          }
        });
      };
      if (auth.vaultPinSet === false) {
        setUpHere();
        return;
      }
      askExistingPin();
    };

    const renderItem = (item) => {
      const title = String(item?.title || item?.target || 'Approval requested');
      if (!item) {
        renderSettled('not_found', '');
        return;
      }
      if (item.status && item.status !== 'pending') {
        renderSettled(item.status, title);
        return;
      }
      dlg.classList.remove('is-settled');
      if (item.guard) {
        renderGuardItem(item, title);
        return;
      }
      if (item.uiSpec && item.uiSpec.root && item.uiSpec.elements) {
        dlg.innerHTML = '';
        const rendered = renderJsonRenderDom(item.uiSpec, {
          titleId: 'approval-focus-title',
          onAction: async ({ optionId, decision, alwaysAllow, values }) => {
            decisionStarted = true;
            rendered.setBusy(true);
            rendered.showError('');
            try {
              await api(`/api/approvals/${encodeURIComponent(item.id)}/decide`, {
                method: 'POST',
                body: JSON.stringify({ optionId, decision, alwaysAllow, values }),
              });
              settled = true;
              setPendingApprovals(getPendingApprovals().filter((p) => p.id !== item.id));
              renderApprovalBanner();
              refreshApprovals();
              renderSettled(decision === 'deny' ? 'denied' : 'approved', title);
            } catch (err) {
              rendered.setBusy(false);
              rendered.showError(err?.message || 'Could not save your decision.');
            }
          },
        });
        dlg.appendChild(rendered.element);
        return;
      }
      const isDel = item.kind === 'delete' || String(item.target || '').includes(':delete:') || /^Delete\b/i.test(title);
      const showTarget = Boolean(
        item.target &&
        !isAddQuestion(item) &&
        !isInternalApprovalTarget(item.target) &&
        !title.includes(String(item.target)),
      );
      const destination = extractApprovalDestination(item.detail);
      const detailHtml = renderApprovalDetail(item.detail, { isDelete: isDel });
      const alwaysAllow = canAlwaysAllowApproval(item);
      const alwaysConn = canAlwaysAllowConnection(item);
      const allowAction = alwaysAllowActionName(item);
      const reasonText = humanApprovalReason(item.reason);
      const row = (label, value) => (value ? `<div class="apg-row"><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>` : '');
      const otherAsk = canAllowOtherComputers(item);
      const alwaysChoices = [
        otherAsk ? '<button type="button" class="vd-act" data-apf-always-other title="Sets Other computers to Allow for this account">Always allow from other computers</button>' : '',
        allowAction ? `<button type="button" class="vd-act" data-apf-always-action>${esc(alwaysAllowActionLabel(allowAction))}</button>` : '',
        alwaysAllow ? '<button type="button" class="vd-act" data-apf-always>Always allow</button>' : '',
        alwaysConn ? `<button type="button" class="vd-act" data-apf-always-conn>Always allow ${esc(approvalConnectionName(item))}</button>` : '',
      ].filter(Boolean);
      const alwaysHtml = alwaysChoices.length === 1
        ? `<div class="vd-foot">${alwaysChoices[0]}</div>`
        : alwaysChoices.length > 1
          ? `<details class="apg-more vd-more"><summary>Always allow</summary><div class="vd-foot">${alwaysChoices.join('')}</div></details>`
          : '';
      const rowsHtml = [
        row('Agent', item.agentName || 'An agent'),
        row('Reason', reasonText),
        showTarget ? row('Tool', item.target) : '',
        row(isDel ? 'Source' : 'Destination', destination),
      ].filter(Boolean).join('');
      dlg.innerHTML = `
        <div class="apg">
          <div class="apg-k">${isAddQuestion(item) ? 'Loop approval' : 'Approval'}</div>
          <h2 id="approval-focus-title" class="apg-h">${esc(title)}</h2>
          ${rowsHtml ? `<dl class="apg-rows">${rowsHtml}</dl>` : ''}
          ${detailHtml ? `<details class="apg-more"><summary>Details</summary>${detailHtml}</details>` : ''}
          <p class="field-err" data-apf-err hidden></p>
          <div class="apf-choices">
            <button type="button" class="btn fill apf-yes" data-apf-approve>${isAddQuestion(item) ? 'Add' : 'Allow once'}</button>
            <button type="button" class="btn danger-outline apf-no" data-apf-deny>${isAddQuestion(item) ? 'Not now' : 'Deny'}</button>
          </div>
          ${alwaysHtml}
        </div>
      `;
      const decide = async (approved, opts = {}) => {
        decisionStarted = true;
        const buttons = dlg.querySelectorAll('button');
        buttons.forEach((b) => { b.disabled = true; });
        const errEl = dlg.querySelector('[data-apf-err]');
        if (errEl) { errEl.hidden = true; errEl.textContent = ''; }
        try {
          const reqOpts = { method: 'POST' };
          if (approved && opts.alwaysAllow) {
            const scope = opts.alwaysAllow === 'connection' ? 'connection' : opts.alwaysAllow === 'action' ? 'action'
              : opts.alwaysAllow === 'other_computers' ? 'other_computers' : true;
            reqOpts.body = JSON.stringify({ alwaysAllow: scope });
          }
          await api(`/api/approvals/${encodeURIComponent(item.id)}/${approved ? 'approve' : 'deny'}`, reqOpts);
          settled = true;
          setPendingApprovals(getPendingApprovals().filter((p) => p.id !== item.id));
          renderApprovalBanner();
          refreshApprovals();
          renderSettled(approved ? 'approved' : 'denied', title);
        } catch (err) {
          buttons.forEach((b) => { b.disabled = false; });
          if (errEl) {
            errEl.textContent = err?.message || 'Could not save your decision.';
            errEl.hidden = false;
          }
        }
      };
      dlg.querySelector('[data-apf-approve]')?.addEventListener('click', () => decide(true));
      dlg.querySelector('[data-apf-deny]')?.addEventListener('click', () => decide(false));
      dlg.querySelector('[data-apf-always-action]')?.addEventListener('click', () => decide(true, { alwaysAllow: 'action' }));
      dlg.querySelector('[data-apf-always]')?.addEventListener('click', () => decide(true, { alwaysAllow: true }));
      dlg.querySelector('[data-apf-always-conn]')?.addEventListener('click', () => decide(true, { alwaysAllow: 'connection' }));
      dlg.querySelector('[data-apf-always-other]')?.addEventListener('click', () => decide(true, { alwaysAllow: 'other_computers' }));
    };

    dlg.addEventListener('cancel', (e) => {
      e.preventDefault();
      closeActiveApprovalDialog({ clearHash: true });
    });
    dlg.addEventListener('click', (e) => {
      if (e.target === dlg) closeActiveApprovalDialog({ clearHash: true });
    });

    const cached = getPendingApprovals().find((p) => p.id === id) || null;
    if (cached) {
      renderItem(cached);
    } else {
      dlg.classList.add('is-settled');
      dlg.innerHTML = '<div class="apf-settled"><div class="apf-settled-copy"><span id="approval-focus-title" class="apf-sub">Loading approval…</span></div></div>';
    }
    try { dlg.showModal(); } catch { dlg.setAttribute('open', ''); }
    const home = getShownSection() === 'home' ? dlg.closest('.view') : null;
    if (home && !dlg.__xpAnchor) {
      placeApprovalDialog(dlg, home);
    }
    dlg.querySelector('[autofocus]')?.focus({ preventScroll: true });

    try {
      const res = await api(`/api/approvals/${encodeURIComponent(id)}`);
      if (activeApprovalDialog !== dlg || decisionStarted || settled) return;
      const fresh = res?.approval || null;
      if (cached?.guard && fresh?.guard && fresh.status === 'pending') return;
      renderItem(fresh);
    } catch {
      if (activeApprovalDialog !== dlg || decisionStarted || settled) return;
      if (!cached) renderSettled('not_found', '');
    }
  }

  async function refreshApprovals() {
    const {
      api,
      auth,
      toast,
      clearApprovalBanner,
      renderApprovalBanner,
      focusApprovalsBanner,
      onHomeShown,
      getPendingApprovals,
      setPendingApprovals,
      getNeedsMore,
      setNeedsMore,
      getApprovalsOnHome,
      getPendingApprovalFocusId,
      setPendingApprovalFocusId,
      getPendingApprovalsFocus,
      setPendingApprovalsFocus,
    } = deps;
    if (!auth.signedIn) {
      clearApprovalBanner();
      return;
    }
    const seq = ++approvalsSeq;
    try {
      // The memory apps that do not answer and the notes that wait for one (Doop frame M7) come with the approvals.
      const [data, mem] = await Promise.all([api('/api/approvals'), api('/api/memory/config').catch(() => null)]);
      if (seq !== approvalsSeq || !auth.signedIn) return;
      setOtherComputersAllow(data?.otherComputersAllow === true);
      const before = JSON.stringify(getPendingApprovals());
      const next = Array.isArray(data?.pending)
        ? data.pending
        : (Array.isArray(data?.approvals) ? data.approvals : []);
      // The other lists of Home "Needs you" (views/home-view.js): they draw again only when they change.
      const list = (v) => (Array.isArray(v) ? v : []);
      const more = {
        keyRequests: list(data?.keyRequests),
        accountChoices: list(data?.accountChoices),
        offlineComputers: list(data?.offlineComputers),
        memoryProblems: list(mem?.problems),
        memoryWaiting: list(mem?.waiting),
        memoryConfig: mem?.config || null,
      };
      const moreBefore = JSON.stringify(getNeedsMore?.() || null);
      setNeedsMore?.(more);
      setPendingApprovals(next);
      if (!getApprovalsOnHome() || JSON.stringify(next) !== before || JSON.stringify(more) !== moreBefore) renderApprovalBanner();
      const focusId = getPendingApprovalFocusId();
      if (focusId) {
        setPendingApprovalFocusId('');
        setPendingApprovalsFocus(false);
        onHomeShown(() => openApprovalFocusDialog(focusId));
        return;
      }
      if (getPendingApprovalsFocus()) {
        if (next.length > 0) {
          if (focusApprovalsBanner()) setPendingApprovalsFocus(false);
        } else {
          setPendingApprovalsFocus(false);
          toast('No pending approvals right now.');
        }
      }
    } catch {
      // Degrade silently on background approval poll errors.
    }
  }

  return {
    closeActiveApprovalDialog,
    placeApprovalDialog,
    holdApprovalDialog,
    openApprovalFocusDialog,
    refreshApprovals,
    getActiveApprovalDialog: () => activeApprovalDialog,
  };
}
