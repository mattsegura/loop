// Approval decisions for the dashboard (approve, deny, always allow, approve all), focus on the
// approvals, and clearing the #banner slot. The owner decides from the rows in Home "Needs you"
// (views/approval-row.js); away from Home, renderApprovalBanner() in app.js shows one short line
// that links there. The pure HTML and detail formatters stay top-level in app.js, so the audit
// (test/audit/probes/G7/live-app-fns.mjs) runs the live code.

import { canAllowOtherComputers } from './approval-row.js';

export function alwaysAllowActionDoneText(action) {
  if (action === 'delete') return 'Deleting items in Loop now runs automatically.';
  return 'This action now runs automatically.';
}

export function createApprovalBannerController(deps) {
  const {
    api,
    toast,
    uiState,
    inFlightApprovals,
    getPendingApprovals,
    setPendingApprovals,
    setNeedsMore,
    getShownSection,
    isAddQuestion,
    approvalConnectionName,
    openApprovalFocusDialog,
    refreshApprovals,
    renderApprovalBanner,
    passwordName,
  } = deps;

  function clearApprovalBanner() {
    setPendingApprovals([]);
    setNeedsMore?.(null);
    inFlightApprovals.clear();
    const banner = document.getElementById('banner');
    if (banner) banner.innerHTML = '';
  }

  function isPanelOpenOnPage() {
    return Boolean(document.querySelector?.('dialog[open], .st-root') || uiState.profileMenu);
  }

  async function handleApproveAllDecision(approved, items = getPendingApprovals()) {
    const list = Array.isArray(items) ? items : getPendingApprovals();
    const targets = list.filter((p) => p && !inFlightApprovals.has(p.id) && (!approved || !p.guard));
    if (targets.length === 0) return;
    const ids = targets.map((p) => p.id);
    for (const id of ids) inFlightApprovals.add(id);
    renderApprovalBanner();
    try {
      const res = await api('/api/approvals/decide-all', {
        method: 'POST',
        body: JSON.stringify({ decision: approved ? 'approve' : 'deny', ids }),
      });
      const decidedSet = new Set(Array.isArray(res?.decidedIds) ? res.decidedIds : ids);
      for (const id of ids) inFlightApprovals.delete(id);
      setPendingApprovals(getPendingApprovals().filter((p) => !decidedSet.has(p.id)));
      renderApprovalBanner();
      const count = Number(res?.count ?? decidedSet.size);
      const skipped = Number(res?.skippedGuard || 0);
      const noun = count === 1 ? 'request' : 'requests';
      const baseMsg = approved ? `Allowed ${count} ${noun}.` : `Denied ${count} ${noun}.`;
      const suffix = approved && skipped > 0 ? ` ${skipped} Guard ${skipped === 1 ? 'request still needs' : 'requests still need'} your yes on ${skipped === 1 ? 'its' : 'their'} own page.` : '';
      toast(baseMsg + suffix, approved ? 'ok' : '');
      refreshApprovals();
    } catch (err) {
      for (const id of ids) inFlightApprovals.delete(id);
      renderApprovalBanner();
      toast(err.message, 'err');
      refreshApprovals();
    }
  }

  // Moves focus to the approvals in Home "Needs you", else to the short line that links to them.
  function focusApprovalsBanner() {
    const homeApprovals = document.querySelector?.('[data-hm-group="needs"]') || document.querySelector?.('[data-hm-group="__attention"]');
    if (homeApprovals) {
      if (!homeApprovals.hasAttribute('tabindex')) homeApprovals.setAttribute('tabindex', '-1');
      homeApprovals.scrollIntoView?.({ behavior: 'smooth', block: 'start' });
      (homeApprovals.querySelector?.('[data-hm-approve]') || homeApprovals).focus?.({ preventScroll: true });
      return true;
    }
    const line = document.getElementById('banner')?.querySelector?.('.approval-line');
    if (line) {
      line.focus?.({ preventScroll: true });
      return true;
    }
    return false;
  }

  // `quiet`: Home shows the result in its own done line (Doop frame C4), so no toast. The answer is
  // { ok, approved, message } after the decision, or null when nothing was sent.
  async function handleApprovalDecision(id, approved, { alwaysAllow = false, quiet = false } = {}) {
    if (!id || inFlightApprovals.has(id)) return null;
    const item = getPendingApprovals().find((p) => p.id === id);
    // Guard: the yes is given on the request's own page, with the Vault PIN.
    if (approved && item?.guard) {
      if (getShownSection() === 'home') openApprovalFocusDialog(id);
      else location.hash = `#approvals?id=${encodeURIComponent(id)}`;
      return null;
    }
    const label = item?.title || item?.target || 'request';
    const useAlwaysAllow = Boolean(approved && alwaysAllow);
    inFlightApprovals.add(id);
    renderApprovalBanner();

    try {
      const reqOpts = { method: 'POST' };
      // An approval never changes the rights of an agent: the owner does that on the agent's page.
      if (useAlwaysAllow && alwaysAllow !== 'agent') {
        // A call that waits because Other computers is Ask: "Always allow" sets that level to Allow.
        const scope = alwaysAllow === 'connection' ? 'connection' : alwaysAllow === 'action' ? 'action'
          : canAllowOtherComputers(item) ? 'other_computers' : true;
        reqOpts.body = JSON.stringify({ alwaysAllow: scope });
      }
      const res = await api(`/api/approvals/${encodeURIComponent(id)}/${approved ? 'approve' : 'deny'}`, reqOpts);
      inFlightApprovals.delete(id);
      const gone = new Set([id, ...(Array.isArray(res?.alsoApprovedIds) ? res.alsoApprovedIds : [])]);
      setPendingApprovals(getPendingApprovals().filter((p) => !gone.has(p.id)));
      renderApprovalBanner();
      const toastMsg = isAddQuestion(item)
        ? !approved ? 'Not added.' : `${item.agentName || 'The agent'} can add it now.`
        : !approved
        ? `Denied: "${label}".`
        : useAlwaysAllow && res?.alwaysAllowed
          ? res?.scope === 'action'
            ? `${res.alsoApproved > 0 ? `Allowed ${res.alsoApproved + 1} requests.` : 'Allowed.'} ${alwaysAllowActionDoneText(res.action)}`
            : res?.scope === 'other_computers'
              ? `Allowed. Other computers is Allow for ${approvalConnectionName(item)} now.`
            : res?.scope === 'connection'
              ? `Allowed. ${approvalConnectionName(item)} tools now run without asking.`
              : `Always allowed: "${label}".`
          : `Allowed once: "${label}".`;
      if (!quiet) toast(toastMsg, approved ? 'ok' : '');
      refreshApprovals();
      return { ok: true, approved, message: toastMsg };
    } catch (err) {
      inFlightApprovals.delete(id);
      renderApprovalBanner();
      toast(err.message, 'err');
      refreshApprovals();
      return { ok: false, approved, message: '' };
    }
  }

  return {
    clearApprovalBanner,
    isPanelOpenOnPage,
    handleApproveAllDecision,
    focusApprovalsBanner,
    handleApprovalDecision,
  };
}
