// OAuth consent handoff/restore/picker helpers and Device Approval screen.
//
// NOTE: renderOAuthConsentScreen()'s top-level consent prompt markup remains in
// public/app.js so G7-01 (test/audit/probes/G7/live-app-fns.mjs) inspects the live
// OAuth consent screen directly with zero code duplication.

import { esc } from '../core/utils.js';
import { mountOAuthConsentPicker, renderOAuthHandoffFallback, wireOAuthManualLinkToggle } from '../oauth-consent-view.js';
import { groupConnectionsByCategory, renderConnLogo } from './connection-helpers.js';
import { GET_STARTED_PROMPT } from './home-view.js';

export function stopPendingRedirect() {
  try {
    if (typeof window !== 'undefined' && typeof window.stop === 'function') window.stop();
  } catch {
    // ignore
  }
}

export function renderOAuthHandoffResult(view, status, name, errMsg = '', { copyText } = {}) {
  stopPendingRedirect();
  if (status === 'connected') {
    document.title = 'Connected · Loop';
    view.innerHTML = `
      <section class="hero" id="loop-oauth-screen">
        <h1>${esc(name)} is connected</h1>
        <p class="intro">Go back to <strong>${esc(name)}</strong> and ask it something that uses Loop. If it was open, restart it first.</p>
        <div class="oauth-try"><span>${esc(GET_STARTED_PROMPT)}</span><button type="button" class="btn sm" data-oauth-try>Copy</button></div>
        <p class="intro">Loop ticks “Let it use Loop” on Home when the first call comes in.</p>
        <div class="acts center"><a class="btn fill" href="/">Open Loop</a></div>
      </section>
    `;
    view.querySelector('[data-oauth-try]')?.addEventListener('click', () => copyText?.(GET_STARTED_PROMPT, 'Copied. Paste it into your agent.'));
    return;
  }
  if (status === 'failed') {
    document.title = 'Connection failed · Loop';
    view.innerHTML = `
      <section class="hero" id="loop-oauth-screen">
        <h1>"${esc(name)}" couldn't finish connecting</h1>
        <p class="intro" role="alert">${esc(errMsg || 'The agent could not complete the sign-in handshake. Start sign-in again in your agent.')}</p>
        <div class="acts center"><a class="btn fill" href="/">Open Loop</a></div>
      </section>
    `;
    return;
  }
  document.title = 'Sign-in expired · Loop';
  view.innerHTML = `
    <section class="hero" id="loop-oauth-screen">
      <h1>"${esc(name)}" didn't finish connecting</h1>
      <p class="intro" role="alert">The sign-in link expired before <strong>${esc(name)}</strong> completed the handshake. Start sign-in again in your agent.</p>
      <div class="acts center"><a class="btn fill" href="/">Open Loop</a></div>
    </section>
  `;
}

export function startOAuthHandoffWatch(view, name, redirectUrl = '', { api, copyText, oauthTxId } = {}) {
  let stopped = false;
  let pollTimer = null;
  let fallbackTimer = null;
  const cleanup = () => {
    stopped = true;
    if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
    if (fallbackTimer) { clearTimeout(fallbackTimer); fallbackTimer = null; }
  };
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('pagehide', cleanup, { once: true });
  }

  let authCode = '';
  if (redirectUrl) {
    try {
      authCode = new URL(redirectUrl, location.origin).searchParams.get('code') || '';
    } catch { /* ignore */ }
  }

  const fallbackHtml = redirectUrl && typeof renderOAuthHandoffFallback === 'function'
    ? renderOAuthHandoffFallback({ name, redirectUrl, esc })
    : '';

  document.title = 'Finishing connection · Loop';
  view.innerHTML = `
    <section class="hero" id="loop-oauth-screen">
      <div class="spin" aria-hidden="true"></div>
      <h1>Finishing connection to "${esc(name)}"&hellip;</h1>
      <p class="intro" role="status">${redirectUrl ? `Sending sign-in back to <strong>${esc(name)}</strong> and waiting for it to finish connecting.` : `Waiting for <strong>${esc(name)}</strong> to finish signing in to Loop.`}</p>
    </section>
    ${fallbackHtml}
  `;

  if (redirectUrl) {
    view.querySelector('#oauth-copy-code')?.addEventListener('click', () => {
      copyText?.(authCode || redirectUrl, 'Code copied.');
    });
    view.querySelector('#oauth-copy-callback')?.addEventListener('click', () => {
      copyText?.(redirectUrl, 'Link copied.');
    });
    if (typeof wireOAuthManualLinkToggle === 'function') wireOAuthManualLinkToggle(view);
    view.querySelector('#oauth-open-callback')?.addEventListener('click', () => {
      stopPendingRedirect();
      location.assign(redirectUrl);
    });
    fallbackTimer = setTimeout(() => {
      if (stopped) return;
      const fb = view.querySelector('#oauth-handoff-fallback');
      if (fb) fb.hidden = false;
    }, 2500);
  }

  const pollStatus = async () => {
    if (stopped) return;
    try {
      const st = await api(`/api/oauth/requests/${encodeURIComponent(oauthTxId)}/status`);
      if (stopped) return;
      const resolvedName = st?.clientName || name;
      if (st?.status === 'connected' || st?.status === 'failed' || st?.status === 'expired') {
        cleanup();
        renderOAuthHandoffResult(view, st.status, resolvedName, st.error || '', { copyText });
        return;
      }
    } catch (pollErr) {
      if (stopped) return;
      if (pollErr?.status === 404) {
        cleanup();
        renderOAuthHandoffResult(view, 'expired', name, '', { copyText });
        return;
      }
    }
    if (!stopped) pollTimer = setTimeout(pollStatus, 1000);
  };
  pollTimer = setTimeout(pollStatus, 700);
}

// The consent screen for a request that targets the local Mac workspace before this session has
// restored it. The local Loop password unlock sits inline on the same consent screen; on success the
// caller reloads the request in place (no second full-page screen). POST /api/auth/claim-local still
// requires this Mac and the original Loop password (THREAT_MODEL.md: claim-local).
export function renderOAuthLocalRestore(view, clientName, { api, toast, oauthTxId, onRestored }) {
  document.title = 'Connect agent · Loop';
  view.innerHTML = `
    <section class="hero oc-hero" id="loop-oauth-screen">
      <h1>Connect "${esc(clientName)}" to Loop</h1>
      <p class="intro"><strong>${esc(clientName)}</strong> wants access to your Local Mac workspace. Unlock it with your local Loop password to choose what it can use.</p>
      <form class="form-grid oc-restore-form ph-no-record ph-no-capture" id="oauth-local-restore-form">
        <label class="field">
          <span class="lbl">Local Loop password</span>
          <input type="password" name="password" autocomplete="current-password" required>
        </label>
        <p class="hint" id="oauth-restore-err" role="alert"></p>
        <div class="acts center">
          <button type="submit" class="btn fill" id="oauth-restore-submit">Unlock and continue</button>
          <button type="button" class="btn" id="oauth-deny">Cancel</button>
        </div>
      </form>
    </section>
  `;
  view.querySelector('#oauth-local-restore-form input[name="password"]')?.focus?.();
  view.querySelector('#oauth-local-restore-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const errEl = view.querySelector('#oauth-restore-err');
    const submit = view.querySelector('#oauth-restore-submit');
    const pwd = String(form.querySelector('input[name="password"]')?.value || '');
    form.inert = true;
    if (submit) submit.textContent = 'Unlocking…';
    if (errEl) errEl.textContent = '';
    try {
      await api('/api/auth/claim-local', { method: 'POST', body: JSON.stringify({ password: pwd }) });
      toast('Local workspace unlocked.', 'ok');
      await onRestored?.();
    } catch (err) {
      form.inert = false;
      if (submit) submit.textContent = 'Unlock and continue';
      if (errEl) errEl.textContent = err?.message || 'Could not unlock the local workspace.';
    }
  });
  view.querySelector('#oauth-deny')?.addEventListener('click', async () => {
    try {
      const res = await api(`/api/oauth/requests/${encodeURIComponent(oauthTxId)}/deny`, { method: 'POST' });
      if (res?.redirectUrl) location.assign(res.redirectUrl);
      else location.replace('/');
    } catch {
      location.replace('/');
    }
  });
}

export function wireOAuthConsentActions(view, {
  api,
  toast,
  copyText,
  oauthTxId,
  oauthProfiles,
  defaultOauthProfile,
  clientName,
  currentAgent,
}) {
  const pickerCtrl = typeof mountOAuthConsentPicker === 'function'
    ? mountOAuthConsentPicker(view, {
        esc,
        api,
        renderConnLogo,
        groupConnectionsByCategory,
        oauthProfiles,
        defaultProfile: defaultOauthProfile,
        clientName,
        currentAgent,
        offerOneConnection: true,
      })
    : { getApprovalPayload() { throw new Error('Reload Loop to review access before connecting.'); } };

  view.addEventListener('click', async (e) => {
    const btn = e.target?.closest?.('#oauth-allow, [data-oauth-allow]');
    if (!btn || btn.disabled) return;
    const allAllowBtns = [...view.querySelectorAll('#oauth-allow, [data-oauth-allow]')];
    const labels = allAllowBtns.map((b) => b.textContent);
    for (const b of allAllowBtns) {
      b.disabled = true;
      b.textContent = 'Connecting…';
    }
    try {
      const payload = pickerCtrl.getApprovalPayload();
      const approveOpts = { method: 'POST' };
      if (payload && (payload.access || (payload.profile && payload.profile !== 'all'))) {
        approveOpts.body = JSON.stringify(payload);
      }
      const res = await api(`/api/oauth/requests/${encodeURIComponent(oauthTxId)}/approve`, approveOpts);
      if (!res?.redirectUrl) throw new Error('Missing callback URL');
      startOAuthHandoffWatch(view, clientName, res.redirectUrl, { api, copyText, oauthTxId });
      location.assign(res.redirectUrl);
    } catch (err) {
      toast(err?.message || 'Could not authorize agent.', 'err');
      for (const [index, b] of allAllowBtns.entries()) {
        b.disabled = false;
        b.textContent = labels[index];
      }
    }
  });

  view.querySelector('#oauth-deny')?.addEventListener('click', async (e) => {
    e.currentTarget.disabled = true;
    try {
      const res = await api(`/api/oauth/requests/${encodeURIComponent(oauthTxId)}/deny`, { method: 'POST' });
      if (res?.redirectUrl) location.assign(res.redirectUrl);
      else location.replace('/');
    } catch {
      location.replace('/');
    }
  });
}

export async function recoverOAuthConsentError(view, err, { api, copyText, oauthTxId }) {
  if (err?.status !== 404) return false;
  try {
    const st = await api(`/api/oauth/requests/${encodeURIComponent(oauthTxId)}/status`);
    const name = st?.clientName || 'MCP Client';
    if (st?.status === 'connected' || st?.status === 'failed') {
      renderOAuthHandoffResult(view, st.status, name, st.error || '', { copyText });
      return true;
    }
    if (st?.status === 'waiting') {
      startOAuthHandoffWatch(view, name, '', { api, copyText, oauthTxId });
      return true;
    }
  } catch {
    // Fall through to expired state in caller.
  }
  return false;
}

// Device Approval on /?loop-device=1 (or /?loop-device=<code> from verification_uri_complete).
// One screen: the code entry and, once a valid code is entered, the requesting client name, the
// access drawer and Connect appear inline below the same hero, with no second full-page render.
// The user code stays mandatory; approve and deny go to the server with the owner's session cookie.
export async function renderDeviceApprovalScreen(initialCode, deps) {
  const { api, toast, uiState, hideDashboardNavigation, resetView } = deps;
  hideDashboardNavigation();
  const main = document.getElementById('main');
  if (!main) return;
  document.title = 'Connect device · Loop';
  const view = resetView(main);
  const fromLink = Boolean(initialCode) && initialCode !== '1';

  view.innerHTML = `
    <section class="hero" id="loop-device-screen">
      <h1 id="dc-title">Connect your agents to Loop</h1>
      <p class="intro" id="dc-intro">Enter the 8-character code shown on your computer.</p>
    </section>
    <section class="oc-restore-form" id="dc-entry">
      <form id="dc-code-form">
        <label class="vd-row" for="dc-code-input">
          <span class="vd-k">Code</span>
          <input type="text" id="dc-code-input" class="vd-in mono" placeholder="ABCD-EFGH" autocomplete="off" spellcheck="false" maxlength="12" aria-label="Sign-in code" required value="${fromLink ? esc(initialCode) : ''}">
          <button type="submit" class="vd-act" id="dc-code-submit">Continue</button>
        </label>
        <p class="vd-note is-err" id="dc-code-err" role="alert" hidden></p>
        <div class="vd-foot">
          <a class="vd-act" href="/">Cancel</a>
        </div>
      </form>
    </section>
    <div id="dc-consent"></div>
  `;

  const titleEl = view.querySelector('#dc-title');
  const introEl = view.querySelector('#dc-intro');
  const entry = view.querySelector('#dc-entry');
  const form = view.querySelector('#dc-code-form');
  const input = view.querySelector('#dc-code-input');
  const errEl = view.querySelector('#dc-code-err');
  const submitBtn = view.querySelector('#dc-code-submit');
  const consentHost = view.querySelector('#dc-consent');
  let lookupSeq = 0;

  const setEntryBusy = (busy) => {
    if (input) input.disabled = busy;
    if (submitBtn) {
      submitBtn.disabled = busy;
      submitBtn.textContent = busy ? 'Checking…' : 'Continue';
    }
  };
  const showEntryError = (msg) => {
    if (!errEl) return;
    errEl.textContent = msg || '';
    errEl.hidden = !msg;
  };
  const resetToEntry = () => {
    lookupSeq += 1;
    if (consentHost) consentHost.replaceChildren();
    if (entry) entry.hidden = false;
    if (titleEl) titleEl.textContent = 'Connect your agents to Loop';
    if (introEl) introEl.textContent = 'Enter the 8-character code shown on your computer.';
    setEntryBusy(false);
    input?.focus?.();
  };

  const revealConsent = (data, enteredCode) => {
    const req = data.request || {};
    const clientName = req.clientName || 'Loop CLI';
    const userCode = req.userCode || enteredCode;
    const agents = Array.isArray(req.agents) ? req.agents : [];
    const selectedIds = new Set(agents.map((a) => a.id));
    const oauthProfiles = Array.isArray(data?.profileRecords) ? data.profileRecords : [];
    const requestedProfile = typeof req.requestedProfile === 'string' ? req.requestedProfile : '';
    const activePref = typeof uiState !== 'undefined' && uiState?.activeProfile ? uiState.activeProfile : 'all';
    const defaultProfile = (requestedProfile && oauthProfiles.some((p) => p && p.id === requestedProfile))
      ? requestedProfile
      : (oauthProfiles.some((p) => p && p.id === activePref) ? activePref : 'all');

    // Update the same hero in place, then fill the panel under it.
    // The client name comes from the request, so the intro says it is unverified.
    if (titleEl) titleEl.textContent = `Connect "${clientName}" to Loop`;
    if (introEl) introEl.innerHTML = `<strong>${esc(clientName)}</strong> wants to connect to Loop. Verify code <code class="dc-code-pill">${esc(userCode)}</code> matches your computer. Approve only if you started this sign-in yourself.`;
    // Apps that are in Loop already keep what they have: the choice on this page is for the new ones.
    const connectedIds = new Set(Array.isArray(data?.connectedAgents) ? data.connectedAgents : []);
    const keptNames = agents.filter((a) => connectedIds.has(a.id)).map((a) => a.name || a.id);
    if (introEl && keptNames.length) {
      const note = document.createElement('span');
      note.className = 'dc-kept-note';
      note.textContent = ` Already connected: ${keptNames.join(', ')}. ${keptNames.length === 1 ? 'It keeps' : 'They keep'} the Profile and limits that ${keptNames.length === 1 ? 'it has' : 'they have'} now. Change them in Agents.`;
      introEl.append(note);
    }
    if (entry) entry.hidden = true;

    const panel = document.createElement('div');
    panel.id = 'dc-consent-panel';
    panel.innerHTML = `
      <div class="acts center">
        <button type="button" class="btn fill" id="oauth-allow">Connect</button>
        <button type="button" class="btn" id="oauth-deny">Cancel</button>
        ${fromLink ? '' : '<button type="button" class="btn" id="dc-change-code">Use a different code</button>'}
      </div>
      ${agents.length > 0 ? `
        <section class="dc-agents-wrap" aria-label="Agents to connect">
          <p class="intro">The agent names below come from the app.</p>
          <div class="dc-agents" id="dc-agents">
            ${agents.map((a) => `
              <label class="dc-agent-chip">
                <input type="checkbox" value="${esc(a.id)}" checked>
                <span>${esc(a.name)}</span>
              </label>
            `).join('')}
          </div>
        </section>
      ` : ''}
      <section class="oc-drawer" id="oc-drawer" aria-label="Choose what ${esc(clientName)} can access">
        <div class="oc-drawer-in">
          <div id="oc-picker"></div>
        </div>
      </section>
    `;
    consentHost?.replaceChildren(panel);

    panel.querySelectorAll('#dc-agents input[type="checkbox"]').forEach((box) => {
      box.addEventListener('change', () => {
        if (box.checked) selectedIds.add(box.value);
        else selectedIds.delete(box.value);
      });
    });

    const pickerCtrl = typeof mountOAuthConsentPicker === 'function'
      ? mountOAuthConsentPicker(panel, {
          esc,
          api,
          renderConnLogo,
          groupConnectionsByCategory,
          oauthProfiles,
          defaultProfile,
          clientName,
        })
      : { getApprovalPayload: () => ({ profile: defaultProfile }) };

    panel.addEventListener('click', async (e) => {
      const btn = e.target?.closest?.('#oauth-allow');
      if (!btn || btn.disabled) return;
      if (agents.length > 0 && selectedIds.size === 0) {
        toast('Select at least one agent to connect.', 'err');
        return;
      }
      btn.disabled = true;
      btn.textContent = 'Connecting…';
      try {
        const payload = pickerCtrl.getApprovalPayload() || {};
        if (agents.length > 0) payload.agents = [...selectedIds];
        const res = await api(`/api/oauth/device/${encodeURIComponent(userCode)}/approve`, {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        const count = Array.isArray(res?.agents) ? res.agents.length : selectedIds.size;
        const names = Array.isArray(res?.agents) ? res.agents.map((a) => a.name).join(', ') : clientName;
        document.title = 'Connected · Loop';
        view.innerHTML = `
          <section class="hero" id="loop-device-screen">
            <h1>Approved</h1>
            <p class="intro">Loop authorized <strong>${esc(names || clientName)}</strong> (${count} ${count === 1 ? 'agent' : 'agents'}). Loop will write the agent config files automatically. You can close this tab.</p>
            <div class="acts center"><a class="btn fill" href="/">Open Loop</a></div>
          </section>
        `;
      } catch (err) {
        toast(err?.message || 'Could not approve device sign-in.', 'err');
        btn.disabled = false;
        btn.textContent = 'Connect';
      }
    });

    panel.querySelector('#oauth-deny')?.addEventListener('click', async (e) => {
      e.currentTarget.disabled = true;
      try {
        await api(`/api/oauth/device/${encodeURIComponent(userCode)}/deny`, { method: 'POST' });
      } catch {
        // Ignore errors and return to Loop home.
      }
      location.replace('/');
    });
    panel.querySelector('#dc-change-code')?.addEventListener('click', () => resetToEntry());
  };

  const lookup = async (code) => {
    const seq = ++lookupSeq;
    showEntryError('');
    setEntryBusy(true);
    try {
      const data = await api(`/api/oauth/device/${encodeURIComponent(code)}`);
      if (seq !== lookupSeq) return;
      revealConsent(data, code);
    } catch (err) {
      if (seq !== lookupSeq) return;
      setEntryBusy(false);
      showEntryError(err?.message || 'That code is invalid or expired. Check your computer and try again.');
      input?.focus?.();
    }
  };

  form?.addEventListener('submit', (e) => {
    e.preventDefault();
    const entered = String(input?.value || '').trim();
    if (entered) lookup(entered);
  });

  if (fromLink) await lookup(String(initialCode));
  else input?.focus?.();
}
