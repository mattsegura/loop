import {
  askPassword,
  kindName,
  modeChoices,
  modeHead,
  modeLabel,
  modeSegment,
  saveRule,
  toolRows,
  wireRadioKeys,
} from '../approval-modes.js';
import { agentMark } from '../agent-mark.js';
import { confirmDialog, promptDialog } from '../components/confirm-dialog.js';
import { credentialFromValue, credentialHint, credentialOptions, saveCredential } from '../credential-modes.js';
import { KIND_NAMES, bindingFormHtml, bindingFromForm, bindingsForSave, effectiveKindOf, placesRowHtml, toolNamesOf, useRowHtml } from './vault-kinds.js';

// Password managers (1Password, LastPass, Bitwarden, Dashlane, Proton Pass) skip a field with these: an API key is not
// a website login.
const NO_PASSWORD_MANAGER = { 'data-1p-ignore': true, 'data-lpignore': 'true', 'data-bwignore': true, 'data-form-type': 'other', 'data-protonpass-ignore': 'true' };

export async function renderVaultCapture(root, seq, formId, deps) {
  const { api, auth, toast, render, renderLoading, getRenderSeq } = deps;
  const esc = typeof deps.esc === 'function'
    ? deps.esc
    : (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  const request = (body) =>
    api('/api/vault/capture', { method: 'POST', redirect: 'error', cache: 'no-store', body: JSON.stringify(body) });
  const openVaultNow = () => {
    if (location.hash !== '#vault') location.hash = '#vault';
    else render();
  };
  const openConnectionsNow = () => {
    if (location.hash !== '#connections') location.hash = '#connections';
    else render();
  };
  const mountDoneButtons = () => {
    root.querySelector('[data-capture-open-vault]')?.addEventListener('click', openVaultNow);
    root.querySelector('[data-capture-open-connections]')?.addEventListener('click', openConnectionsNow);
  };
  const el = (tag, attrs = {}, text = '') => {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === true) node.setAttribute(k, '');
      else if (v !== false && v !== null && v !== undefined) node.setAttribute(k, String(v));
    }
    if (text) node.textContent = text;
    return node;
  };
  const chev = deps.LN_CHEV || '<svg class="ln-chev" width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4.5 3l3 3-3 3"/></svg>';
  const checkRow = (name, text, { checked = false } = {}) => {
    const label = el('label', { class: 'vd-row field-check' });
    const input = el('input', { type: 'checkbox', name, ...(checked ? { checked: true } : {}) });
    label.append(input, el('span', {}, text));
    return { label, input };
  };
  renderLoading(root, 'Opening secure form…');
  try {
    const info = await request({ form: formId });
    if (seq !== getRenderSeq()) return;
    const { label, purpose, agent, destination, destinationLabel, connection, existingSecrets, rebind } = info;
    const isConnectionSetup = Boolean(connection && typeof connection === 'object');
    const isRebind = isConnectionSetup && connection.mode === 'rebind';
    const isUpdate = isConnectionSetup && connection.update === true;
    const savedOptions = Array.isArray(existingSecrets) ? existingSecrets : [];
    const rebindKeys = Array.isArray(rebind?.keys) ? rebind.keys : [];
    const missingKeys = isConnectionSetup && Array.isArray(connection.missingKeys) && connection.missingKeys.length > 0
      ? connection.missingKeys
      : [''];
    const hasAgent = Boolean(agent?.id && agent?.name);
    const destDisplay = destinationLabel || (typeof destination === 'string' ? destination.replace(/^(?:origin:|api:)/, '') : '');
    const connName = (isConnectionSetup && connection.name) || 'API';

    // The page follows Doop frames C5 and C6: who asks, a head, the form with a line at its left, then what was saved.
    root.innerHTML =
      '<section class="rv-page vc-page ph-no-record ph-no-capture" data-capture-view>' +
        '<p class="vc-ask" data-capture-asks hidden></p>' +
        '<div class="rv-head"><div>' +
          '<a class="vc-crumb" href="#vault">Vault ›</a>' +
          '<h1 class="rv-t" data-capture-title>Save a credential</h1>' +
          '<p class="rv-sub" data-capture-summary></p>' +
          '<p class="vc-why" data-capture-why hidden></p>' +
        '</div></div>' +
        '<p class="vd-note is-err" data-capture-warning role="alert" hidden></p>' +
        '<form class="vc-form" autocomplete="off">' +
          '<div data-capture-rows></div>' +
          '<div data-capture-checks></div>' +
          '<p class="vd-note is-err" data-capture-unlock-note hidden>Without this lock, allowed agents will ask before sending this key to a website.</p>' +
          // Who may use a new key and its kind (P1-7). Closed by default: the fast path saves a key for everyone in
          // this Loop, with the kind that Loop applies.
          '<details data-capture-access hidden>' +
            '<summary class="vd-row"><span class="vd-k">Advanced access</span><span class="vd-v">Who can use this</span>' + chev + '</summary>' +
            '<div>' +
              '<label class="vd-row"><span class="vd-k">Who can use it</span><span class="ln-sel"><select name="credential" data-capture-credential></select>' + chev + '</span></label>' +
              '<p class="vd-note" data-capture-credential-hint></p>' +
              '<label class="vd-row" data-capture-kind-wrap><span class="vd-k">Kind</span><span class="ln-sel"><select name="kind" data-capture-kind></select>' + chev + '</span></label>' +
            '</div>' +
          '</details>' +
          '<div class="vc-foot"><button type="submit" class="btn sm fill" data-capture-submit>Save to Vault</button><a class="btn sm ghost" href="#vault">Cancel</a></div>' +
        '</form>' +
        '<p class="vd-note vc-status" role="status"></p>' +
        '<div class="vc-foot" data-capture-done hidden>' +
          '<button type="button" class="btn sm fill" data-capture-open-connections hidden>Open Connections</button>' +
          '<button type="button" class="btn sm fill" data-capture-open-vault>Open Vault</button>' +
          '<a class="btn sm" href="#home">Back to Home</a>' +
          '<a class="vd-act" data-capture-allow hidden></a>' +
        '</div>' +
      '</section>';

    const titleEl = root.querySelector('[data-capture-title]');
    const asksEl = root.querySelector('[data-capture-asks]');
    const whyEl = root.querySelector('[data-capture-why]');
    const warnEl = root.querySelector('[data-capture-warning]');
    const summaryEl = root.querySelector('[data-capture-summary]');
    const rowsEl = root.querySelector('[data-capture-rows]');
    const checksEl = root.querySelector('[data-capture-checks]');
    const unlockNote = root.querySelector('[data-capture-unlock-note]');
    const submitBtn = root.querySelector('[data-capture-submit]');
    const statusEl = root.querySelector('[role=status]');
    const allowLink = root.querySelector('[data-capture-allow]');
    const openConnectionsBtn = root.querySelector('[data-capture-open-connections]');
    const openVaultBtn = root.querySelector('[data-capture-open-vault]');
    const accessEl = root.querySelector('[data-capture-access]');
    const credentialSelect = root.querySelector('[data-capture-credential]');
    const credentialHintEl = root.querySelector('[data-capture-credential-hint]');
    const kindWrap = root.querySelector('[data-capture-kind-wrap]');
    const kindSelect = root.querySelector('[data-capture-kind]');
    const where = (isConnectionSetup && connection.url) || destDisplay;
    // The agent that asked is the one agent that this form offers for "Only the agent …".
    const accessAgents = hasAgent ? [{ id: agent.id, name: agent.name }] : [];
    credentialSelect.innerHTML = credentialOptions(null, accessAgents, esc);
    kindSelect.innerHTML =
      `<option value="">Automatic</option>` +
      `<option value="connection_auth">${esc(KIND_NAMES.connection_auth)}</option>` +
      // A key that a connection uses is never a tool argument.
      (isConnectionSetup ? '' : `<option value="explicit_arg_secret">${esc(KIND_NAMES.explicit_arg_secret)}</option>`);
    if (isConnectionSetup) kindWrap.hidden = true;
    accessEl.hidden = isRebind;

    if (isRebind) {
      titleEl.textContent = `Use a saved key with ${connName}`;
      summaryEl.textContent = `An agent wants to connect ${connName} (${where}) with a saved key that is locked to other websites. Only you can let it go here.`;
    } else if (isConnectionSetup) {
      titleEl.textContent = isUpdate ? `Update ${connName}` : `Connect ${connName}`;
      summaryEl.textContent = `Loop will keep ${missingKeys.length === 1 ? 'this key' : 'these keys'} encrypted in Vault and ${isUpdate ? 'update' : 'connect'} ${connName} (${where}) in one step.`;
    } else {
      if (label) titleEl.textContent = `Add ${label}`;
      summaryEl.textContent = hasAgent
        ? 'Loop keeps it encrypted in the Vault. Agents use its name. They never see the value.'
        : 'This creates a new encrypted Vault item. It does not share the credential with an agent or connection.';
    }
    if (isConnectionSetup && connection.gone) {
      warnEl.textContent = `The connection ${connName} is not in Loop any more. Ask the agent again.`;
      warnEl.hidden = false;
    } else if (isConnectionSetup && connection.privateAddress) {
      warnEl.textContent = `Warning: ${where} points to your local computer or private network. Connect only if you trust this address.`;
      warnEl.hidden = false;
    }

    // An agent asked for this form (a Vault capture link or a connection setup): say which one and why.
    if (agent?.id) {
      const who = agent.name || 'An agent that is not in Loop any more';
      asksEl.innerHTML = `${agentMark({ name: agent.name || '' }, esc, 'vc-ask-mark')}<span><strong>${esc(who)}</strong> asks for this</span>`;
      asksEl.hidden = false;
      if (purpose) {
        whyEl.textContent = `“${purpose}”`;
        whyEl.hidden = false;
      }
      if (hasAgent) {
        allowLink.textContent = `Let ${agent.name} use it`;
        allowLink.href = `#agents?agent=${encodeURIComponent(agent.id)}&tab=access`;
      }
    }

    // One row for each key (a setup form can ask for several). A rebind form shows the saved key instead.
    const rows = [];
    if (isRebind) {
      for (const item of rebindKeys) {
        const locked = (item.allowedSinks || []).map((s) => String(s).replace(/^(?:origin:|api:)/, '').replace(/\|q=[0-9a-f]{16}$/i, ''));
        const row = el('div', { class: 'vd-row' });
        row.append(
          el('span', { class: 'vd-k' }, 'Saved key'),
          el('span', { class: 'vd-v' }, `${item.name || item.key}${locked.length ? ` · ${locked.join(', ')}` : ''}${item.guarded ? ` (${secretName})` : ''}`),
        );
        rowsEl.append(row);
      }
    } else {
      missingKeys.forEach((ref, i) => {
        const row = el('div', { 'data-capture-row': ref || 'value' });
        if (missingKeys.length > 1) {
          const head = el('div', { class: 'vd-row' });
          head.append(el('span', { class: 'vd-k' }, `Key ${i + 1} of ${missingKeys.length}`), el('span', { class: 'vd-v mono' }, ref));
          row.append(head);
        }
        let modeNew = null;
        let modeExisting = null;
        let select = null;
        if (isConnectionSetup && savedOptions.length > 0) {
          const modes = el('div', { class: 'vd-row', 'data-capture-mode': true });
          const newLabel = el('label', { class: 'field-check' });
          modeNew = el('input', { type: 'radio', name: `sourceMode${i}`, value: 'new', checked: true });
          newLabel.append(modeNew, document.createTextNode(' Enter a new key'));
          const existingLabel = el('label', { class: 'field-check' });
          modeExisting = el('input', { type: 'radio', name: `sourceMode${i}`, value: 'existing' });
          existingLabel.append(modeExisting, document.createTextNode(' Use a saved Vault key'));
          modes.append(newLabel, existingLabel);
          row.append(modes);
          const selectWrap = el('label', { class: 'vd-row', 'data-capture-existing-wrap': true, hidden: true });
          selectWrap.append(el('span', { class: 'vd-k' }, 'Saved key'));
          const selSpan = el('span', { class: 'ln-sel' });
          select = el('select', { name: `existingKey${i}` });
          for (const item of savedOptions) {
            const base = item.name && item.name !== item.key ? `${item.name} (${item.key})` : item.key;
            select.append(el('option', { value: item.key }, item.guarded ? `${base} — asks for your ${secretName}` : base));
          }
          selSpan.append(select);
          selSpan.insertAdjacentHTML('beforeend', chev);
          selectWrap.append(selSpan);
          row.append(selectWrap);
        }
        const nameWrap = el('label', { class: 'vd-row', 'data-capture-name-wrap': true });
        nameWrap.append(el('span', { class: 'vd-k' }, 'Name in Vault'));
        const nameInput = el('input', { class: 'vd-in', type: 'text', name: `label${i}`, maxlength: 120, autocomplete: 'off', spellcheck: 'false', placeholder: 'Name', ...NO_PASSWORD_MANAGER });
        nameInput.value = missingKeys.length > 1 ? `${connName} ${ref}` : label || '';
        nameWrap.append(nameInput);
        const valueWrap = el('label', { class: 'vd-row', 'data-capture-value-wrap': true });
        valueWrap.append(el('span', { class: 'vd-k' }, 'Credential'));
        const valueInput = el('input', { class: 'vd-in', type: 'password', name: `value${i}`, maxlength: 65536, autocomplete: 'off', spellcheck: 'false', placeholder: 'Paste value', required: true, ...NO_PASSWORD_MANAGER });
        valueWrap.append(valueInput);
        row.append(nameWrap, valueWrap);
        rowsEl.append(row);
        rows.push({ ref, modeExisting, select, nameWrap, nameInput, valueWrap, valueInput, selectWrap: row.querySelector('[data-capture-existing-wrap]') });
      });
    }

    // The checks under the rows. A box that confirms a risk starts unchecked.
    let destCheckbox = null;
    let agentCheckbox = null;
    let privateCheckbox = null;
    let moveCheckbox = null;
    let rebindCheckbox = null;
    if (destDisplay && !isRebind) {
      const r = checkRow('bindDestination', `Only send ${missingKeys.length > 1 ? 'these keys' : 'this key'} to ${destDisplay}`, { checked: true });
      destCheckbox = r.input;
      checksEl.append(r.label);
    }
    if (hasAgent && !isRebind) {
      const r = checkRow('allowAgent', `Allow ${agent.name} to use ${missingKeys.length > 1 ? 'these keys' : 'this key'}`, { checked: true });
      agentCheckbox = r.input;
      checksEl.append(r.label);
    }
    if (isRebind) {
      const names = rebindKeys.map((k) => k.name || k.key).join(', ') || 'the saved key';
      const r = checkRow('confirmRebind', `Also allow ${names} to be sent to ${destDisplay || where}`);
      rebindCheckbox = r.input;
      checksEl.append(r.label);
    }
    if (isConnectionSetup && connection.moves) {
      const r = checkRow('confirmMove', `Move ${connName} from ${connection.fromUrl || 'its address'} to ${connection.url}`);
      moveCheckbox = r.input;
      checksEl.append(r.label);
    }
    if (isConnectionSetup && connection.privateAddress) {
      const r = checkRow('trustPrivateAddress', 'I trust this local or private-network address');
      privateCheckbox = r.input;
      checksEl.append(r.label);
    }

    const rowUsesExisting = (row) => Boolean(row.modeExisting?.checked);
    const syncFormState = () => {
      for (const row of rows) {
        const useExisting = rowUsesExisting(row);
        if (row.selectWrap) row.selectWrap.hidden = !useExisting;
        row.nameWrap.hidden = useExisting;
        row.valueWrap.hidden = useExisting;
        row.valueInput.required = !useExisting;
      }
      const allExistingRows = rows.length > 0 && rows.every(rowUsesExisting);
      // The rule is only for a new key: a saved key keeps its own.
      accessEl.hidden = isRebind || allExistingRows;
      const credentialValue = accessEl.hidden ? '' : credentialSelect.value;
      credentialHintEl.textContent = credentialHint(credentialFromValue(credentialValue), accessAgents);
      unlockNote.hidden = !destCheckbox || destCheckbox.checked;
      const allExisting = rows.length > 0 && rows.every(rowUsesExisting);
      if (isRebind) submitBtn.textContent = `Allow & Connect ${connName}`;
      else if (isConnectionSetup) {
        const verb = isUpdate ? 'Update' : 'Connect';
        submitBtn.textContent = allExisting ? `${verb} ${connName}` : `Save & ${verb} ${connName}`;
      } else if (agentCheckbox?.checked) submitBtn.textContent = 'Save & Allow';
      else submitBtn.textContent = 'Save to Vault';
      // A box that confirms a risk must be checked before the button works.
      const confirmed = [privateCheckbox, moveCheckbox, rebindCheckbox].every((box) => !box || box.checked);
      submitBtn.disabled = !confirmed || Boolean(connection?.gone);
    };
    root.querySelector('form').addEventListener('change', syncFormState);
    syncFormState();
    mountDoneButtons();

    const form = root.querySelector('form');
    form.onsubmit = async (event) => {
      event.preventDefault();
      if (submitBtn.disabled) return;
      submitBtn.disabled = true;
      const payload = { form: formId };
      if (isRebind) {
        payload.confirmRebind = rebindCheckbox.checked;
        payload.connect = true;
      } else if (isConnectionSetup && missingKeys.length > 1) {
        payload.entries = rows.map((row) =>
          rowUsesExisting(row)
            ? { ref: row.ref, existingKey: row.select.value }
            : { ref: row.ref, value: row.valueInput.value, ...(row.nameInput.value.trim() ? { label: row.nameInput.value.trim() } : {}) },
        );
      } else {
        const row = rows[0];
        if (rowUsesExisting(row)) payload.existingKey = row.select.value;
        else {
          payload.value = row.valueInput.value;
          if (row.nameInput.value.trim()) payload.label = row.nameInput.value.trim();
        }
      }
      if (agentCheckbox) payload.allowAgent = agentCheckbox.checked;
      if (destCheckbox) payload.bindDestination = destCheckbox.checked;
      if (isConnectionSetup && !isRebind) payload.connect = true;
      if (moveCheckbox) payload.confirmMove = moveCheckbox.checked;
      if (privateCheckbox) payload.trustPrivateAddress = privateCheckbox.checked;
      if (!accessEl.hidden) {
        const credential = credentialFromValue(credentialSelect.value);
        if (credential) payload.credential = credential;
        if (kindSelect.value && !kindWrap.hidden) payload.kind = kindSelect.value;
      }
      try {
        const res = await request(payload);
        for (const row of rows) row.valueInput.value = '';
        form.remove();
        const parts = [];
        if (res?.connection) {
          parts.push(`${isUpdate ? 'Updated' : 'Connected'} ${res.connection.name || connName}.`);
          if (res.grantsAdded && agent?.name) parts.push(`${agent.name} can now use ${missingKeys.length > 1 ? 'these keys' : 'this key'}.`);
          openConnectionsBtn.hidden = false;
          openVaultBtn.classList.remove('fill');
        } else if (res?.connectionError) {
          parts.push(`Saved to Vault, but connection setup failed: ${res.connectionError}`);
        } else if (res?.grantsAdded && agent?.name) {
          parts.push(destCheckbox?.checked
            ? `Saved to Vault, allowed for ${agent.name}, and bound to ${destDisplay}.`
            : `Saved to Vault and allowed for ${agent.name}.`);
        } else {
          parts.push('Saved to Vault. No agent access was granted.');
        }
        if (res?.grantError) parts.push(`${agent?.name || 'The agent'} was not allowed to use it: ${res.grantError}`);
        statusEl.textContent = parts.join(' ');
        statusEl.classList.remove('is-err');
        statusEl.classList.toggle('is-ok', !res?.connectionError && !res?.grantError);
        const firstNew = rows.find((row) => !rowUsesExisting(row));
        const savedName = (firstNew && firstNew.nameInput.value.trim()) || label || 'The key';
        titleEl.textContent = res?.connection
          ? `${res.connection.name || connName} is ${isUpdate ? 'updated' : 'connected'}`
          : res?.connectionError ? `Saved, but ${connName} is not connected` : `${savedName} is saved`;
        asksEl.hidden = true;
        whyEl.hidden = true;
        const done = root.querySelector('[data-capture-done]');
        if (done) done.hidden = false;
        if (allowLink?.href && !res?.grantsAdded) allowLink.hidden = false;
        if (seq === getRenderSeq()) history.replaceState(null, '', '#vault');
      } catch (err) {
        statusEl.textContent = err?.message || 'Save not confirmed. Check Vault before attempting again.';
        statusEl.classList.add('is-err');
        submitBtn.disabled = false;
        syncFormState();
      }
    };
  } catch {
    if (seq === getRenderSeq()) {
      root.innerHTML =
        '<section class="rv-page vc-page" data-capture-view><div class="rv-head"><div><a class="vc-crumb" href="#vault">Vault ›</a><h1 class="rv-t">Secure form unavailable</h1><p class="rv-sub">Loop cannot open this form. The link is possibly used or too old. Ask the agent for a new one.</p></div></div><div class="vc-foot"><button type="button" class="btn sm fill" data-capture-open-vault>Open Vault</button><a class="btn sm" href="#home">Back to Home</a></div></section>';
      mountDoneButtons();
    }
  }
}

export async function renderVault(root, seq, routeParams = null, deps) {
  if (routeParams?.has('capture')) {
    return renderVaultCapture(root, seq, routeParams.get('capture'), deps);
  }
  const {
    api,
    auth,
    esc,
    toast,
    copyText,
    render,
    renderLoading,
    renderErrorState,
    getRenderSeq,
    uiState,
    LN_CHEV,
    lnIcon,
    extractProfileRecords,
    syncTopChrome,
    normalizeActiveProfile,
    profileNameOf,
    itemInActiveProfile,
    customProfilesOf,
    normalizePolicies,
    normalizeVaultType,
    vaultGroupOf,
    vaultItemName,
    vaultKindMode,
    effectiveSecretApproval,
    formatUpdatedAt,
    passwordName,
    openSettings,
  } = deps;

  const focusKey = routeParams?.get('key') || null;
  renderLoading(root, 'Loading vault…');
  let data;
  let policiesRes;
  let agentsRes;
  try {
    [data, policiesRes, agentsRes] = await Promise.all([
      api('/api/vault'),
      api('/api/policies').catch(() => null),
      api('/api/agents').catch(() => null),
    ]);
  } catch (err) {
    if (seq !== getRenderSeq()) return;
    renderErrorState(root, err, () => render());
    return;
  }
  if (seq !== getRenderSeq()) return;

  const profileRecords = extractProfileRecords(data);
  syncTopChrome(profileRecords, { loaded: true });
  const secrets = Array.isArray(data.secrets) ? data.secrets : (Array.isArray(data.items) ? data.items : []);
  let policies = normalizePolicies(data.policies || policiesRes);
  // The agents of this Loop, for "Who can use it": only one agent.
  const agents = Array.isArray(agentsRes?.agents) ? agentsRes.agents : [];
  // The connections, for the names in "Allowed places" and the form that adds a place. Loaded when needed.
  let vaultConnections = [];
  let connectionsLoaded = false;
  const loadConnections = async () => {
    if (connectionsLoaded) return vaultConnections;
    const res = await api('/api/mcps');
    vaultConnections = Array.isArray(res?.mcps) ? res.mcps.filter((m) => m && typeof m.id === 'string') : [];
    connectionsLoaded = true;
    return vaultConnections;
  };
  // After a change of the use or the places: the server says again which use applies.
  const reloadSecrets = async () => {
    const fresh = await api('/api/vault');
    if (seq !== getRenderSeq()) return;
    const list = Array.isArray(fresh?.secrets) ? fresh.secrets : [];
    secrets.splice(0, secrets.length, ...list);
    paintSecrets();
  };
  const patchVaultItem = (key, body) => api(`/api/vault/${encodeURIComponent(key)}`, { method: 'PATCH', body: JSON.stringify(body) });

  root.innerHTML = `
    <dialog class="payment-dialog vf ph-no-record ph-no-capture" aria-label="Add card">
      <form id="payment-form" class="vf-form" autocomplete="off">
        <p class="pf-add-hint" id="payment-profile-hint" hidden></p>
        <div class="vf-g">
        <span class="vf-f is-wide"><input name="number" type="text" required inputmode="numeric" pattern="[0-9 ]{12,23}" maxlength="23" placeholder="Card number" aria-label="Card number" enterkeyhint="next"></span>
        <span class="vf-f"><input name="exp" type="text" required inputmode="numeric" pattern="(0[1-9]|1[0-2]) / [0-9]{2}" maxlength="7" placeholder="MM / YY" aria-label="Expiry date" title="Month and year, like 04 / 29"></span>
        <span class="vf-f is-short"><input name="cvv" type="password" required inputmode="numeric" pattern="[0-9]{3,4}" maxlength="4" placeholder="CVV" aria-label="CVV" title="The 3 or 4 digits of the security code"></span>
        <span class="vf-f"><input name="zip" type="text" maxlength="16" placeholder="ZIP" aria-label="ZIP code (optional)" enterkeyhint="done"><button type="submit" class="vf-go" aria-label="Save"><svg width="15" height="15" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 10.5l4 4 8-9"/></svg></button></span>
        </div>
      </form>
    </dialog>
    <dialog class="loop-dialog vault-editor vf ph-no-record ph-no-capture" aria-label="Add secret">
      <form id="vault-form" class="vf-form">
        <p class="pf-add-hint" id="vault-profile-hint" hidden></p>
        <input type="hidden" name="type" value="api_key"><input type="hidden" name="category" value="">
        <div class="vf-g">
        <span class="vf-f"><input name="key" type="text" required placeholder="Name" aria-label="Name" autocomplete="off" autocorrect="off" spellcheck="false" enterkeyhint="next"></span>
        <span class="vf-f" id="vault-username-field" hidden><input name="username" type="text" inputmode="email" maxlength="200" placeholder="Username" aria-label="Username or email" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" enterkeyhint="next"></span>
        <span class="vf-f"><input name="value" type="password" required placeholder="Key" aria-label="Key" autocomplete="new-password" data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other" data-protonpass-ignore="true" autocapitalize="none" autocorrect="off" spellcheck="false" enterkeyhint="done"><button type="submit" class="vf-go" aria-label="Save"><svg width="15" height="15" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 10.5l4 4 8-9"/></svg></button></span>
        </div>
      </form>
    </dialog>

    <section class="rv-page vt-page vault-page ph-no-record ph-no-capture" aria-label="Vault">
      <div class="rv-head">
        <div><h1 class="rv-t">Vault</h1><p class="rv-sub" id="vault-sub"></p></div>
        <div class="rv-head-r"><button type="button" class="btn sm fill" data-vt-add aria-expanded="false" aria-controls="vault-add">+ Add</button></div>
      </div>
      <div class="vt-add" id="vault-add" role="group" aria-label="What do you add?" hidden>
        <span>What do you add?</span>
        <button type="button" class="rv-pill" data-vt-add-kind="api_key">API key</button>
        <button type="button" class="rv-pill" data-vt-add-kind="login">Login</button>
        <button type="button" class="rv-pill" data-vt-add-kind="payment">Card</button>
        <button type="button" class="rv-pill" data-vt-add-kind="note">Note</button>
        <button type="button" class="rv-pill" data-vt-add-kind="group">Group of keys</button>
      </div>
      <div class="rv-filters vt-filters" role="group" aria-label="Filter the Vault">
        <div class="rv-pills" id="vault-kinds" role="group" aria-label="Kind"></div>
        <input type="search" class="rv-search" id="vault-search" value="${esc(uiState.vaultSearch || '')}" placeholder="Search keys, logins, cards and notes" aria-label="Search the Vault">
      </div>
      <div id="vault-list-slot"></div>
      <p class="vt-foot">The rule of a section is on its head. One item can have its own rule. Show, and a change to Guard, ask for your 6-digit PIN. <button type="button" class="sp-link" data-vt-pin>Change the PIN in Settings ›</button></p>
    </section>
  `;

  let didScrollFocus = false;
  // The items whose "More" part is open. A change in a row draws the list again.
  const openMore = new Set();

  // A child of a group has the group in its key: "Shopify" and "Access token" make SHOPIFY_ACCESS_TOKEN.
  const groupKey = (group, name) => {
    const part = (text) => text.replace(/[^A-Za-z0-9]+/g, '_').replace(/^_+|_+$/g, '').toUpperCase();
    const [parent, child] = [part(group), part(name)];
    if (!parent || !child) return '';
    return (child.startsWith(`${parent}_`) ? child : `${parent}_${child}`).slice(0, 100);
  };

  // "New group": a parent name and its children. One element for the page, so that a new draw of the list keeps
  // what the owner typed.
  let newGroupEl = null;
  const newGroup = () => {
    if (newGroupEl) return newGroupEl;
    const rowHtml = `<div class="vault-new-row">
      <input name="name" type="text" maxlength="60" placeholder="Name" aria-label="Name" autocomplete="off" spellcheck="false">
      <input name="value" type="password" placeholder="Value" aria-label="Value" autocomplete="new-password" data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other" data-protonpass-ignore="true" autocapitalize="none" spellcheck="false">
      <button type="button" data-new-remove aria-label="Remove this row">×</button>
    </div>`;
    newGroupEl = document.createElement('div');
    newGroupEl.className = 'vault-new';
    newGroupEl.innerHTML = `
      <button type="button" class="vault-new-open ln" aria-expanded="false"><span class="ln-ic" aria-hidden="true"><span class="vault-new-plus">+</span></span><span class="ln-tx"><span class="ln-t">New group</span></span></button>
      <form class="vault-new-form" autocomplete="off" hidden>
        <input name="group" type="text" required maxlength="40" placeholder="Group name, such as Shopify" aria-label="Group name" spellcheck="false">
        <div data-new-rows>${rowHtml}</div>
        <button type="button" class="vd-act" data-new-row>+ Add another</button>
        <p class="vd-note is-err" role="alert" hidden></p>
        <div class="vault-new-foot">
          <button type="button" class="vd-act" data-new-cancel>Cancel</button>
          <button type="submit" class="vault-new-save">Save</button>
        </div>
      </form>`;
    const open = newGroupEl.querySelector('.vault-new-open');
    const form = newGroupEl.querySelector('form');
    const rows = form.querySelector('[data-new-rows]');
    const error = form.querySelector('[role="alert"]');
    const say = (text) => {
      error.textContent = text;
      error.hidden = !text;
    };
    const show = (on) => {
      form.hidden = !on;
      open.hidden = on;
      open.setAttribute('aria-expanded', String(on));
    };
    open.addEventListener('click', () => {
      show(true);
      form.elements.group.focus();
    });
    form.querySelector('[data-new-cancel]').addEventListener('click', () => {
      form.reset();
      rows.innerHTML = rowHtml;
      say('');
      show(false);
      open.focus();
    });
    form.querySelector('[data-new-row]').addEventListener('click', () => {
      rows.insertAdjacentHTML('beforeend', rowHtml);
      rows.lastElementChild.querySelector('input').focus();
    });
    rows.addEventListener('click', (event) => {
      const row = event.target.closest('[data-new-remove]')?.parentElement;
      if (!row) return;
      if (rows.children.length > 1) row.remove();
      else row.querySelectorAll('input').forEach((input) => { input.value = ''; });
    });
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (form.inert) return;
      const group = form.elements.group.value.trim();
      if (['logins', 'cards', 'notes', 'personal info', 'api keys', 'tools'].includes(group.toLowerCase())) {
        say('The Vault already has a section with that name.');
        return;
      }
      const entries = [...rows.children]
        .map((row) => {
          const name = row.querySelector('[name="name"]').value.trim();
          const value = row.querySelector('[name="value"]').value;
          return { row, name, value, key: groupKey(group, name) };
        })
        .filter((entry) => entry.name || entry.value);
      const bad = entries.find((entry) => !entry.key || !entry.value);
      if (!entries.length || bad) {
        say('Give each row a name and a value. Use letters or numbers in the names.');
        return;
      }
      // Never replace a saved item from this form.
      const taken = entries.find((entry, i) => secrets.some((s) => s.key === entry.key) || entries.findIndex((e) => e.key === entry.key) !== i);
      if (taken) {
        say(`A saved item already has the key ${taken.key}. Use another name.`);
        return;
      }
      const activeProfile = normalizeActiveProfile(profileRecords);
      form.inert = true;
      say('');
      let saved = 0;
      try {
        for (const entry of entries) {
          await api('/api/vault', {
            method: 'POST',
            body: JSON.stringify({ key: entry.key, value: entry.value, type: 'api_key', category: group, ...(activeProfile !== 'all' ? { profiles: [activeProfile] } : {}) }),
          });
          entry.row.remove();
          saved += 1;
        }
        toast(`Saved ${group}.`, 'ok');
        if (seq === getRenderSeq()) renderVault(root, seq, null, deps);
      } catch (err) {
        form.inert = false;
        say(saved ? `Saved ${saved} of ${entries.length}. ${err.message}` : err.message);
      }
    });
    return newGroupEl;
  };

  const syncDialogProfileHints = () => {
    const activeProfile = normalizeActiveProfile(profileRecords);
    const activeName = profileNameOf(activeProfile, profileRecords);
    for (const id of ['#payment-profile-hint', '#vault-profile-hint']) {
      const el = root.querySelector(id);
      if (!el) continue;
      if (activeProfile !== 'all') {
        el.hidden = false;
        el.innerHTML = `Will be added to <strong>${esc(activeName)}</strong>`;
      } else {
        el.hidden = true;
        el.textContent = '';
      }
    }
  };

  function paintTop() {
    const sub = root.querySelector('#vault-sub');
    if (!sub) return;
    const activeProfile = normalizeActiveProfile(profileRecords);
    sub.textContent = `Agents use a secret by its name. They never see the value.${activeProfile !== 'all' ? ` This shows ${profileNameOf(activeProfile, profileRecords)}.` : ''}`;
  }

  // The places that an item may go to (allowedSinks: "origin:https://api.stripe.com"), as hosts.
  const sinkHosts = (item) => [...new Set((Array.isArray(item?.allowedSinks) ? item.allowedSinks : []).map((sink) => {
    const text = String(sink || '').replace(/^(?:origin:|api:)/, '').replace(/\|.*$/, '').split(/\s/)[0];
    try { return new URL(text).host; } catch { return text; }
  }).filter(Boolean))];
  // The profiles of an item, by name; an item of no named profile is for General.
  const profilesText = (item) => {
    const names = customProfilesOf(item).map((id) => profileNameOf(id, profileRecords)).filter(Boolean);
    return names.length ? names.join(' · ') : 'General';
  };
  // The last change of an item in a row: "3 d ago", or "Nov 23" when it is older than a week.
  const shortWhen = (iso) => {
    const t = Date.parse(iso || '');
    if (!Number.isFinite(t)) return '';
    const min = Math.round((Date.now() - t) / 60000);
    if (min < 1) return 'Now';
    if (min < 60) return `${min} min ago`;
    if (min < 24 * 60) return `${Math.round(min / 60)} h ago`;
    if (min < 7 * 24 * 60) return `${Math.round(min / 1440)} d ago`;
    const d = new Date(t);
    return d.toLocaleDateString(undefined, d.getFullYear() === new Date().getFullYear() ? { month: 'short', day: 'numeric' } : { month: 'short', day: 'numeric', year: 'numeric' });
  };
  // "+ Add" opens one of the add forms; paintSecrets sets it, because the forms live in its scope.
  let openAddOf = () => {};

  function toolsHtml() {
    return `
      <section class="vault-group vault-tools" data-rail-group="tools" aria-label="Tools">
        <h2>Tools</h2>
        <ul>${toolRows(policies).map((row) => {
          const id = `tool:${row.id}`;
          const open = uiState.vaultModeOpen === id;
          return `
          <li>
            <button type="button" class="ln" data-vm-open="${esc(id)}" aria-expanded="${open}">
              ${lnIcon(row.icon)}
              <span class="ln-tx"><span class="ln-t">${esc(row.label)}</span></span>
              <span class="ln-v vm-own is-${esc(row.mode)}">${esc(modeLabel(row.mode))}</span>
              ${LN_CHEV}
            </button>
            ${open ? modeChoices({ id, mode: row.mode, label: row.label, floor: row.floor, cap: row.cap }) : ''}
          </li>`;
        }).join('')}</ul>
      </section>`;
  }

  function wireModes(slot) {
    wireRadioKeys(slot);
    const openMode = (id, focusId = id) => {
      uiState.vaultModeOpen = id;
      paintSecrets();
      slot.querySelector(`[data-vm-open="${CSS.escape(focusId)}"]`)?.focus({ preventScroll: true });
    };
    slot.querySelectorAll('[data-vm-open]').forEach((btn) => btn.addEventListener('click', () => {
      openMode(uiState.vaultModeOpen === btn.dataset.vmOpen ? '' : btn.dataset.vmOpen, btn.dataset.vmOpen);
    }));
    const pick = async (btn, host, opts) => {
      if (btn.getAttribute('aria-checked') === 'true' || host.classList.contains('is-busy')) return;
      host.classList.add('is-busy');
      host.querySelector('.vm-pass')?.remove();
      const buttons = [...host.querySelectorAll('[data-vm-pick]')];
      const before = buttons.find((b) => b.getAttribute('aria-checked') === 'true') || null;
      const show = (on) => buttons.forEach((b) => b.setAttribute('aria-checked', String(b === on)));
      show(btn);
      try {
        const res = await saveRule(host, {
          onNoPassword: (err) => {
            toast(err?.message || 'Set up a Vault PIN in Settings, under Security, before you use Guard.', 'err');
            openSettings('vault');
          },
          ...opts,
          passwordName: passwordName(),
        });
        host.classList.remove('is-busy');
        if (res) opts.saved(res);
        else show(before);
      } catch (err) {
        host.classList.remove('is-busy');
        show(before);
        toast(err.message, 'err');
      }
    };
    slot.querySelectorAll('[data-vm-list]').forEach((list) => {
      const id = list.dataset.vmList;
      const row = id.startsWith('tool:') ? toolRows(policies).find((r) => `tool:${r.id}` === id) : null;
      const what = row ? `“${row.label}”` : kindName(id);
      list.querySelectorAll('[data-vm-pick]').forEach((btn) => btn.addEventListener('click', () => {
        const mode = btn.dataset.vmPick;
        const patch = row ? row.patch(mode) : { vaultTypes: { [id]: mode } };
        pick(btn, list, {
          what,
          send: (password) => api('/api/policies', { method: 'PATCH', body: JSON.stringify({ ...patch, ...(password ? { password } : {}) }) }),
          saved: (res) => {
            policies = normalizePolicies(res);
            openMode('', id);
          },
        });
      }));
    });
    slot.querySelectorAll('[data-vm-item]').forEach((host) => {
      const key = host.dataset.vmItem;
      host.querySelectorAll('[data-vm-pick]').forEach((btn) => btn.addEventListener('click', () => {
        const item = secrets.find((s) => s.key === key);
        if (!item) return;
        const mode = btn.dataset.vmPick;
        const approval = mode === vaultKindMode(normalizeVaultType(item.type), policies) ? 'inherit' : mode;
        pick(btn, host, {
          what: `“${vaultItemName(item)}”`,
          send: (password) => api(`/api/vault/${encodeURIComponent(key)}`, { method: 'PATCH', body: JSON.stringify({ approval, ...(password ? { password } : {}) }) }),
          saved: (res) => {
            Object.assign(item, res?.secret && typeof res.secret === 'object' ? res.secret : { approval });
            paintSecrets();
            slot.querySelector(`[data-vm-item="${CSS.escape(key)}"] [aria-checked="true"]`)?.focus({ preventScroll: true });
          },
        });
      }));
    });
  }

  function paintSecrets() {
    const slot = root.querySelector('#vault-list-slot');
    if (!slot) return;
    const groups = [
      ['api_key', 'API keys'],
      ['login', 'Logins'],
      ['payment', 'Cards'],
      ['note', 'Notes'],
    ];
    const expanded = new Set([...slot.querySelectorAll('details[open]')].map((row) => row.dataset.secretRow));
    const activeProfile = normalizeActiveProfile(profileRecords);
    const scopedSecrets = secrets.filter((item) => itemInActiveProfile(item, activeProfile));
    const q = String(uiState.vaultSearch || '').trim().toLowerCase();
    const hit = (item) => !q || `${item.key} ${item.category || ''} ${item.description || ''} ${item.username || ''}`.toLowerCase().includes(q);
    const listScroll = slot.scrollTop;
    const isKind = new Set(groups.map(([kind]) => kind));
    // A built-in section for the type, or the owner's own group.
    const groupOfItem = (item) => vaultGroupOf(item, groups);
    const categoryOf = (item) => (isKind.has(vaultGroupOf(item, groups)) ? '' : String(item.category).trim());
    const custom = new Map();
    for (const item of scopedSecrets) {
      const category = categoryOf(item);
      if (category && !custom.has(category.toLowerCase())) custom.set(category.toLowerCase(), category);
    }
    const ownGroups = new Map();
    for (const item of scopedSecrets) {
      const title = categoryOf(item);
      if (title && !ownGroups.has(groupOfItem(item))) ownGroups.set(groupOfItem(item), title);
    }
    const allGroups = [
      ...groups.map(([kind, title]) => ({ kind, title, addType: kind })),
      ...[...ownGroups].sort(([, a], [, b]) => a.localeCompare(b)).map(([kind, title]) => ({ kind, title, addCat: title })),
    ];
    const shown = allGroups
      .map((g) => {
        const all = scopedSecrets.filter((item) => groupOfItem(item) === g.kind);
        return { ...g, all, items: all.filter(hit) };
      })
      .filter((g) => !q || g.items.length);
    const kindPills = allGroups
      .map((g) => ({ kind: g.kind, title: g.title, n: scopedSecrets.filter((item) => groupOfItem(item) === g.kind).length }))
      .filter((g) => g.n > 0);
    if (uiState.vaultKind && !kindPills.some((g) => g.kind === uiState.vaultKind)) uiState.vaultKind = '';
    const kindPick = uiState.vaultKind || '';
    const pillsBox = root.querySelector('#vault-kinds');
    if (pillsBox) {
      pillsBox.innerHTML = kindPills.length > 1
        ? [{ kind: '', title: 'All', n: scopedSecrets.length }, ...kindPills].map((g) => `<button type="button" class="rv-pill" data-vt-kind="${esc(g.kind)}" aria-pressed="${kindPick === g.kind}">${esc(g.title)}<span class="rv-pill-n">${esc(g.n)}</span></button>`).join('')
        : '';
      pillsBox.querySelectorAll('[data-vt-kind]').forEach((btn) => btn.addEventListener('click', () => {
        uiState.vaultKind = btn.dataset.vtKind;
        paintSecrets();
        root.querySelector(`[data-vt-kind="${CSS.escape(uiState.vaultKind)}"]`)?.focus({ preventScroll: true });
      }));
    }
    const picked = shown.filter((g) => !kindPick || g.kind === kindPick);
    const fullGroups = picked.filter((g) => g.items.length);
    // A section with no items shows only in All, so that its rule can be set before the first item.
    const emptyGroups = kindPick ? [] : picked.filter((g) => !g.items.length);
    const moveOptions = (item) => {
      const kindTitle = groups.find(([kind]) => kind === normalizeVaultType(item.type))?.[1] || 'its type';
      const current = categoryOf(item);
      return `<option value="" ${current ? '' : 'selected'}>${esc(kindTitle)}</option>
        ${[...custom.values()].sort((a, b) => a.localeCompare(b)).map((c) => `<option value="${esc(c)}" ${c.toLowerCase() === current.toLowerCase() ? 'selected' : ''}>${esc(c)}</option>`).join('')}
        <option value="__new">New group…</option>`;
    };
    slot.querySelectorAll('dialog.vf').forEach((form) => {
      form.close();
      root.prepend(form);
    });
    // The exact key, and the placeholder that an agent puts in a tool argument. A connection sign-in has no
    // placeholder: agents cannot put it in an argument. A card or a captured item has no key to read.
    const keyRowHtml = (item, type, ref) => {
      const key = type !== 'payment' && !item.key.startsWith('capture_') ? item.key : '';
      const copy = effectiveKindOf(item) === 'connection_auth' ? '' : `<button type="button" class="vd-act" data-copy-vault="${esc(ref)}">Copy for agent</button>`;
      if (!key && !copy) return '';
      return `<div class="vd-row"><span class="vd-k">${key ? 'Key name' : 'For agents'}</span><span class="vd-v mono">${esc(key)}</span>${copy}</div>`;
    };
    // Items of one service (the same first word of the title) share one row. A card, and a guest's item, stay alone.
    const serviceOf = (item) => {
      if (item.heldBy?.kind === 'guest' || normalizeVaultType(item.type) === 'payment' || categoryOf(item)) return null;
      const word = vaultItemName(item).split(' ')[0];
      if (['a', 'api', 'my', 'new', 'saved', 'the', 'test'].includes(word.toLowerCase())) return null;
      return { id: `${normalizeVaultType(item.type)}/${categoryOf(item)}/${word}`.toLowerCase(), word };
    };
    const serviceCount = new Map();
    for (const item of scopedSecrets.filter(hit)) {
      const service = serviceOf(item);
      if (service) serviceCount.set(service.id, (serviceCount.get(service.id) || 0) + 1);
    }
    const sharedService = (item) => {
      const service = serviceOf(item);
      return service && serviceCount.get(service.id) > 1 ? service : null;
    };
    // The name of a row. A key or a login says only its service ("TypeSafe"). Under a service row it says the
    // rest ("Access token").
    const rowName = (item) => {
      const name = vaultItemName(item);
      const parent = categoryOf(item);
      // In the owner's own group, the group is not said again.
      if (parent && name.toLowerCase().startsWith(`${parent.toLowerCase()} `)) {
        const child = name.slice(parent.length).trim();
        return child.charAt(0).toUpperCase() + child.slice(1);
      }
      const service = serviceOf(item);
      if (!service) return name;
      if (!sharedService(item)) return ['api_key', 'login'].includes(normalizeVaultType(item.type)) ? service.word : name;
      const rest = name.slice(service.word.length).trim();
      return rest ? rest.charAt(0).toUpperCase() + rest.slice(1) : name;
    };
    // The second line of a row: where the item may go, else the username of a login.
    const rowSub = (item) => {
      const hosts = sinkHosts(item);
      const parts = [item.username || '', hosts.length > 2 ? `${hosts.slice(0, 2).join(', ')} +${hosts.length - 2}` : hosts.join(', ')];
      return parts.filter(Boolean).join(' · ');
    };
    const wasOpen = new Map([...slot.querySelectorAll('details[data-service]:not([data-searched])')].map((el) => [el.dataset.service, el.open]));
    const listHtml = (items, rows, kind, kindMode) => {
      const drawn = new Set();
      return items.map((item, i) => {
        const service = sharedService(item);
        if (!service) return rows[i];
        if (drawn.has(service.id)) return '';
        drawn.add(service.id);
        const at = items.map((_, j) => j).filter((j) => sharedService(items[j])?.id === service.id);
        const modes = new Set(at.map((j) => effectiveSecretApproval(items[j], policies)));
        const [mode] = modes;
        const holdsLink = at.some((j) => expanded.has(items[j].key) || (!didScrollFocus && focusKey === items[j].key));
        const open = q || (wasOpen.has(service.id) ? wasOpen.get(service.id) : holdsLink);
        const noun = { api_key: 'keys', login: 'logins' }[kind] || 'items';
        return `
                <li><details class="vault-service" data-service="${esc(service.id)}" ${q ? 'data-searched' : ''} ${open ? 'open' : ''}>
                  <summary class="ln">
                    ${lnIcon(kind)}
                    <span class="ln-tx"><span class="ln-t">${esc(service.word)}</span></span>
                    ${modes.size === 1 && mode !== kindMode ? `<span class="ln-v vm-own is-${mode}">${modeLabel(mode)}</span>` : ''}
                    <span class="ln-v">${at.length} ${noun}</span>
                    ${LN_CHEV}
                  </summary>
                  <ul>${at.map((j) => rows[j]).join('')}</ul>
                </details></li>`;
      }).join('');
    };
    slot.innerHTML =
      (shown.length ? '' : '<div class="empty"><p class="et">Nothing matches</p><p class="ed">Try another search.</p></div>') +
      [...fullGroups, ...emptyGroups]
        .map(({ kind, title, items, addType, addCat }) => {
          const kindMode = vaultKindMode(kind, policies);
          const modeOpen = uiState.vaultModeOpen === kind;
          return `
      <section class="vault-group${items.length ? '' : ' is-empty'}" data-rail-group="${esc(kind)}" aria-label="${esc(title)}">
        <h2>${esc(title)}${items.length ? `<span class="vt-n">${esc(items.length)}</span>` : ''}${addCat ? '' : modeHead({ id: kind, mode: kindMode, open: modeOpen, label: title })}<button type="button" ${addType ? `data-add-type="${addType}"` : `data-add-cat="${esc(addCat)}"`} ><span class="va-add">+ Add<span class="sr-only"> to ${esc(title)}</span></span><span class="va-close"><svg width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="M4 4l12 12M16 4L4 16"/></svg><span class="sr-only">Cancel</span></span></button></h2>
        ${modeOpen ? modeChoices({ id: kind, mode: kindMode, label: title }) : ''}
        ${items.length === 0 ? '' : `
          <ul>
            ${listHtml(items, items.map((s) => {
                const updated = formatUpdatedAt(s.updatedAt);
                const ref = `{{vault:${s.key}}}`;
                const type = normalizeVaultType(s.type);
                // A group of the owner holds items of any type, so the rule of the kind is the item's own.
                const kindMode = vaultKindMode(type, policies);
                const name = vaultItemName(s);
                const mode = effectiveSecretApproval(s, policies);
                const sCustomProfiles = customProfilesOf(s);
                const sProfileVal = sCustomProfiles.includes(activeProfile) ? activeProfile : (sCustomProfiles[0] || '');
                // A credential of a guest (lib/guest-credentials.mjs): the owner sees who holds it and can delete it.
                if (s.heldBy?.kind === 'guest') {
                  return `
                <li><details class="secret-row${focusKey === s.key ? ' focus' : ''}" data-secret-row="${esc(s.key)}" ${expanded.has(s.key) || (!didScrollFocus && focusKey === s.key) ? 'open' : ''}>
                  <summary class="ln">
                    ${lnIcon(type)}
                    <span class="ln-tx"><span class="ln-t">${esc(name)}</span></span>
                    <span class="ln-v">Guest</span>
                    ${LN_CHEV}
                  </summary>
                  <div class="vd">
                    <div class="vd-row"><span class="vd-k">Held by</span><span class="vd-v">${esc(s.heldBy.name)}, a guest</span></div>
                    <p class="vd-note" data-credential-hint>${esc(credentialHint(s.credential, agents, s.heldBy.name))}</p>
                    ${s.description && s.description !== name ? `<p class="vd-note">${esc(s.description)}</p>` : ''}
                    <div class="vd-foot">
                      <button type="button" class="vd-act is-no" data-del-vault="${esc(s.key)}">Delete</button>
                      ${updated ? `<span class="vd-when">Updated ${esc(updated)}</span>` : ''}
                    </div>
                  </div>
                </details></li>
              `;
                }
                return `
                <li><details class="secret-row${focusKey === s.key ? ' focus' : ''}" data-secret-row="${esc(s.key)}" ${expanded.has(s.key) || (!didScrollFocus && focusKey === s.key) ? 'open' : ''}>
                  <summary class="ln">
                    ${lnIcon(type)}
                    <span class="ln-tx"><span class="ln-t">${esc(rowName(s))}</span>${rowSub(s) ? `<span class="vt-sub">${esc(rowSub(s))}</span>` : ''}</span>
                    ${mode === kindMode ? '' : `<span class="ln-v vm-own is-${mode}">${modeLabel(mode)}</span>`}
                    <span class="vt-who">${esc(profilesText(s))}</span>
                    <span class="vt-when"${updated ? ` title="Changed ${esc(updated)}"` : ''}>${esc(shortWhen(s.updatedAt))}</span>
                    ${LN_CHEV}
                  </summary>
                  <div class="vd">
                    ${modeSegment({ key: s.key, kind: type, mode, kindMode, label: name })}
                    <div class="vd-cred">
                      <label class="vd-row" title="${esc(credentialHint(s.credential, agents))}">
                        <span class="vd-k">Who can use it</span>
                        <span class="ln-sel"><select data-vault-credential="${esc(s.key)}" aria-label="Who can use ${esc(name)}">${credentialOptions(s.credential, agents, esc)}</select>${LN_CHEV}</span>
                      </label>
                    </div>
                    ${s.username ? `<div class="vd-row"><span class="vd-k">Username</span><span class="vd-v">${esc(s.username)}</span></div>` : ''}
                    <div class="vd-row" data-value-row><span class="vd-k">Value</span><span class="vd-v">${esc(s.masked || '••••')}</span><button type="button" class="vd-act" data-reveal="${esc(s.key)}">Show</button></div>
                    ${sinkHosts(s).length ? `<div class="vd-row"><span class="vd-k">Sent only to</span><span class="vd-v">${esc(sinkHosts(s).join(', '))}</span></div>` : ''}
                    ${placesRowHtml(s, esc, vaultConnections)}
                    <div class="vd-more" ${openMore.has(s.key) ? '' : 'hidden'}>
                      <label class="vd-row">
                        <span class="vd-k">Group</span>
                        <span class="ln-sel"><select data-vault-category="${esc(s.key)}" aria-label="Show ${esc(s.key)} under">${moveOptions(s)}</select>${LN_CHEV}</span>
                      </label>
                      ${profileRecords.length > 0 ? `
                      <label class="vd-row">
                        <span class="vd-k">Profile</span>
                        <span class="ln-sel"><select
                          data-vault-profile="${esc(s.key)}"
                          data-prev="${esc(sProfileVal)}"
                          aria-label="Profile for ${esc(s.key)}"
                        >
                          <option value="" ${!sProfileVal ? 'selected' : ''}>All</option>
                          ${profileRecords.map((rec) => `<option value="${esc(rec.id)}" ${sProfileVal === rec.id ? 'selected' : ''}>${esc(rec.name)}</option>`).join('')}
                        </select>${LN_CHEV}</span>
                      </label>` : ''}
                      ${useRowHtml(s, esc, LN_CHEV)}
                      ${keyRowHtml(s, type, ref)}
                      ${updated ? `<div class="vd-row"><span class="vd-k">Updated</span><span class="vd-v">${esc(updated)}</span></div>` : ''}
                      ${s.description && s.description !== name && s.description !== 'Credential' && type !== 'payment' ? `<p class="vd-note">${esc(s.description)}</p>` : ''}
                    </div>
                    <div class="vd-foot">
                      <button type="button" class="vd-act" data-more="${esc(s.key)}" aria-expanded="${openMore.has(s.key)}">${openMore.has(s.key) ? 'Less' : 'More'}</button>
                      <button type="button" class="vd-act is-no" data-del-vault="${esc(s.key)}">Delete</button>
                    </div>
                  </div>
                </details></li>
              `;
              }), kind, kindMode)}
          </ul>
        `}
      </section>`;
        })
        .join('') +
      (q || kindPick ? '' : `<div data-new-group-here></div>${toolsHtml()}`);
    slot.querySelector('[data-new-group-here]')?.replaceWith(newGroup());
    slot.scrollTop = listScroll;
    wireModes(slot);

    const editor = root.querySelector('.vault-editor');
    const syncVaultFormType = (typeVal, category = '') => {
      const t = normalizeVaultType(typeVal);
      const f = editor.querySelector('form').elements;
      f.type.value = t;
      f.category.value = category;
      editor.querySelector('#vault-username-field').hidden = t !== 'login';
      f.key.parentElement.classList.toggle('is-wide', t === 'login');
      f.key.autocapitalize = t === 'api_key' ? 'characters' : 'words';
      const label = category ? 'Value' : { api_key: 'Key', login: 'Password' }[t] || 'Value';
      f.value.placeholder = label;
      f.value.setAttribute('aria-label', label);
    };
    const resetEditor = () => {
      editor.querySelector('form').reset();
      syncVaultFormType('api_key');
    };
    editor.onclose = () => { if (!editor.open) resetEditor(); };
    const closeForm = (dialog) => {
      if (dialog.dispatchEvent(new Event('cancel', { cancelable: true }))) dialog.close();
    };
    const openForm = (dialog) => {
      slot.querySelectorAll('dialog.vf[open]').forEach(closeForm);
      if (dialog === editor) resetEditor();
      dialog.showModal();
    };
    openAddOf = (type) => {
      syncDialogProfileHints();
      if (type === 'payment') {
        openForm(paymentDialog);
        return;
      }
      const titles = { login: 'Add login', note: 'Add note', api_key: 'Add API key' };
      editor.setAttribute('aria-label', titles[type] || 'Add');
      openForm(editor);
      syncVaultFormType(type);
      editor.querySelector('[name="key"]').focus();
    };
    slot.querySelectorAll('[data-add-type]').forEach((button) => {
      button.onclick = () => openAddOf(button.dataset.addType);
    });
    slot.querySelectorAll('[data-add-cat]').forEach((button) => {
      button.onclick = () => {
        syncDialogProfileHints();
        editor.setAttribute('aria-label', `Add to ${button.dataset.addCat}`);
        openForm(editor);
        syncVaultFormType('api_key', button.dataset.addCat);
        editor.querySelector('[name="key"]').focus();
      };
    });
    slot.querySelectorAll('[data-vault-category]').forEach((select) => {
      const before = select.value;
      select.addEventListener('change', async () => {
        const key = select.dataset.vaultCategory;
        let category = select.value;
        if (category === '__new') {
          const entered = await promptDialog({
            title: 'New Vault group',
            label: 'Group name',
            placeholder: 'e.g. Work, Finance, Travel',
            confirmLabel: 'Create group',
          });
          category = String(entered || '').trim();
          if (!category) {
            select.value = before;
            return;
          }
        }
        select.disabled = true;
        try {
          const res = await api(`/api/vault/${encodeURIComponent(key)}`, { method: 'PATCH', body: JSON.stringify({ category }) });
          const item = secrets.find((x) => x.key === key);
          if (item) item.category = res?.secret?.category ?? category;
          toast(category ? `Moved to ${category}.` : 'Moved back under its type.', 'ok');
          paintSecrets();
        } catch (err) {
          toast(err.message, 'err');
          select.value = before;
          select.disabled = false;
        }
      });
    });

    slot.querySelectorAll('[data-vault-credential]').forEach((select) => {
      const before = select.value;
      select.addEventListener('change', async () => {
        const key = select.dataset.vaultCredential;
        const item = secrets.find((x) => x.key === key);
        const credential = credentialFromValue(select.value);
        const host = select.closest('.vd-cred') || select.parentElement;
        select.disabled = true;
        try {
          const res = await saveCredential(host, {
            what: `“${item ? vaultItemName(item) : key}”`,
            passwordName: passwordName(),
            send: (password) => api(`/api/vault/${encodeURIComponent(key)}`, {
              method: 'PATCH',
              body: JSON.stringify({ credential, ...(password ? { password } : {}) }),
            }),
          });
          if (!res) {
            select.value = before;
            select.disabled = false;
            return;
          }
          if (item) {
            if (res?.secret?.credential) item.credential = res.secret.credential;
            else delete item.credential;
          }
          toast('Saved who can use it.', 'ok');
          paintSecrets();
        } catch (err) {
          toast(err.message, 'err');
          select.value = before;
          select.disabled = false;
        }
      });
    });

    slot.querySelectorAll('[data-vault-profile]').forEach((select) => {
      select.addEventListener('change', async () => {
        const key = select.dataset.vaultProfile;
        const prev = select.dataset.prev || '';
        const val = select.value;
        const nextProfiles = val ? [val] : ['all'];
        select.disabled = true;
        try {
          const res = await api(`/api/vault/${encodeURIComponent(key)}`, {
            method: 'PATCH',
            body: JSON.stringify({ profiles: nextProfiles }),
          });
          const idx = secrets.findIndex((item) => item.key === key);
          if (idx !== -1) {
            secrets[idx] = {
              ...secrets[idx],
              ...(res?.secret && typeof res.secret === 'object' ? res.secret : {}),
              profiles: res?.secret?.profiles ?? nextProfiles,
            };
          }
          toast(val ? `Moved "${key}" to ${profileNameOf(val, profileRecords)}.` : `Moved "${key}" to All.`, 'ok');
          paintTop();
          paintSecrets();
        } catch (err) {
          select.value = prev;
          select.disabled = false;
          toast(err.message, 'err');
        }
      });
    });

    slot.querySelectorAll('[data-vault-kind]').forEach((select) => {
      select.addEventListener('change', async () => {
        const key = select.dataset.vaultKind;
        const prev = select.dataset.prev || '';
        const next = select.value;
        const item = secrets.find((x) => x.key === key);
        const places = Array.isArray(item?.argBindings) ? item.argBindings.length : 0;
        if (next !== 'explicit_arg_secret' && places > 0) {
          const ok = await confirmDialog({
            title: `Remove the allowed places of "${key}"?`,
            message: `Only an item for tool arguments has allowed places. ${places === 1 ? 'Its place goes' : `Its ${places} places go`} away.`,
            confirmLabel: 'Change the use',
          });
          if (!ok) {
            select.value = prev;
            return;
          }
        }
        select.disabled = true;
        try {
          await patchVaultItem(key, { kind: next || null });
          toast(next ? `"${key}" is now for: ${KIND_NAMES[next]}.` : `Loop now picks the use of "${key}".`, 'ok');
          await reloadSecrets();
        } catch (err) {
          select.value = prev;
          select.disabled = false;
          toast(err.message, 'err');
        }
      });
    });

    slot.querySelectorAll('[data-bind-remove]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const key = btn.dataset.bindRemove;
        const item = secrets.find((x) => x.key === key);
        const keep = (item?.argBindings || []).filter((_, i) => String(i) !== btn.dataset.bindIndex);
        const argBindings = bindingsForSave(keep);
        if (!argBindings) {
          toast('This item has a place that this page cannot change. Change it with the Loop API.', 'err');
          return;
        }
        btn.disabled = true;
        try {
          await patchVaultItem(key, { kind: 'explicit_arg_secret', argBindings });
          toast('Place removed. A use there now asks you first.', 'ok');
          await reloadSecrets();
        } catch (err) {
          btn.disabled = false;
          toast(err.message, 'err');
        }
      });
    });

    slot.querySelectorAll('[data-bind-add]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const key = btn.dataset.bindAdd;
        const item = secrets.find((x) => x.key === key);
        const existing = bindingsForSave(item?.argBindings || []);
        if (!existing) {
          toast('This item has a place that this page cannot change. Change it with the Loop API.', 'err');
          return;
        }
        btn.disabled = true;
        let connections;
        try {
          connections = await loadConnections();
        } catch (err) {
          btn.disabled = false;
          toast(err.message, 'err');
          return;
        }
        btn.disabled = false;
        btn.hidden = true;
        btn.insertAdjacentHTML('afterend', bindingFormHtml(item, esc, LN_CHEV, connections));
        const form = btn.parentElement.querySelector(`[data-bind-form]`);
        const errorLine = form.querySelector('[data-bind-error]');
        const tools = form.querySelector('[data-bind-tools]');
        const close = () => {
          form.remove();
          btn.hidden = false;
          btn.focus();
        };
        form.elements.connectionId.addEventListener('change', () => {
          const conn = connections.find((c) => c.id === form.elements.connectionId.value);
          tools.innerHTML = toolNamesOf(conn).map((name) => `<option value="${esc(name)}"></option>`).join('');
        });
        form.querySelector('[data-bind-cancel]').addEventListener('click', close);
        form.addEventListener('submit', async (event) => {
          event.preventDefault();
          const place = bindingFromForm({
            connectionId: form.elements.connectionId.value,
            tool: form.elements.tool.value,
            path: form.elements.path.value,
          });
          if (place.error) {
            errorLine.textContent = place.error;
            errorLine.hidden = false;
            return;
          }
          const submit = form.querySelector('[type="submit"]');
          submit.disabled = true;
          try {
            await patchVaultItem(key, { kind: 'explicit_arg_secret', argBindings: [...existing, place] });
            toast('Place allowed. Loop fills the item there at once.', 'ok');
            await reloadSecrets();
          } catch (err) {
            submit.disabled = false;
            errorLine.textContent = err.message;
            errorLine.hidden = false;
          }
        });
        form.elements.connectionId.focus();
      });
    });

    slot.querySelectorAll('[data-more]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.dataset.more;
        const open = !openMore.has(key);
        if (open) openMore.add(key);
        else openMore.delete(key);
        btn.closest('.vd').querySelector('.vd-more').hidden = !open;
        btn.setAttribute('aria-expanded', String(open));
        btn.textContent = open ? 'Less' : 'More';
      });
    });

    slot.querySelectorAll('[data-copy-vault]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const ref = btn.dataset.copyVault;
        copyText(ref, `Copied ${ref}`);
      });
    });

    if (focusKey && !didScrollFocus) {
      const focused = slot.querySelector('.secret-row.focus');
      if (focused) {
        didScrollFocus = true;
        focused.scrollIntoView({ block: 'center' });
      }
    }

    slot.querySelectorAll('[data-reveal]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const key = btn.dataset.reveal;
        const row = btn.closest('[data-secret-row]');
        if (!row) return;
        const existingBox = row.querySelector('.reveal-box');
        if (existingBox) {
          clearTimeout(existingBox._hideTimer);
          existingBox.remove();
          btn.textContent = 'Show';
          return;
        }
        // Showing a value always needs the Vault PIN, typed for this one value.
        if (auth?.vaultPinSet === false) {
          toast('Set up a Vault PIN first, in Settings, under Security.', 'err');
          openSettings('vault');
          return;
        }
        const box = document.createElement('div');
        box.className = 'reveal-box ph-no-record ph-no-capture';
        btn.closest('[data-value-row]').after(box);
        btn.textContent = 'Cancel';
        const hideBox = () => {
          clearTimeout(box._hideTimer);
          box.remove();
          if (btn.isConnected) btn.textContent = 'Show';
        };
        let res = null;
        try {
          res = await askPassword(box, {
            passwordName: passwordName(),
            message: `Enter your ${passwordName()} to show this value.`,
            send: (password) => api(`/api/vault/${encodeURIComponent(key)}/reveal`, {
              method: 'POST',
              body: JSON.stringify({ password }),
            }),
          });
        } catch (err) {
          if (err?.data?.code === 'guard_no_password') {
            auth.vaultPinSet = false;
            hideBox();
            toast(err.message || 'Set up a Vault PIN first.', 'err');
            openSettings('vault');
            return;
          }
          toast(err.message, 'err');
        }
        if (!res || !row.isConnected || !box.isConnected) {
          hideBox();
          return;
        }
        box.classList.add('is-shown');
        box.innerHTML = `
          <pre class="code">${esc(res.value)}</pre>
          <span class="vd-when">Hides in 30 seconds</span>
          <button type="button" class="vd-act" data-copy-revealed>Copy</button>
        `;
        btn.textContent = 'Hide';
        box.querySelector('[data-copy-revealed]')?.addEventListener('click', () => copyText(res.value, 'Copied value.'));
        box._hideTimer = setTimeout(hideBox, 30000);
      });
    });

    slot.querySelectorAll('[data-del-vault]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const key = btn.dataset.delVault;
        const ok = await confirmDialog({
          title: `Delete "${key}"?`,
          message: `Any connection or agent using {{vault:${key}}} will stop working.`,
          confirmLabel: 'Delete secret',
          danger: true,
        });
        if (!ok) return;
        btn.disabled = true;
        btn.textContent = 'Deleting…';
        try {
          await api(`/api/vault/${encodeURIComponent(key)}`, { method: 'DELETE' });
          toast(`Deleted secret "${key}".`, 'ok');
          renderVault(root, seq, null, deps);
        } catch (err) {
          toast(err.message, 'err');
          btn.disabled = false;
          btn.textContent = 'Delete';
        }
      });
    });
  }

  const paymentDialog = root.querySelector('.payment-dialog');
  const paymentForm = paymentDialog.querySelector('form');
  const numberInput = paymentForm.elements.number;
  const expInput = paymentForm.elements.exp;
  paymentForm.oninput = (event) => {
    if (event.target === expInput) {
      let d = expInput.value.replace(/[^0-9]/g, '');
      if (d.length === 6) d = d.slice(0, 2) + d.slice(4);
      if (/^[2-9]/.test(d)) d = `0${d}`;
      const deleting = event.inputType?.startsWith('delete');
      expInput.value = d.length > 2 || (d.length === 2 && !deleting) ? `${d.slice(0, 2)} / ${d.slice(2, 4)}` : d;
      if (d.length >= 4 && expInput.matches(':valid')) paymentForm.elements.cvv.focus();
    }
    const digits = numberInput.value.replace(/ /g, '');
    const amex = /^3[47]/.test(digits);
    if (event.target === numberInput && /^[0-9]+$/.test(digits) && numberInput.selectionStart === numberInput.value.length) {
      numberInput.value = (amex ? digits.replace(/^(.{4})(.{1,6})(.*)$/, '$1 $2 $3') : digits.replace(/(.{4})/g, '$1 ')).trim();
    }
    numberInput.setCustomValidity(/^[0-9]{12,19}$/.test(digits) ? '' : 'Enter a valid card number.');
    if (event.target === numberInput && !event.inputType?.startsWith('delete') && digits.length === (amex ? 15 : 16) && !expInput.value && numberInput.matches(':valid')) expInput.focus();
  };
  root.querySelectorAll('.vf-form').forEach((form) =>
    form.addEventListener('keydown', (e) => {
      if (e.key !== 'Enter' || e.isComposing || e.target.tagName !== 'INPUT') return;
      const fields = [...form.querySelectorAll('input')].filter((f) => f.offsetParent);
      const next = fields.slice(fields.indexOf(e.target) + 1).find((f) => !f.value);
      if (!next) return;
      e.preventDefault();
      next.focus();
    }),
  );
  paymentDialog.onclose = () => {
    paymentForm.reset();
    numberInput.setCustomValidity('');
  };
  paymentForm.onsubmit = async (event) => {
    event.preventDefault();
    if (paymentForm.inert) return;
    const fields = Object.fromEntries(new FormData(paymentForm));
    const number = fields.number.replace(/ /g, '');
    const brand =
      [[/^4/, 'Visa'], [/^(5[1-5]|2[2-7])/, 'Mastercard'], [/^3[47]/, 'Amex'], [/^6(011|4|5)/, 'Discover']].find(([re]) =>
        re.test(number),
      )?.[1] || 'Card';
    const name = `${brand} ${number.slice(-4)}`;
    const [expiryMonth, expiryYear] = fields.exp.split(' / ');
    const key = 'CARD_' + crypto.randomUUID().replaceAll('-', '');
    const value = JSON.stringify({
      number,
      expiryMonth,
      expiryYear,
      cvv: fields.cvv,
      billingZip: fields.zip.trim(),
      lastFour: number.slice(-4),
    });
    const activeProfile = normalizeActiveProfile(profileRecords);
    paymentForm.inert = true;
    paymentDialog.classList.add('is-busy');
    paymentDialog.oncancel = (ev) => ev.preventDefault();
    try {
      await api('/api/vault', {
        method: 'POST',
        body: JSON.stringify({
          key,
          value,
          type: 'payment',
          description: name,
          approval: 'inherit',
          ...(activeProfile !== 'all' ? { profiles: [activeProfile] } : {}),
        }),
      });
      paymentDialog.close();
      toast('Card saved.', 'ok');
      if (seq === getRenderSeq()) renderVault(root, seq, null, deps);
    } catch (err) {
      toast(err.message, 'err');
    } finally {
      paymentForm.inert = false;
      paymentDialog.classList.remove('is-busy');
      paymentDialog.oncancel = null;
    }
  };

  root.querySelector('#vault-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const form = e.currentTarget;
    if (form.inert) return;
    const fd = new FormData(form);
    const username = String(fd.get('username') || '').trim();
    const type = normalizeVaultType(fd.get('type'));
    const category = String(fd.get('category') || '').trim();
    const typed = String(fd.get('key') || '').trim();
    const key = category ? groupKey(category, typed) : typed.replace(/\s+/g, '_');
    const value = String(fd.get('value') || '');
    if (!key || !value) return;
    const activeProfile = normalizeActiveProfile(profileRecords);
    const payload = {
      key,
      value,
      type,
      ...(type === 'login' && username ? { username } : {}),
      ...(category ? { category } : {}),
      ...(activeProfile !== 'all' ? { profiles: [activeProfile] } : {}),
    };
    const typeLabels = { api_key: 'API key', login: 'login', payment: 'card', note: 'note' };

    form.inert = true;
    form.parentElement.classList.add('is-busy');
    try {
      await api('/api/vault', { method: 'POST', body: JSON.stringify(payload) });
      toast(`Saved secret "${key}".`, 'ok');
      renderVault(root, seq, null, deps);
    } catch (err) {
      if (err?.status === 409 && err?.data?.code === 'VAULT_EXISTS') {
        const existing = err.data.existing || secrets.find((s) => s.key === key) || { key, type: 'api_key', approval: 'inherit' };
        const beforeType = normalizeVaultType(existing.type);
        const beforeMode = err.data.existingApproval || effectiveSecretApproval(existing, policies);
        const afterMode = effectiveSecretApproval({ ...existing, type }, policies);
        const who = existing.username ? ` (${existing.username})` : '';
        const parts = [
          `"${key}" already exists as a ${typeLabels[beforeType] || beforeType}${who}.`,
          beforeType !== type
            ? `Replacing it changes its type to ${typeLabels[type] || type}.`
            : 'Replacing it overwrites the saved value.',
          beforeMode !== afterMode
            ? `Its approval rule will change from ${modeLabel(beforeMode)} to ${modeLabel(afterMode)}.`
            : `Its approval rule stays ${modeLabel(beforeMode)}.`,
          'Cancel keeps the existing item unchanged.',
        ];
        const ok = await confirmDialog({
          title: `Replace "${key}"?`,
          message: parts.join(' '),
          confirmLabel: 'Replace item',
          danger: true,
        });
        if (!ok) {
          form.inert = false;
          form.parentElement.classList.remove('is-busy');
          return;
        }
        try {
          const saved = await saveRule(form.parentElement, {
            send: (password) =>
              api('/api/vault', {
                method: 'POST',
                body: JSON.stringify({ ...payload, overwrite: true, ...(password ? { password } : {}) }),
              }),
            passwordName: passwordName(),
          });
          if (!saved) {
            form.inert = false;
            form.parentElement.classList.remove('is-busy');
            return;
          }
          toast(`Replaced secret "${key}".`, 'ok');
          renderVault(root, seq, null, deps);
          return;
        } catch (replaceErr) {
          toast(replaceErr.message, 'err');
          form.inert = false;
          form.parentElement.classList.remove('is-busy');
          return;
        }
      }
      toast(err.message, 'err');
      form.inert = false;
      form.parentElement.classList.remove('is-busy');
    }
  });

  paintTop();
  paintSecrets();
  // An item with allowed places shows the names of their connections: load them once, then paint again.
  if (secrets.some((item) => Array.isArray(item.argBindings) && item.argBindings.length > 0)) {
    loadConnections()
      .then(() => {
        if (seq === getRenderSeq()) paintSecrets();
      })
      .catch(() => {});
  }
  root.querySelector('#vault-search')?.addEventListener('input', (e) => {
    uiState.vaultSearch = e.currentTarget.value;
    paintSecrets();
  });
  const addBtn = root.querySelector('[data-vt-add]');
  const addBox = root.querySelector('#vault-add');
  const showAdd = (on) => {
    addBox.hidden = !on;
    addBtn.setAttribute('aria-expanded', String(on));
  };
  addBtn?.addEventListener('click', () => {
    showAdd(addBox.hidden);
    if (!addBox.hidden) addBox.querySelector('[data-vt-add-kind]')?.focus();
  });
  addBox?.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    showAdd(false);
    addBtn.focus();
  });
  addBox?.querySelectorAll('[data-vt-add-kind]').forEach((btn) => btn.addEventListener('click', () => {
    const kind = btn.dataset.vtAddKind;
    showAdd(false);
    if (kind !== 'group') {
      openAddOf(kind);
      return;
    }
    // The form of a new group is at the end of the list, which shows with no search and no kind filter.
    if (uiState.vaultSearch || uiState.vaultKind) {
      uiState.vaultSearch = '';
      uiState.vaultKind = '';
      const search = root.querySelector('#vault-search');
      if (search) search.value = '';
      paintSecrets();
    }
    const group = newGroup();
    group.scrollIntoView({ block: 'center' });
    group.querySelector('.vault-new-open')?.click();
  }));
  root.querySelector('[data-vt-pin]')?.addEventListener('click', () => openSettings('vault'));
}
