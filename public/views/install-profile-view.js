// Install Profile (#install, #install=v1.<link>): read a bundle, show what it will do, install it after the owner
// confirms, then show the checklist of what is left to connect. The server plans and installs
// (lib/profile-import.mjs); this page only shows the plan and sends the confirmations of the owner.
//   POST /api/profiles/import/preview   { link | bundle | text } or { profileId }  ->  the plan or the checklist
//   POST /api/profiles/import           { bundle, choices, confirm }               ->  { profile, checklist, errors? }
//   POST /api/profiles/import/key-form  { profileId, keyRef }                      ->  { formUrl }
// The checklist helpers at the end are also used by the Profile page (views/profiles-view.js).

const BACK_ICON = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14.5 6l-6 6 6 6"/></svg>';

const FLAG_TEXT = {
  vault_ref: 'names a Vault key',
  secret_shape: 'looks like a secret',
  command_pipe: 'runs a command',
  injection_phrase: 'tells the agent to ignore rules',
  hidden_text: 'has hidden text',
  foreign_url: 'foreign url',
  path: 'local path',
};
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const shortHash = (h) => {
  const hex = String(h || '').replace(/^sha256:/, '');
  return hex.length > 8 ? `sha256 ${hex.slice(0, 4)}…${hex.slice(-2)}` : `sha256 ${hex}`;
};

// A page that Loop opens must stay on the web: https, or the same address as this page.
export function safeOpenUrl(raw) {
  try {
    const u = new URL(String(raw || ''), location.href);
    if (u.protocol === 'https:' || u.origin === location.origin) return u.href;
  } catch { /* not an address */ }
  return '';
}

/* ------------------------------------------------------------------------------------------------------------
   The checklist: one row for each Connection of an installed Profile
   ------------------------------------------------------------------------------------------------------------ */

const ROW_BADGE = { ready: 'Ready', local_setup: 'Manual setup', blocked: 'Not installed' };

function rowSub(esc, r) {
  const bits = [];
  if (r.via) bits.push(`via ${esc(r.via)}`);
  if (r.kind === 'api') bits.push('API');
  if (r.host) bits.push(`<span class="mono">${esc(r.host)}</span>`);
  if (r.state === 'key_needed' && r.keyName) bits.push(`New key <span class="mono">${esc(r.keyName)}</span>`);
  if (r.state === 'local_setup' && r.program) bits.push(`<span class="mono">${esc(r.program)}</span> · Loop never runs local commands`);
  if (r.reason && !['key_needed', 'local_setup'].includes(r.state)) bits.push(esc(r.reason));
  return bits.join(' · ');
}

function checklistRowHtml(esc, r) {
  const ready = r.state === 'ready';
  const act = r.action && !ready && r.state !== 'blocked'
    ? `<button type="button" class="btn sm${r.state === 'local_setup' ? '' : ' fill'}" data-ck-act="${esc(r.ref)}">${esc(r.action.label || 'Open')}</button>`
    : `<span class="ip-badge${ready ? ' is-ok' : ''}">${esc(ROW_BADGE[r.state] || r.state)}</span>`;
  return `
    <li class="ip-row" data-state="${esc(r.state)}">
      <span class="rv-dot ${ready ? 'is-ok' : r.state === 'blocked' ? 'is-off' : 'is-warn'}" aria-hidden="true"></span>
      <span class="ip-row-tx"><span class="ip-row-t">${esc(r.name)}</span><span class="ip-row-s">${rowSub(esc, r) || '&nbsp;'}</span></span>
      ${act}
    </li>`;
}

/** The checklist of a Profile that Loop installed: the progress line, the rows, and the prompt that any agent can run. */
export function checklistHtml(esc, checklist) {
  const rows = Array.isArray(checklist?.connections) ? checklist.connections : [];
  const t = checklist?.totals || { ready: 0, connect: 0, local: 0, blocked: 0 };
  const total = rows.length;
  const open = rows.filter((r) => r.state !== 'ready');
  const pct = total ? Math.round((t.ready / total) * 100) : 100;
  const left = [t.connect ? `${t.connect} to connect` : '', t.local ? plural(t.local, 'local tool') : '', t.blocked ? `${t.blocked} not installed` : ''].filter(Boolean).join(' · ');
  return `
    <section class="ip-sec" aria-labelledby="ip-fin-t">
      <div class="rv-sec-h"><h2 id="ip-fin-t">${open.length ? 'Finish setup' : 'Setup'} ${open.length ? `<span class="rv-n">${open.length}</span>` : ''}</h2>
        <span class="rv-sec-note"><strong>${t.ready} of ${total} ready</strong>${left ? ` · ${esc(left)}` : ''}</span></div>
      <div class="ip-meter" role="progressbar" aria-valuemin="0" aria-valuemax="${total}" aria-valuenow="${t.ready}" aria-label="Connections ready"><span style="width:${pct}%"></span></div>
      <ul class="ip-rows">${[...open, ...rows.filter((r) => r.state === 'ready')].map((r) => checklistRowHtml(esc, r)).join('')}</ul>
    </section>
    ${checklist?.prompt ? `
    <section class="ip-sec" aria-labelledby="ip-run-t">
      <div class="rv-sec-h"><h2 id="ip-run-t">Run it in any connected agent</h2>
        <span class="rv-sec-acts"><button type="button" class="btn sm" data-ck-copy>Copy prompt</button></span></div>
      <p class="ip-quote" data-ck-prompt>${esc(checklist.prompt)}</p>
      <p class="rv-sec-note">The agent runs it under your own Allow, Ask and Guard rules.</p>
    </section>` : ''}`;
}

/**
 * Click handlers for a checklist on the page. `reload(checklist)` shows the new checklist after a step ends.
 * Every step starts on the server, and the page asks the server for the plan again: it never marks a row ready itself.
 */
export function bindChecklist(root, ui, { checklist, profileId, reload }) {
  const { api, toast, copyText } = ui;
  root.querySelector('[data-ck-copy]')?.addEventListener('click', () => copyText(checklist.prompt || '', 'Prompt copied.'));
  const refresh = async () => {
    try { reload(await api('/api/profiles/import/preview', { method: 'POST', body: JSON.stringify({ profileId }) })); } catch { /* the old list stays */ }
  };
  // The owner comes back to this tab after a sign-in or a key form: read the list again.
  // One listener for each page: a new paint takes the old one away.
  if (root.__ckFocus) window.removeEventListener('focus', root.__ckFocus);
  const onFocus = () => {
    if (root.isConnected && root.querySelector('[data-ck-act]')) refresh();
    else window.removeEventListener('focus', onFocus);
  };
  root.__ckFocus = onFocus;
  window.addEventListener('focus', onFocus);

  root.querySelectorAll('[data-ck-act]').forEach((btn) => btn.addEventListener('click', async () => {
    const row = (checklist.connections || []).find((r) => r.ref === btn.dataset.ckAct);
    if (!row?.action || btn.disabled) return;
    const a = row.action;
    btn.disabled = true;
    try {
      if (a.type === 'sign_in') {
        const id = a.connectionId || row.connectionId;
        if (!id) { toast('Sign in after the install finishes.'); return; }
        const res = await api(`/api/mcps/${encodeURIComponent(id)}/oauth/start`, { method: 'POST' });
        const url = safeOpenUrl(res?.authorizeUrl);
        if (!url) throw new Error('Loop did not get a sign-in address.');
        location.href = url;
        return;
      }
      if (a.type === 'open') {
        const id = a.connectionId || row.connectionId;
        location.hash = `#connections/${encodeURIComponent(id)}`;
        return;
      }
      if (a.type === 'hub_extract') {
        const res = await api(`/api/mcps/${encodeURIComponent(a.parentId)}/hub/extract`, {
          method: 'POST',
          body: JSON.stringify({ app: a.app, name: row.name, authorize: true, profiles: [profileId] }),
        });
        const url = safeOpenUrl(res?.signInUrl);
        if (url) { window.open(url, '_blank', 'noopener'); toast(`Opened the ${row.name} sign-in in a new tab.`, 'ok'); }
        else toast(`${row.name} is in Loop.`, 'ok');
        await refresh();
        return;
      }
      if (a.type === 'add_key') {
        const res = await api('/api/profiles/import/key-form', { method: 'POST', body: JSON.stringify({ profileId, keyRef: a.keyRef || row.keyRef }) });
        const url = safeOpenUrl(res?.formUrl);
        if (!url) throw new Error('Loop did not get a key form.');
        window.open(url, '_blank', 'noopener');
        toast('The secure key form is open in a new tab.', 'ok');
        return;
      }
      if (a.type === 'guide') {
        await copyText(`Use Loop. Read the connect-tool Skill. Then help me set up ${row.program || row.name} on this computer for the "${profileId}" Profile. Do not run a command before you show it to me.`, 'Setup prompt copied. Paste it in your agent.');
        return;
      }
      if (a.type === 'link') { location.hash = a.href || '#home'; return; }
    } catch (err) {
      toast(err?.message || 'This step did not work.', 'err');
    } finally {
      btn.disabled = false;
    }
  }));
}

/* ------------------------------------------------------------------------------------------------------------
   The page
   ------------------------------------------------------------------------------------------------------------ */

export async function renderInstallProfile(root, ui) {
  const { api, esc, toast, isCurrent } = ui;
  let given = null; // what the owner gave: a link, JSON or Markdown. The server reads it again at the install.
  let plan = null;
  let result = null; // the answer of the install
  let error = '';
  let busy = false;
  const choices = {};
  const trusted = new Set();
  let reviewed = false;
  let posture = false;

  const post = (path, body) => api(path, { method: 'POST', body: JSON.stringify(body) });

  async function read(text) {
    busy = true;
    error = '';
    paint();
    try {
      const p = await post('/api/profiles/import/preview', { text });
      if (!isCurrent()) return;
      given = text;
      plan = p;
      result = null;
      if (p.resumed || p.installed) result = { checklist: p, profile: { id: p.profile?.id }, resumed: true };
    } catch (err) {
      if (!isCurrent()) return;
      plan = null;
      error = err?.message || 'Loop could not read this bundle.';
    }
    busy = false;
    paint();
  }

  const flagsHtml = (flags) => (flags || []).map((f) => `<span class="ip-flag is-${esc(f.level)}">${esc(FLAG_TEXT[f.code] || f.code)}${f.hosts?.length ? ` · <span class="mono">${esc(f.hosts.join(', '))}</span>` : ''}</span>`).join('');

  function emptyHtml() {
    return `
      <section class="rv-page ip-page" aria-label="Install Profile">
        <a class="rv-back" href="#profiles">${BACK_ICON}<span>Profiles</span></a>
        <div class="rv-head"><div><h1 class="rv-t">Install Profile</h1><p class="rv-sub">Bring in a Profile that someone shared. You read it before Loop installs anything.</p></div></div>
        ${error ? `<p class="ip-error" role="alert">${esc(error)}</p>` : ''}
        <label class="ip-drop" data-ip-drop>
          <input type="file" accept=".json,.md,.txt,application/json,text/markdown,text/plain" data-ip-file hidden>
          <strong>Drop a <span class="mono">.loop-profile.json</span> file here</strong>
          <span>or choose a file</span>
        </label>
        <form class="ip-paste" data-ip-paste>
          <label class="rv-sec-note" for="ip-text">Or paste an install link, the bundle JSON or the Markdown of an export</label>
          <textarea id="ip-text" class="ip-ta" rows="5" spellcheck="false" placeholder="https://useloop.sh/#install=v1.…"></textarea>
          <div class="rv-sec-acts"><button type="submit" class="btn sm fill"${busy ? ' disabled' : ''}>${busy ? 'Reading…' : 'Read bundle'}</button></div>
        </form>
        <p class="rv-sec-note">Loop reads a bundle as text. Nothing is installed and no command runs until you confirm.</p>
      </section>`;
  }

  function connRowHtml(r) {
    let right;
    if (r.state === 'ready') right = '<span class="ip-badge is-ok">Ready</span>';
    else if (r.state === 'choose') {
      right = `<select class="ip-sel" data-ip-choice="${esc(r.ref)}" aria-label="Account for ${esc(r.name)}"><option value="">Pick an account</option>${(r.choices || []).map((c) => `<option value="${esc(c.id)}"${choices[r.ref] === c.id ? ' selected' : ''}>${esc(c.accountLabel || c.name)}</option>`).join('')}</select>`;
    } else if (r.state === 'key_needed') right = '<span class="ip-badge">Add key after install</span>';
    else if (r.state === 'local_setup') right = '<span class="ip-badge">Guide after install</span>';
    else if (r.state === 'blocked') right = '<span class="ip-badge is-no">Not installed</span>';
    else if (r.state === 'needs_hub') right = `<span class="ip-badge">Connect ${esc(r.via || 'the hub')} first</span>`;
    else right = '<span class="ip-badge">Connect after install</span>';
    const trust = r.newDestination
      ? `<label class="ip-trust"><input type="checkbox" data-ip-trust="${esc(r.ref)}"${trusted.has(r.ref) ? ' checked' : ''}> I trust <span class="mono">${esc(r.host)}</span></label>`
      : '';
    const sub = r.state === 'blocked' ? esc(r.reason || '') : rowSub(esc, { ...r, reason: r.state === 'connect' ? '' : r.reason });
    return `
      <li class="ip-row" data-state="${esc(r.state)}">
        <span class="rv-dot ${r.state === 'ready' ? 'is-ok' : r.state === 'blocked' ? 'is-off' : 'is-warn'}" aria-hidden="true"></span>
        <span class="ip-row-tx"><span class="ip-row-t">${esc(r.name)}${r.newDestination ? ' <span class="ip-flag is-yellow">new address</span>' : ''}</span><span class="ip-row-s">${sub || '&nbsp;'}</span>${trust}</span>
        ${right}
      </li>`;
  }

  function reviewHtml() {
    const p = plan;
    const rows = p.connections || [];
    const group = (key, title) => {
      const list = rows.filter((r) => r.group === key);
      return list.length ? `<h3 class="ip-gh">${esc(title)} <span class="rv-n">${list.length}</span></h3><ul class="ip-rows">${list.map(connRowHtml).join('')}</ul>` : '';
    };
    const dests = (p.newDestinations || []).map((d) => d.host);
    const locals = rows.filter((r) => r.state === 'local_setup').length;
    const notes = [];
    if (dests.length) notes.push(`${plural(dests.length, 'new web address', 'new web addresses')} (${dests.map((h) => `<span class="mono">${esc(h)}</span>`).join(', ')})`);
    if (locals) notes.push(plural(locals, 'local tool'));
    const posture0 = p.approvalPosture?.applicable;
    const ready = reviewed
      && (p.newDestinations || []).every((d) => trusted.has(d.ref))
      && rows.filter((r) => r.state === 'choose').every((r) => choices[r.ref]);
    return `
      <section class="rv-page ip-page" aria-label="Install ${esc(p.profile?.name)}">
        <a class="rv-back" href="#profiles">${BACK_ICON}<span>Profiles</span></a>
        <div class="rv-head"><div>
          <h1 class="rv-t">Install “${esc(p.profile?.name)}”</h1>
          <p class="rv-sub">From a bundle · <span class="mono">${esc(shortHash(p.bundleHash))}</span>${p.integrity === 'missing' ? ' · no check code' : ''} · Will save as <span class="mono">${esc(p.profile?.finalId)}</span>${p.profile?.renamed ? ' (name was taken)' : ''}</p>
        </div></div>
        ${p.partial ? '<p class="ip-banner">This bundle was installed before and did not finish. Loop adds what is missing and does not install anything twice.</p>' : ''}
        ${notes.length ? `<p class="ip-banner is-warn" role="status">This bundle names ${notes.join(' and ')}. Review before installing.</p>` : ''}
        ${!p.canInstall ? `<p class="ip-error" role="alert">${esc(p.reason || 'Loop cannot install this bundle.')}</p>` : ''}

        <section class="ip-sec" aria-labelledby="ip-sk-t">
          <div class="rv-sec-h"><h2 id="ip-sk-t">Skills <span class="rv-n">${(p.skills || []).length}</span></h2></div>
          ${(p.skills || []).length ? `<ul class="ip-rows">${p.skills.map((s, i) => `
            <li class="ip-sk">
              <div class="ip-sk-h">
                <span class="ip-row-tx"><span class="ip-row-t">${esc(s.name)}${s.finalId && s.finalId !== s.id ? ` <span class="rv-note mono">saved as ${esc(s.finalId)}</span>` : ''}</span><span class="ip-row-s">${esc(s.description || '')}${s.needs?.length ? ` · needs ${esc(s.needs.join(', '))}` : ''}</span></span>
                ${flagsHtml(s.flags)}
                <button type="button" class="btn sm ghost" data-ip-skill="${i}" aria-expanded="false">Read</button>
              </div>
              <pre class="ip-sk-pre" data-ip-pre="${i}" hidden>${esc(s.content)}</pre>
            </li>`).join('')}</ul>` : '<p class="rv-empty">This bundle has no Skills.</p>'}
        </section>

        ${p.instructions?.text ? `
        <section class="ip-sec" aria-labelledby="ip-in-t">
          <div class="rv-sec-h"><h2 id="ip-in-t">Instructions</h2>${flagsHtml(p.instructions.flags)}</div>
          <blockquote class="ip-quote">${esc(p.instructions.text)}</blockquote>
        </section>` : ''}

        <section class="ip-sec" aria-labelledby="ip-cn-t">
          <div class="rv-sec-h"><h2 id="ip-cn-t">Connections <span class="rv-n">${rows.length}</span></h2></div>
          ${group('ready', 'Already ready')}${group('connect', 'Needs a connect')}${group('local', 'Local setup needed')}${group('blocked', 'Not installed')}
          ${!rows.length ? '<p class="rv-empty">This bundle has no Connections.</p>' : ''}
        </section>

        ${(p.jobDefaults || []).length ? `
        <section class="ip-sec"><div class="rv-sec-h"><h2>Job Defaults <span class="rv-n">${p.jobDefaults.length}</span></h2></div>
          <ul class="ip-rows">${p.jobDefaults.map((d) => `<li class="ip-row"><span class="ip-row-tx"><span class="ip-row-t">${esc(d.job)}</span><span class="ip-row-s">uses ${esc(d.targetName)}</span></span></li>`).join('')}</ul>
          ${p.jobDefaultsFit ? '' : '<p class="rv-sec-note">There is no room for all of them. Loop keeps the ones that fit.</p>'}
        </section>` : ''}

        <div class="ip-confirm">
          <label class="ip-check"><input type="checkbox" data-ip-reviewed${reviewed ? ' checked' : ''}> I read the Skills and instructions</label>
          ${posture0 ? `<label class="ip-check"><input type="checkbox" data-ip-posture${posture ? ' checked' : ''}> Use the author’s stricter approval rules (${[p.approvalPosture.writes === 'ask' ? 'writes → Ask' : '', p.approvalPosture.destructive === 'ask' ? 'deletes → Ask' : ''].filter(Boolean).join(', ')})</label>` : ''}
        </div>
        <div class="ip-actions">
          <button type="button" class="btn sm ghost" data-ip-cancel>Cancel</button>
          <button type="button" class="btn sm fill" data-ip-install${ready && p.canInstall && !busy ? '' : ' disabled'}>${busy ? 'Installing…' : 'Install Profile'}</button>
        </div>
      </section>`;
  }

  function doneHtml() {
    const c = result.checklist;
    const id = result.profile?.id || c?.profile?.id || '';
    const name = c?.profile?.name || result.profile?.name || id;
    const synced = Number(result.synced) || 0;
    return `
      <section class="rv-page ip-page" aria-label="${esc(name)} installed">
        <a class="rv-back" href="#profiles">${BACK_ICON}<span>Profiles</span></a>
        <div class="rv-head"><div>
          <h1 class="rv-t">${esc(name)}</h1>
          <p class="rv-sub">${result.resumed ? 'Installed before' : 'Installed'}${synced ? ` · synced to ${plural(synced, 'agent')}` : ''}</p>
        </div>
        <div class="rv-head-r"><a class="btn sm fill" href="#profiles/${encodeURIComponent(id)}">Open Profile</a></div></div>
        ${(result.errors || []).length ? `<p class="ip-error" role="alert">${esc(result.errors.map((e) => e.message || e).join(' '))}</p>` : ''}
        ${checklistHtml(esc, c)}
      </section>`;
  }

  function paint() {
    if (!isCurrent()) return;
    root.innerHTML = result ? doneHtml() : plan ? reviewHtml() : emptyHtml();
    bind();
  }

  function bind() {
    if (result) {
      const id = result.profile?.id || result.checklist?.profile?.id || '';
      bindChecklist(root, ui, { checklist: result.checklist, profileId: id, reload: (c) => { if (isCurrent() && result) { result = { ...result, checklist: c }; paint(); } } });
      return;
    }
    if (!plan) {
      const file = root.querySelector('[data-ip-file]');
      const drop = root.querySelector('[data-ip-drop]');
      const readFile = async (f) => {
        if (!f) return;
        if (f.size > 600 * 1024) { error = 'This file is larger than 512 KB. Loop does not read it.'; paint(); return; }
        read(await f.text());
      };
      file?.addEventListener('change', () => readFile(file.files?.[0]));
      drop?.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('is-over'); });
      drop?.addEventListener('dragleave', () => drop.classList.remove('is-over'));
      drop?.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('is-over'); readFile(e.dataTransfer?.files?.[0]); });
      root.querySelector('[data-ip-paste]')?.addEventListener('submit', (e) => {
        e.preventDefault();
        const text = root.querySelector('#ip-text')?.value.trim();
        if (text) read(text); else toast('Paste a link, JSON or Markdown first.');
      });
      return;
    }
    root.querySelectorAll('[data-ip-skill]').forEach((btn) => btn.addEventListener('click', () => {
      const pre = root.querySelector(`[data-ip-pre="${btn.dataset.ipSkill}"]`);
      if (!pre) return;
      pre.hidden = !pre.hidden;
      btn.textContent = pre.hidden ? 'Read' : 'Hide';
      btn.setAttribute('aria-expanded', String(!pre.hidden));
    }));
    const sync = () => {
      const ok = reviewed
        && (plan.newDestinations || []).every((d) => trusted.has(d.ref))
        && (plan.connections || []).filter((r) => r.state === 'choose').every((r) => choices[r.ref]);
      const b = root.querySelector('[data-ip-install]');
      if (b) b.disabled = !(ok && plan.canInstall) || busy;
    };
    root.querySelector('[data-ip-reviewed]')?.addEventListener('change', (e) => { reviewed = e.target.checked; sync(); });
    root.querySelector('[data-ip-posture]')?.addEventListener('change', (e) => { posture = e.target.checked; });
    root.querySelectorAll('[data-ip-trust]').forEach((c) => c.addEventListener('change', () => { if (c.checked) trusted.add(c.dataset.ipTrust); else trusted.delete(c.dataset.ipTrust); sync(); }));
    root.querySelectorAll('[data-ip-choice]').forEach((s) => s.addEventListener('change', () => { if (s.value) choices[s.dataset.ipChoice] = s.value; else delete choices[s.dataset.ipChoice]; sync(); }));
    root.querySelector('[data-ip-cancel]')?.addEventListener('click', () => { plan = null; given = null; error = ''; reviewed = false; posture = false; trusted.clear(); paint(); });
    root.querySelector('[data-ip-install]')?.addEventListener('click', async () => {
      busy = true;
      paint();
      try {
        const res = await post('/api/profiles/import', {
          text: given,
          operationId: plan.bundleHash,
          choices,
          confirm: { reviewed, newDestinations: [...trusted], applyPosture: posture },
        });
        if (!isCurrent()) return;
        result = res;
        busy = false;
        toast(res.resumed ? 'This Profile was installed before.' : 'Profile installed.', 'ok');
        paint();
      } catch (err) {
        if (!isCurrent()) return;
        busy = false;
        toast(err?.message || 'The install did not finish. Install again to add what is missing.', 'err');
        paint();
      }
    });
  }

  if (ui.installLink) {
    const link = ui.installLink;
    ui.clearLink?.();
    await read(link);
    return;
  }
  paint();
}
