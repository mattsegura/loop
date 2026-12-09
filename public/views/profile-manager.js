// Profile record helpers and New Profile dialog.

export const ACTIVE_PROFILE_KEY = 'loop.activeProfile';

export const PF_UPDOWN_ICON = '<svg class="pf-chev" width="12" height="12" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 8l4-4 4 4M6 12l4 4 4-4"/></svg>';
export const PF_ICON = '<svg width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.5 7.5L10 4l6.5 3.5L10 11z"/><path d="M3.5 11L10 14.5l6.5-3.5"/><path d="M3.5 14.5L10 18l6.5-3.5"/></svg>';
export const PF_CHECK_ICON = '<svg width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4.5 10.5l3.5 3.5 7.5-8"/></svg>';
export const PF_GEAR_ICON = '<svg width="14" height="14" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="10" cy="10" r="2.5"/><path d="M10 3.2v1.6M10 15.2v1.6M3.2 10h1.6M15.2 10h1.6M5.2 5.2l1.1 1.1M13.7 13.7l1.1 1.1M14.8 5.2l-1.1 1.1M6.3 13.7l-1.1 1.1"/></svg>';

export const profileIcons = { smile: '☻', star: '★', diamond: '◆', sun: '☀', leaf: '❧', briefcase: '▣' };
export const profileColors = ['slate', 'blue', 'green', 'purple', 'rose', 'amber'];

export function profileBadge(rec) {
  const glyph = rec && Object.hasOwn(profileIcons, rec.icon) ? profileIcons[rec.icon] : rec ? profileIcons.smile : PF_ICON;
  const color = profileColors.includes(rec?.color) ? rec.color : 'slate';
  return '<span aria-hidden="true" class="pf-badge pf-color-' + color + '">' + glyph + '</span>';
}

export function extractProfileRecords(data) {
  if (Array.isArray(data?.profileRecords)) {
    return data.profileRecords
      .filter((r) => r && typeof r === 'object' && typeof r.id === 'string' && r.id && r.id !== 'all')
      .map((r) => ({
        id: r.id,
        name: String(r.name || r.id),
        icon: r.icon,
        color: r.color,
        description: String(r.description || ''),
        persisted: r.persisted !== false,
        createdAt: r.createdAt || null,
        updatedAt: r.updatedAt || null,
        counts: r.counts && typeof r.counts === 'object' ? r.counts : null,
      }));
  }
  if (Array.isArray(data?.profiles)) {
    return data.profiles
      .map((p) => String(p || '').trim().toLowerCase())
      .filter((p) => p && p !== 'all')
      .map((id) => ({ id, name: id, description: '', persisted: false, counts: null }));
  }
  return [];
}

export function profileNameOf(id, profileRecords = []) {
  const list = Array.isArray(profileRecords) ? profileRecords : [];
  if (!id || id === 'all') return 'All';
  const rec = list.find((r) => r && r.id === id);
  return rec?.name || id;
}

// Strict profile isolation: 'all' shows everything; a named profile shows ONLY items assigned to it.
export function itemInActiveProfile(item, activeProfile) {
  return !activeProfile || activeProfile === 'all'
    || (Array.isArray(item?.profiles) && item.profiles.includes(activeProfile));
}

export function profileCountSummary(counts) {
  if (!counts || typeof counts !== 'object') return '';
  const parts = [];
  if (Number(counts.connections) > 0) parts.push(`${counts.connections} conn`);
  if (Number(counts.secrets) > 0) parts.push(`${counts.secrets} vault`);
  else if (Number(counts.skills) > 0) parts.push(`${counts.skills} ${counts.skills === 1 ? 'skill' : 'skills'}`);
  if (parts.length < 2 && Number(counts.memories) > 0) parts.push(`${counts.memories} mem`);
  return parts.slice(0, 2).join(' · ');
}

export function createProfileManager(deps) {
  const {
    api,
    esc,
    toast,
    uiState,
    getLatestProfileRecords,
    setLatestProfileRecords,
    isProfileRecordsLoaded,
  } = deps;

  function clearProfileMenu() {
    uiState.profileMenu = false;
    uiState.profileQuery = '';
  }

  function setActiveProfile(id) {
    const clean = typeof id === 'string' && id.trim() ? id.trim().toLowerCase() : 'all';
    uiState.activeProfile = clean;
    try {
      localStorage.setItem(ACTIVE_PROFILE_KEY, clean);
    } catch {
      /* storage off */
    }
  }

  function normalizeActiveProfile(records = getLatestProfileRecords()) {
    if (!uiState.activeProfile || uiState.activeProfile === 'all') return 'all';
    if (!isProfileRecordsLoaded()) return uiState.activeProfile;
    const exists = (Array.isArray(records) ? records : []).some((r) => r && r.id === uiState.activeProfile);
    if (!exists) setActiveProfile('all');
    return uiState.activeProfile;
  }

  const profileSwitcherHtml = () => '';
  const wireProfileSwitcher = () => {};

  function openNewProfileDialog({ onCreated, word = 'profile' } = {}) {
    const Word = word[0].toUpperCase() + word.slice(1);
    const dlg = document.createElement('dialog');
    dlg.className = 'loop-dialog pf-new-dialog';
    dlg.setAttribute('aria-labelledby', 'pf-new-title');
    dlg.innerHTML = `
      <div class="cat-add-head">
        <h3 id="pf-new-title">New ${word}</h3>
        <button type="button" class="btn sm ghost" data-pf-cancel>Cancel</button>
      </div>
      <div class="sub">Choose the connections to include in this ${word}.</div>
      <form class="form-grid" data-pf-new-form>
        <label class="field">
          <span class="lbl">Name</span>
          <input name="name" type="text" required maxlength="60" placeholder="e.g. Video research, Development" autocomplete="off">
        </label>
        <div class="field pf-new-conns" data-pf-new-conns><span class="lbl">Your connections</span><p class="d sm">Loading…</p></div>
        <div class="acts">
          <button type="submit" class="btn fill">Create ${word}</button>
        </div>
      </form>`;
    document.body.appendChild(dlg);
    dlg.addEventListener('close', () => dlg.remove());
    dlg.querySelector('[data-pf-cancel]').onclick = () => dlg.close();
    let newProfileMcps = [];
    api('/api/mcps').then((res) => {
      newProfileMcps = (Array.isArray(res?.mcps) ? res.mcps : []).slice().sort((a, b) => String(a.name || a.id).localeCompare(String(b.name || b.id)));
      const box = dlg.querySelector('[data-pf-new-conns]');
      if (!box) return;
      box.innerHTML = `<span class="lbl">Your connections <span class="pf-new-count" data-pf-new-count>0 on</span></span>${newProfileMcps.length
        ? `<div class="pf-new-list">${newProfileMcps.map((m) => `
          <label class="pf-new-row"><span class="pf-new-n">${esc(m.name || m.id)}</span>
            <input type="checkbox" class="pf-new-sw" role="switch" data-pf-new-conn="${esc(m.id)}"></label>`).join('')}</div>`
        : `<p class="d sm">No connections in Loop yet. You can add them to this ${word} later.</p>`}`;
      box.addEventListener('change', () => {
        const n = box.querySelectorAll('[data-pf-new-conn]:checked').length;
        const c = box.querySelector('[data-pf-new-count]');
        if (c) c.textContent = `${n} on`;
      });
    }).catch(() => {
      const box = dlg.querySelector('[data-pf-new-conns]');
      if (box) box.remove();
    });
    dlg.querySelector('[data-pf-new-form]').addEventListener('submit', async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      const fd = new FormData(form);
      const name = String(fd.get('name') || '').trim();
      if (!name) {
        toast(`Give the ${word} a name.`, 'err');
        form.querySelector('input[name="name"]')?.focus();
        return;
      }
      const btn = form.querySelector('button[type="submit"]');
      btn.disabled = true;
      btn.textContent = 'Creating…';
      try {
        const res = await api('/api/profiles', {
          method: 'POST',
          body: JSON.stringify({ name }),
        });
        const created = res?.profile || null;
        const picked = [...dlg.querySelectorAll('[data-pf-new-conn]:checked')].map((el) => el.dataset.pfNewConn);
        if (created?.id && picked.length) {
          btn.textContent = 'Adding connections…';
          await Promise.all(picked.map(async (id) => {
            const m = newProfileMcps.find((x) => x.id === id);
            const tags = new Set((Array.isArray(m?.profiles) ? m.profiles : []).filter((t) => t && t !== 'all'));
            tags.add(created.id);
            await api(`/api/mcps/${encodeURIComponent(id)}`, {
              method: 'PATCH',
              body: JSON.stringify({ profiles: ['all', ...[...tags].sort()] }),
            }).catch((err) => toast(err.message, 'err'));
          }));
        }
        if (created?.id) {
          setLatestProfileRecords([...getLatestProfileRecords().filter((p) => p && p.id !== created.id), created]);
        }
        dlg.close();
        toast(`Created ${word} "${created?.name || name}".`, 'ok');
        if (typeof onCreated === 'function') onCreated(created);
        else if (created?.id) location.hash = `#profiles/${encodeURIComponent(created.id)}`;
      } catch (err) {
        toast(err.message, 'err');
        btn.disabled = false;
        btn.textContent = `Create ${word}`;
      }
    });
    dlg.showModal();
    dlg.querySelector('input[name="name"]')?.focus();
  }

  function openProfileManager(initialProfileId = '') {
    const cleanId = typeof initialProfileId === 'string' && initialProfileId.trim() && initialProfileId !== 'all'
      ? initialProfileId.trim()
      : '';
    location.hash = cleanId ? `#profiles/${encodeURIComponent(cleanId)}` : '#profiles';
  }

  return {
    clearProfileMenu,
    setActiveProfile,
    normalizeActiveProfile,
    profileSwitcherHtml,
    wireProfileSwitcher,
    openNewProfileDialog,
    openProfileManager,
  };
}
