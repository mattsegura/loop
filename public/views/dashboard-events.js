// Live SSE event stream (/events), deferred refresh coordinator, and Command Palette wiring.

import { agentRows } from '../agents-view.js';
import { openAgentPopup, refreshOpenAgentActivity } from '../agent-popup.js';
import { openAddAgent } from '../add-agent.js';
import { openAddConnectionPopup, openConnectionPopup, refreshOpenConnectionStatus } from '../connection-popup.js';
import { initCommandPalette } from '../components/command-palette.js';

const SSE_RECONNECT_BACKOFF_MS = [2000, 5000, 15000];
const AGENTS_REFRESH_SECTIONS = new Set(['home', 'agents', 'profiles', 'settings']);
const CONNECTIONS_REFRESH_SECTIONS = new Set(['connections', 'home', 'profiles', 'settings', 'skills']);
const CONFIG_REFRESH_SECTIONS = new Set(['home', 'profiles', 'settings', 'skills']);

export function createDashboardEventsController(deps) {
  const {
    api,
    auth,
    toast,
    render,
    uiState,
    PROJECTS_IN_UI,
    oauthTxId,
    deviceCodeParam,
    parseRoute,
    clearPrefetch,
    clearApprovalBanner,
    refreshApprovals,
    lockDashboard,
    clerkSessionToken,
    getClerk,
    getActiveClerkSession,
    getShownSection,
    getOAuthFinishing,
    getSettingsPop,
    setAuthCheck,
    onHomeShown,
    agentPopupCtx,
    connectionPopupCtx,
    openNewProfileDialog,
    getLatestProfileRecords,
    setLatestProfileRecords,
    setActiveProfile,
    syncTopChrome,
  } = deps;

  let dashboardEvents = null;
  let dashboardEventsReconnectTimer = null;
  let dashboardEventsBackoffIdx = 0;
  let dashboardEventsBootId = null;
  let connectionsRefreshWaiting = false; // a Connections update is held until the form in use is done
  let connectionsRefreshTimer = null;
  let agentsRefreshWaiting = false; // an Agents update is held until the form/row/dialog in use is done
  let agentsRefreshTimer = null;
  let memoryRefreshWaiting = false; // a Memory update is held until editing/panels close
  let memoryRefreshTimer = null;
  let configRefreshWaiting = false; // a policies/profiles/skills update is held until forms/dialogs close
  let configRefreshTimer = null;
  let reloadWaiting = false; // a data-change redraw is held until the owner leaves the field or dialog
  let reloadTimer = null;

  function setConnectionsRefreshWaiting(val) {
    connectionsRefreshWaiting = Boolean(val);
  }

  function clearWaitingFlags() {
    connectionsRefreshWaiting = false;
    agentsRefreshWaiting = false;
    memoryRefreshWaiting = false;
    configRefreshWaiting = false;
    reloadWaiting = false;
  }

  // Whether the focus is in a field: a redraw would lose what is typed there.
  function editingField() {
    const el = document.activeElement;
    if (!el) return false;
    if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT') return true;
    if (el.isContentEditable) return true;
    const editable = el.getAttribute?.('contenteditable');
    return typeof editable === 'string' && editable !== 'false';
  }

  // A Connections update that arrives while a form, popup, or dialog is in use is held, not dropped.
  function connectionsRefreshBlocked() {
    if (getOAuthFinishing()) return true;
    if (uiState.profileMenu) return true;
    if (editingField()) return true;
    return Boolean(document.querySelector('dialog[open], .st-root'));
  }

  const routeOf = () => (typeof parseRoute === 'function' ? (parseRoute() || {}) : {});

  function applyConnectionsRefresh() {
    if (!connectionsRefreshWaiting || !auth.signedIn) return;
    const { section } = routeOf();
    const shown = getShownSection();
    if (!CONNECTIONS_REFRESH_SECTIONS.has(section) && !CONNECTIONS_REFRESH_SECTIONS.has(shown)) {
      connectionsRefreshWaiting = false; // other pages load fresh data when they open
      return;
    }
    if (connectionsRefreshBlocked()) return;
    connectionsRefreshWaiting = false;
    render();
  }

  // Checked a moment after focus moves or a click lands, so the click's own handler runs first.
  function scheduleConnectionsRefresh() {
    if (!connectionsRefreshWaiting || connectionsRefreshTimer) return;
    connectionsRefreshTimer = setTimeout(() => {
      connectionsRefreshTimer = null;
      applyConnectionsRefresh();
    }, 250);
  }

  // An Agents update that arrives while an agent edit form, popup, or modal dialog is active is
  // held until the owner finishes editing or closes the popup/dialog.
  function agentsRefreshBlocked() {
    if (uiState.profileMenu) return true;
    if (editingField()) return true;
    return Boolean(document.querySelector('dialog[open], .st-root'));
  }

  function applyAgentsRefresh() {
    if (!agentsRefreshWaiting || !auth.signedIn) return;
    const { section } = routeOf();
    const shown = getShownSection();
    if (!AGENTS_REFRESH_SECTIONS.has(section) && !AGENTS_REFRESH_SECTIONS.has(shown)) {
      agentsRefreshWaiting = false;
      return;
    }
    if (agentsRefreshBlocked()) return;
    agentsRefreshWaiting = false;
    render();
  }

  function scheduleAgentsRefresh() {
    if (!agentsRefreshWaiting || agentsRefreshTimer) return;
    agentsRefreshTimer = setTimeout(() => {
      agentsRefreshTimer = null;
      applyAgentsRefresh();
    }, 250);
  }

  function memoryRefreshBlocked() {
    if (uiState.profileMenu) return true;
    if (editingField()) return true;
    if (document.querySelector('dialog[open], .st-root')) return true;
    return Boolean(document.querySelector('[data-mem-edit-form]'));
  }

  function applyMemoryRefresh() {
    if (!memoryRefreshWaiting || !auth.signedIn) return;
    const { section } = routeOf();
    if (section !== 'memory' && section !== 'home' && section !== 'profiles') {
      memoryRefreshWaiting = false;
      return;
    }
    if (memoryRefreshBlocked()) return;
    memoryRefreshWaiting = false;
    render();
  }

  function scheduleMemoryRefresh() {
    if (!memoryRefreshWaiting || memoryRefreshTimer) return;
    memoryRefreshTimer = setTimeout(() => {
      memoryRefreshTimer = null;
      applyMemoryRefresh();
    }, 250);
  }

  function applyConfigRefresh() {
    if (!configRefreshWaiting || !auth.signedIn) return;
    const { section } = routeOf();
    const shown = getShownSection();
    if (!CONFIG_REFRESH_SECTIONS.has(section) && !CONFIG_REFRESH_SECTIONS.has(shown)) {
      configRefreshWaiting = false;
      return;
    }
    if (connectionsRefreshBlocked()) return;
    configRefreshWaiting = false;
    render();
  }

  function scheduleConfigRefresh() {
    if (!configRefreshWaiting || configRefreshTimer) return;
    configRefreshTimer = setTimeout(() => {
      configRefreshTimer = null;
      applyConfigRefresh();
    }, 250);
  }

  // A data change redraws whatever page is on screen, so it also waits for that page's forms.
  function reloadBlocked() {
    const shown = getShownSection();
    // The setup is a form from its first step to its last. Its own saves send this event before they answer, so a
    // redraw here would lose the click on Continue. Home loads fresh data after the setup.
    if (shown === 'welcome') return true;
    if (shown === 'memory') return memoryRefreshBlocked() || Boolean(getOAuthFinishing());
    return connectionsRefreshBlocked();
  }

  function applyReload() {
    if (!reloadWaiting || !auth.signedIn || reloadBlocked()) return;
    reloadWaiting = false;
    render();
  }

  function scheduleReload() {
    if (!reloadWaiting || reloadTimer) return;
    reloadTimer = setTimeout(() => {
      reloadTimer = null;
      applyReload();
    }, 250);
  }

  function scheduleDeferredRefreshes() {
    scheduleReload();
    scheduleConnectionsRefresh();
    scheduleAgentsRefresh();
    scheduleMemoryRefresh();
    scheduleConfigRefresh();
  }

  // Keep change notifications and live approvals scoped to signed-in owners.
  function syncDashboardEvents() {
    if (!auth.signedIn) {
      dashboardEvents?.close();
      dashboardEvents = null;
      clearTimeout(dashboardEventsReconnectTimer);
      dashboardEventsReconnectTimer = null;
      dashboardEventsBackoffIdx = 0;
      clearWaitingFlags();
      return;
    }
    if (dashboardEvents || dashboardEventsReconnectTimer || typeof EventSource === 'undefined') return;
    const es = new EventSource('/events');
    dashboardEvents = es;
    const isCurrent = () => auth.signedIn && dashboardEvents === es;
    es.addEventListener('hello', (e) => {
      if (!isCurrent()) return;
      dashboardEventsBackoffIdx = 0;
      if (dashboardEventsBootId && e.data && e.data !== dashboardEventsBootId) {
        location.reload();
        return;
      }
      dashboardEventsBootId = e.data;
      refreshApprovals();
    });
    es.addEventListener('reload', (e) => {
      if (!isCurrent()) return;
      const isDataChange = typeof e.data === 'string' && e.data.trim().startsWith('{');
      if (isDataChange) {
        clearPrefetch();
        reloadWaiting = true;
        applyReload();
        return;
      }
      location.reload();
    });
    es.addEventListener('approvals', () => {
      if (isCurrent()) refreshApprovals();
    });
    // A memory app stopped or started to answer (lib/memory.mjs problems): Home "Needs you" loads it again.
    es.addEventListener('memory', () => {
      if (isCurrent()) refreshApprovals();
    });
    es.addEventListener('policies', () => {
      if (!isCurrent()) return;
      clearPrefetch();
      configRefreshWaiting = true;
      applyConfigRefresh();
    });
    es.addEventListener('profiles', () => {
      if (!isCurrent()) return;
      clearPrefetch();
      configRefreshWaiting = true;
      applyConfigRefresh();
    });
    es.addEventListener('skills', () => {
      if (!isCurrent()) return;
      uiState.skillCache.clear();
      clearPrefetch();
      configRefreshWaiting = true;
      applyConfigRefresh();
    });
    es.addEventListener('agents', () => {
      if (!isCurrent()) return;
      clearPrefetch();
      agentsRefreshWaiting = true;
      applyAgentsRefresh();
      void refreshOpenAgentActivity();
    });
    es.addEventListener('activity', () => {
      if (!isCurrent()) return;
      void refreshOpenAgentActivity();
    });
    for (const evName of ['connections', 'mcps']) {
      es.addEventListener(evName, () => {
        if (!isCurrent()) return;
        void refreshOpenConnectionStatus();
        uiState.skillCache.clear();
        clearPrefetch();
        connectionsRefreshWaiting = true;
        applyConnectionsRefresh();
      });
    }
    es.addEventListener('added', (e) => {
      if (!isCurrent()) return;
      let added;
      try { added = JSON.parse(e.data); } catch { return; }
      if (!added?.id || !added.name) return;
      uiState.skillCache.clear();
      clearPrefetch();
      toast(`${added.agent} added ${added.name}.`, 'ok');
      connectionsRefreshWaiting = true;
      applyConnectionsRefresh();
    });
    es.addEventListener('memory', () => {
      if (!isCurrent()) return;
      clearPrefetch();
      memoryRefreshWaiting = true;
      applyMemoryRefresh();
    });
    es.addEventListener('people', () => {
      if (!isCurrent()) return;
      clearPrefetch();
      getSettingsPop()?.people?.refresh().catch(() => {});
      if (getShownSection() === 'home') {
        connectionsRefreshWaiting = true;
        applyConnectionsRefresh();
      }
    });
    let sseAuthFailures = 0;
    es.onerror = () => {
      if (!isCurrent()) return;
      if (auth.mode !== 'clerk') {
        fetch('/api/auth/status', { credentials: 'same-origin', cache: 'no-store' })
          .then((r) => (r.ok ? r.json() : null))
          .then((st) => {
            if (!isCurrent()) return;
            if (st && st.signedIn === false) {
              es.close();
              dashboardEvents = null;
              auth.signedIn = false;
              setAuthCheck(null);
              clearApprovalBanner();
              setTimeout(render, 0);
            }
          })
          .catch(() => { /* transient network error; browser EventSource retries */ });
        return;
      }
      es.close();
      dashboardEvents = null;
      const sessionId = getActiveClerkSession();
      const scheduleReconnect = () => {
        if (!auth.signedIn || auth.mode !== 'clerk' || !sessionId || sessionId !== getActiveClerkSession()) return;
        const delay = SSE_RECONNECT_BACKOFF_MS[Math.min(dashboardEventsBackoffIdx, SSE_RECONNECT_BACKOFF_MS.length - 1)];
        dashboardEventsBackoffIdx = Math.min(dashboardEventsBackoffIdx + 1, SSE_RECONNECT_BACKOFF_MS.length - 1);
        clearTimeout(dashboardEventsReconnectTimer);
        dashboardEventsReconnectTimer = setTimeout(async () => {
          dashboardEventsReconnectTimer = null;
          if (!auth.signedIn || auth.mode !== 'clerk' || sessionId !== getActiveClerkSession()) return;
          try {
            await clerkSessionToken(sessionId);
            sseAuthFailures = 0;
          } catch {
            sseAuthFailures += 1;
            const clerk = getClerk();
            if (sseAuthFailures >= 3 || !clerk?.session || clerk.session.id !== sessionId) {
              window.__loopAnalytics?.trackError('sse_auth_lockout', { retries: sseAuthFailures });
              lockDashboard();
              return;
            }
            scheduleReconnect();
            return;
          }
          if (!auth.signedIn || sessionId !== getActiveClerkSession()) return;
          syncDashboardEvents();
        }, delay);
      };
      scheduleReconnect();
    };
  }

  function initDashboardCommandPalette() {
    const palette = initCommandPalette({
      isEnabled: () => Boolean(auth.signedIn && !oauthTxId && !deviceCodeParam),
      showProjects: PROJECTS_IN_UI,
      navigate: (href) => { location.hash = href; },
      onAction: (action, payload) => {
        if (action === 'add-connection') {
          if (getShownSection() !== 'home') {
            location.hash = '#connections?panel=add';
          } else {
            openAddConnectionPopup(connectionPopupCtx(), { profile: uiState.activeProfile });
          }
        } else if (action === 'add-agent') {
          if (getShownSection() !== 'home') location.hash = '#home';
          setTimeout(() => onHomeShown(() => {
            openAddAgent(agentPopupCtx(), { project: uiState.activeProfile });
          }));
        } else if (action === 'new-project') {
          openNewProfileDialog({
            onCreated: (created) => {
              if (created?.id) {
                setLatestProfileRecords([...getLatestProfileRecords().filter((p) => p && p.id !== created.id), created]);
                setActiveProfile(created.id);
              }
              render();
            },
          });
        } else if (action === 'switch-project' && payload?.id) {
          setActiveProfile(payload.id);
          syncTopChrome(getLatestProfileRecords(), { force: true });
          render();
        } else if (action === 'open-conn' && payload?.id) {
          if (getShownSection() !== 'home') {
            location.hash = `#connections?conn=${encodeURIComponent(payload.id)}`;
          } else {
            openConnectionPopup(connectionPopupCtx(), payload.id);
          }
        } else if (action === 'open-agent' && payload?.id) {
          openAgentPopup(agentPopupCtx(), payload.id);
        }
      },
      getSources: async () => {
        const [ov, memRes, vaultRes, skillsRes] = await Promise.all([
          api('/api/overview').catch(() => null),
          api('/api/memory').catch(() => null),
          api('/api/vault').catch(() => null),
          api('/api/skills').catch(() => null),
        ]);
        const out = [];
        for (const p of Array.isArray(ov?.profileRecords) ? ov.profileRecords : []) {
          if (!p?.id || p.id === 'all') continue;
          out.push({
            group: 'Profiles',
            rank: 15,
            title: p.name || p.id,
            subtitle: 'Profile',
            href: `#profiles/${encodeURIComponent(p.id)}`,
            keywords: `profile ${p.id}`,
          });
        }
        for (const c of Array.isArray(ov?.mcps) ? ov.mcps : []) {
          out.push({
            group: 'Connections',
            rank: 20,
            title: c.name || c.id,
            subtitle: c.description || c.url || c.command || 'Connection',
            badge: c.enabled === false ? 'Off' : (c.authRequired ? 'Sign in' : `${c.toolCount ?? (c.tools?.length || 0)} tools`),
            action: 'open-conn',
            payload: { id: c.id },
            keywords: `connection mcp ${c.id}`,
          });
        }
        const mergedAgents = agentRows(
          Array.isArray(ov?.agentKeys) ? ov.agentKeys : [],
          Array.isArray(ov?.agents) ? ov.agents : [],
        );
        for (const a of mergedAgents) {
          out.push({
            group: 'Agents',
            rank: 30,
            title: a.name || a.id,
            subtitle: a.kind || 'Agent',
            badge: a.agent?.enabled === false ? 'Off' : (a.active > 0 ? 'Active' : 'Agent'),
            action: 'open-agent',
            payload: { id: a.id },
            keywords: `agent bot ${a.kind || ''} ${a.id}`,
          });
        }
        for (const s of Array.isArray(vaultRes?.secrets) ? vaultRes.secrets : []) {
          out.push({
            group: 'Vault',
            rank: 40,
            title: s.key,
            subtitle: s.description || s.type || 'Vault secret',
            badge: s.type || 'Vault',
            href: `#vault?key=${encodeURIComponent(s.key)}`,
            keywords: `vault secret key ${s.type || ''} ${s.category || ''}`,
          });
        }
        for (const sk of Array.isArray(skillsRes?.skills) ? skillsRes.skills : []) {
          out.push({
            group: 'Skills',
            rank: 50,
            title: sk.name || sk.id,
            subtitle: sk.description || 'Skill',
            href: `#skills/${encodeURIComponent(sk.id)}`,
            keywords: `skill guide ${sk.id}`,
          });
        }
        for (const m of (Array.isArray(memRes?.memories) ? memRes.memories : []).slice(0, 60)) {
          const txt = String(m.title || m.content || '').replace(/\s+/g, ' ').trim();
          out.push({
            group: 'Memory',
            rank: 60,
            title: txt.length > 72 ? `${txt.slice(0, 71)}…` : (txt || m.key),
            subtitle: `${m.writtenBy || 'Owner'}${m.pinned ? ' · Pinned' : ''}`,
            href: `#memory?focus=${encodeURIComponent(m.id)}`,
            keywords: `memory note ${m.key || ''}`,
          });
        }
        return out;
      },
    });
    return palette;
  }

  function startDeferredRefreshListeners() {
    document.addEventListener('focusout', scheduleDeferredRefreshes);
    document.addEventListener('click', scheduleDeferredRefreshes);
    document.addEventListener('close', scheduleDeferredRefreshes, true); // a dialog's close does not bubble
  }

  return {
    setConnectionsRefreshWaiting,
    clearWaitingFlags,
    syncDashboardEvents,
    scheduleDeferredRefreshes,
    initDashboardCommandPalette,
    startDeferredRefreshListeners,
  };
}
