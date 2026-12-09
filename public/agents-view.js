// Agents tab (identities, tokens, permissions, activity) and the
// "Import from your agents" panel. Helpers are passed in from app.js.

import { confirmDialog } from './components/confirm-dialog.js';
import { KIND_LABELS, agentMark, kindLabel } from './agent-mark.js';

export { agentMark, kindLabel };

const DEFAULT_SNIPPET = {
  'claude-code': 'claude',
  codex: 'codex',
  'claude-desktop': 'stdio',
};

const SNIPPET_TABS_LOCAL = [
  ['claude', 'Claude Code'],
  ['codex', 'Codex'],
  ['json', 'JSON (Cursor, Antigravity…)'],
  ['stdio', 'Stdio bridge'],
];

const SNIPPET_TABS_PERSONAL = [
  ['claude', 'Claude Code'],
  ['codex', 'Codex'],
  ['json', 'JSON (Claude Desktop, Cursor…)'],
];

export function resolveGatewayEndpoint(endpoint, port = null) {
  const raw = String(endpoint || '').trim();
  const fallbackPort = Number.isInteger(Number(port)) && Number(port) > 0 ? Number(port) : 8799;
  const fallbackOrigin =
    typeof location !== 'undefined' && location?.origin && location.origin !== 'null'
      ? location.origin
      : `http://127.0.0.1:${fallbackPort}`;
  if (raw) {
    try {
      const parsed = new URL(raw, fallbackOrigin);
      parsed.search = '';
      parsed.hash = '';
      return parsed.href;
    } catch {
      return raw.replace(/[?#].*$/, '');
    }
  }
  return new URL('/mcp', fallbackOrigin).href;
}

export function isPersonalWorkspace(data = {}, ui = null) {
  if (data?.personal === true || data?.workspace === 'personal' || data?.canImportLocal === false) {
    return true;
  }
  if (ui && typeof ui.canImportFromMac === 'function' && !ui.canImportFromMac()) {
    return true;
  }
  const raw = String(data?.endpoint || '').trim();
  if (raw) {
    try {
      const pathname = new URL(raw, 'http://127.0.0.1').pathname;
      if (/^\/w\/[^/]+\/mcp\/?$/i.test(pathname)) return true;
    } catch {
      if (/\/w\/[^/?#]+\/mcp(?:$|[/?#])/i.test(raw)) return true;
    }
  }
  return false;
}

export function snippetTabsFor(data = {}, ui = null) {
  return isPersonalWorkspace(data, ui) ? SNIPPET_TABS_PERSONAL : SNIPPET_TABS_LOCAL;
}

export function defaultSnippetTab(kind, data = {}, ui = null) {
  if (isPersonalWorkspace(data, ui)) {
    if (kind === 'claude-code') return 'claude';
    if (kind === 'codex') return 'codex';
    return 'json';
  }
  return DEFAULT_SNIPPET[kind] || 'json';
}

const state = {
  open: null, // the expanded row: an agent id, `app:<key>` for an app without a key, or 'new'
  prefill: null, // { name, kind } for "Add a key" from an app's row
  justCreated: null, // { id, token }
  openConnect: new Map(), // agentId -> { tab, token }
  importSelected: new Set(),
  sms: {
    linkCode: null,
    brainTab: null, // 'default' | 'byo_key' | 'cli_oauth'
    oauthPending: null,
    generatingCode: false,
    savingBrain: false,
    startingOAuth: false,
    disconnecting: false,
    byoVaultKey: null,
    byoProvider: null,
    byoModel: null,
  },
};

const LN_CHEV = '<svg class="ln-chev" width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4.5 3l3 3-3 3"/></svg>';

let smsPollTimer = null;

function stopSmsOAuthPoll() {
  if (smsPollTimer) {
    clearInterval(smsPollTimer);
    smsPollTimer = null;
  }
}

function defaultEsc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[ch]));
}

function safeHref(raw, allowedProtocols, allowRelative = false) {
  const str = String(raw || '').trim();
  if (!str) return '';
  if (allowRelative && str.startsWith('/') && !str.startsWith('//')) return str;
  try {
    const parsed = new URL(str);
    if (allowedProtocols.includes(parsed.protocol)) return parsed.href;
  } catch {
    return '';
  }
  return '';
}

function sandboxBadge(sandboxState) {
  if (sandboxState === 'ready') return ['ok', 'Ready'];
  if (sandboxState === 'provisioning') return ['warn', 'Setting up…'];
  return ['muted', 'Sleeping'];
}

function cliProviderLabel(provider, mode) {
  if (provider === 'codex' || mode === 'codex_oauth') return 'Codex';
  if (provider === 'claude' || mode === 'claude_oauth') return 'Claude';
  return 'CLI';
}

function resolveSmsBrainTab(brain, smsState) {
  if (smsState?.brainTab === 'default' || smsState?.brainTab === 'byo_key' || smsState?.brainTab === 'cli_oauth') {
    return smsState.brainTab;
  }
  const mode = brain?.mode || 'default';
  if (mode === 'byo_key') return 'byo_key';
  if (mode === 'claude_oauth' || mode === 'codex_oauth') return 'cli_oauth';
  return 'default';
}

function renderSmsInviteBar(invite, esc) {
  if (!invite || typeof invite !== 'object') return '';
  const inviteUrl = safeHref(invite.inviteUrl, ['https:', 'http:'], false);
  if (!inviteUrl) return '';
  const quota = Number.isFinite(Number(invite.quota)) && Number(invite.quota) > 0
    ? Math.floor(Number(invite.quota))
    : 5;
  const used = Number.isFinite(Number(invite.used)) ? Math.max(0, Math.floor(Number(invite.used))) : 0;
  const remaining = Number.isFinite(Number(invite.remaining))
    ? Math.max(0, Math.floor(Number(invite.remaining)))
    : Math.max(0, quota - used);
  const displayUrl = inviteUrl.replace(/^https?:\/\//i, '');
  const shareMessage = String(invite.shareMessage || '').trim() || inviteUrl;
  return `
    <div class="vd-row ph-no-record ph-no-capture" data-sms-invite>
      <span class="vd-k">Invite</span>
      <span class="vd-v" data-sms-invite-count>${esc(remaining)} of ${esc(quota)} left · <span class="mono" data-sms-invite-url>${esc(displayUrl)}</span></span>
      <button type="button" class="vd-act" data-sms-copy-invite-url="${esc(inviteUrl)}">Copy link</button>
      <button type="button" class="vd-act" data-sms-copy-invite-msg="${esc(shareMessage)}">Copy message</button>
    </div>
  `;
}


// A failed tool's output as one plain line: markup wrappers and "[error]" dropped, JSON read as its message
// or its first few top-level facts.

// One readable timeline per turn: thoughts, each tool with its own result, replies, errors.
export function renderSmsAgentCard(sms, smsState = {}, esc = defaultEsc) {
  if (!sms || !sms.enabled) return '';

  const status = sms.status || {};
  const linked = Boolean(status.linked);
  const icon = agentMark({ kind: 'imessage', name: 'Loop Agent' }, esc);
  const inviteBar = renderSmsInviteBar(sms.invite, esc);

  if (!linked) {
    const needsUserPhone = Boolean(sms.needsUserPhone || status.needsUserPhone);
    const savedUserPhone = String(smsState?.userPhone || '').trim();
    const billingUrl = safeHref(sms.billingUrl, ['http:', 'https:'], true) || '/?tab=settings&upgrade=1';
    const linkCode = smsState?.linkCode || null;
    const connectText = linkCode
      ? String(linkCode.smsBody || (linkCode.code ? `CONNECT-${linkCode.code}` : '')).trim()
      : '';
    const phone = String(linkCode?.phone || sms.phone || '').trim();
    const smsUri = safeHref(linkCode?.smsUri, ['sms:', 'imessage:', 'http:', 'https:'], false);

    return `
      <section class="sms-agent-card" aria-label="Loop Agent on iMessage" data-sms-agent-card="unlinked">
        <div class="sms-agent-head">
          ${icon}
          <div class="sms-agent-copy">
            <h2 class="sms-agent-title">Loop Agent</h2>
            <p class="vd-note">Text your Loop agent from Messages. It uses your connections, skills and Vault.</p>
          </div>
        </div>
        ${!sms.planActive ? `
          <div class="vd-row">
            <span class="vd-k">Status</span>
            <span class="vd-v">Free trial required</span>
            <a class="vd-act" href="${esc(billingUrl)}" data-sms-upgrade>Start free trial</a>
          </div>
        ` : linkCode ? `
          <div class="ph-no-record ph-no-capture" data-sms-link-box>
            <p class="vd-note">Send this one-time code in Messages to link your phone.</p>
            ${connectText ? `
              <div class="vd-row">
                <span class="vd-k">Code</span>
                <span class="vd-v mono" data-sms-connect-code>${esc(connectText)}</span>
                <button type="button" class="vd-act" data-sms-copy-code="${esc(connectText)}">Copy</button>
              </div>
            ` : ''}
            ${phone ? `
              <div class="vd-row">
                <span class="vd-k">To</span>
                <span class="vd-v mono" data-sms-phone-number>${esc(phone)}</span>
                <button type="button" class="vd-act" data-sms-copy-phone="${esc(phone)}">Copy</button>
              </div>
            ` : ''}
            <div class="vd-foot">
              ${smsUri ? `<a class="vd-act" href="${esc(smsUri)}" data-sms-open-messages>Open Messages</a>` : ''}
              <button type="button" class="vd-act" data-sms-refresh>I’ve sent it</button>
              <button type="button" class="vd-act" data-sms-link-code ${smsState.generatingCode ? 'disabled' : ''}>New code</button>
            </div>
          </div>
        ` : `
          ${needsUserPhone ? `
            <label class="vd-row ph-no-record ph-no-capture">
              <span class="vd-k">Phone</span>
              <input type="tel" class="vd-in" data-sms-user-phone value="${esc(savedUserPhone)}" placeholder="+1 (555) 123-4567" aria-label="Your iMessage phone number" autocomplete="tel" />
            </label>
          ` : ''}
          <div class="vd-foot">
            <button type="button" class="btn sm fill" data-sms-link-code ${smsState.generatingCode ? 'disabled' : ''}>${smsState.generatingCode ? 'Generating code…' : 'Text your agent'}</button>
          </div>
        `}
        ${inviteBar}
      </section>
    `;
  }

  const brain = status.brain || { mode: 'default', provider: 'loop', authState: 'ok' };
  const [sandboxCls, sandboxLabel] = sandboxBadge(status.sandboxState);
  const usageToday = Number.isFinite(Number(status.usageToday)) ? Number(status.usageToday) : 0;
  const dailyCap = Number.isFinite(Number(status.dailyCap)) ? Number(status.dailyCap) : 40;
  const authBroken = brain.authState === 'expired' || brain.authState === 'error';
  const brokenLabel = cliProviderLabel(brain.provider, brain.mode);
  const reconnectProvider = (brain.provider === 'codex' || brain.mode === 'codex_oauth')
    ? 'codex'
    : (brain.provider === 'claude' || brain.mode === 'claude_oauth')
      ? 'claude'
      : '';
  const activeTab = resolveSmsBrainTab(brain, smsState);
  const vaultKeys = Array.isArray(sms.vaultKeys) ? sms.vaultKeys : [];
  const selectedVaultKey = smsState?.byoVaultKey ?? brain.vaultKey ?? (vaultKeys[0]?.key || '');
  const selectedProvider = smsState?.byoProvider
    ?? (['anthropic', 'openai', 'openrouter'].includes(brain.provider) ? brain.provider : 'anthropic');
  const selectedModel = smsState?.byoModel ?? (brain.model || '');

  const rawOAuth = smsState?.oauthPending || (status.oauthPending && status.oauthPending.status === 'pending' ? status.oauthPending : null);
  const oauthPending = rawOAuth && rawOAuth.status !== 'authenticated' ? rawOAuth : null;
  const oauthProviderLabel = oauthPending ? cliProviderLabel(oauthPending.provider, null) : '';
  const safeOAuthUrl = oauthPending ? safeHref(oauthPending.authUrl, ['https:', 'http:'], false) : '';
  const smsMemoryAccess = smsState?.memoryAccess ?? sms?.agent?.memoryAccess ?? null;
  const smsMemoryOn = smsMemoryAccess === 'read_write' || smsMemoryAccess === 'read';
  const smsMemoryLabel = smsMemoryAccess === 'read_write' ? 'On (Read & save)' : smsMemoryAccess === 'read' ? 'Read only' : 'Off';

  return `
    <section class="sms-agent-card" aria-label="Loop Agent on iMessage" data-sms-agent-card="linked">
      <div class="vd-row">
        <span class="vd-k">Status</span>
        <span class="vd-v${sandboxCls === 'ok' ? ' is-ok' : sandboxCls === 'warn' ? ' is-warn' : ''}" data-sms-sandbox-state="${esc(status.sandboxState || 'none')}">${esc(sandboxLabel)}${status.phoneMasked ? ` · ${esc(status.phoneMasked)}` : ''}</span>
      </div>

      ${authBroken ? `
        <div class="vd-row" role="alert" data-sms-auth-warning>
          <span class="vd-k">${esc(brokenLabel)}</span>
          <span class="vd-v">${brain.authState === 'expired' ? 'Sign-in expired' : 'Needs attention'}${brain.authError ? ` · ${esc(brain.authError)}` : ''}</span>
          ${reconnectProvider ? `<button type="button" class="vd-act" data-sms-cli-auth="${esc(reconnectProvider)}" ${smsState.startingOAuth ? 'disabled' : ''}>Reconnect</button>` : ''}
        </div>
      ` : ''}

      <div class="vd-row">
        <span class="vd-k">Today</span>
        <span class="vd-v">${esc(usageToday)} of ${esc(dailyCap)}</span>
      </div>

      <div class="vd-row">
        <span class="vd-k">Brain</span>
        <span class="vd-v"></span>
        <div class="vm-seg" role="group" aria-label="Agent brain">
          <button type="button" data-sms-brain-mode="default" aria-checked="${activeTab === 'default'}" aria-pressed="${activeTab === 'default'}" ${smsState.savingBrain ? 'disabled' : ''}>Default</button>
          <button type="button" data-sms-brain-mode="byo_key" aria-checked="${activeTab === 'byo_key'}" aria-pressed="${activeTab === 'byo_key'}">Vault key</button>
          <button type="button" data-sms-brain-mode="cli_oauth" aria-checked="${activeTab === 'cli_oauth'}" aria-pressed="${activeTab === 'cli_oauth'}">Claude / Codex</button>
        </div>
      </div>

      ${activeTab === 'byo_key' ? (
        vaultKeys.length === 0 ? `
          <p class="vd-note" data-sms-vault-empty>No API keys in Vault yet. Add an Anthropic, OpenAI, or OpenRouter key in Vault first.</p>
        ` : `
          <form data-sms-byo-form>
            <label class="vd-row">
              <span class="vd-k">Vault API key</span>
              <span class="ln-sel">
                <select name="vaultKey">
                  ${vaultKeys.map((k) => `<option value="${esc(k.key)}" ${k.key === selectedVaultKey ? 'selected' : ''}>${esc(k.key)}${k.description ? ` — ${esc(k.description)}` : ''}</option>`).join('')}
                </select>
                ${LN_CHEV}
              </span>
            </label>
            <label class="vd-row">
              <span class="vd-k">Provider</span>
              <span class="ln-sel">
                <select name="provider">
                  <option value="anthropic" ${selectedProvider === 'anthropic' ? 'selected' : ''}>Anthropic</option>
                  <option value="openai" ${selectedProvider === 'openai' ? 'selected' : ''}>OpenAI</option>
                  <option value="openrouter" ${selectedProvider === 'openrouter' ? 'selected' : ''}>OpenRouter</option>
                </select>
                ${LN_CHEV}
              </span>
            </label>
            <label class="vd-row">
              <span class="vd-k">Model override</span>
              <input type="text" class="vd-in" name="model" value="${esc(selectedModel)}" placeholder="Provider default" maxlength="120">
              <button type="submit" class="vd-act" ${smsState.savingBrain ? 'disabled' : ''}>${smsState.savingBrain ? 'Saving…' : 'Save'}</button>
            </label>
          </form>
        `
      ) : ''}

      ${activeTab === 'cli_oauth' ? `
        <div class="vd-row">
          <span class="vd-k">Subscription</span>
          <span class="vd-v">${(brain.mode === 'claude_oauth' || brain.mode === 'codex_oauth') && brain.authState === 'ok' ? `Signed in (${esc(cliProviderLabel(brain.provider, brain.mode))})` : 'Not signed in'}</span>
          <button type="button" class="vd-act" data-sms-cli-auth="claude" ${smsState.startingOAuth ? 'disabled' : ''}>Claude</button>
          <button type="button" class="vd-act" data-sms-cli-auth="codex" ${smsState.startingOAuth ? 'disabled' : ''}>Codex</button>
        </div>
      ` : ''}

      ${oauthPending ? `
        <div class="ph-no-record ph-no-capture" role="status" data-sms-oauth-pending>
          <div class="vd-row">
            <span class="vd-k">${esc(oauthProviderLabel)} sign-in</span>
            <span class="vd-v">Waiting…</span>
            ${safeOAuthUrl ? `<a class="vd-act" href="${esc(safeOAuthUrl)}" target="_blank" rel="noopener noreferrer" data-sms-oauth-url>Open sign-in</a>` : ''}
          </div>
          ${oauthPending.deviceCode ? `
            <div class="vd-row">
              <span class="vd-k">Code</span>
              <span class="vd-v mono" data-sms-device-code>${esc(oauthPending.deviceCode)}</span>
              <button type="button" class="vd-act" data-sms-copy-device-code="${esc(oauthPending.deviceCode)}">Copy</button>
            </div>
          ` : ''}
          ${oauthPending.instructions ? `<p class="vd-note">${esc(oauthPending.instructions)}</p>` : ''}
        </div>
      ` : ''}

      ${smsMemoryAccess ? `
        <div class="vd-row">
          <span class="vd-k">Memory</span>
          <span class="vd-v" data-sms-memory-badge="${esc(smsMemoryAccess)}">${esc(smsMemoryLabel)}</span>
          <button type="button" class="vd-act" data-sms-toggle-memory ${smsState.savingMemory ? 'disabled' : ''}>${smsMemoryOn ? 'Turn off' : 'Turn on'}</button>
        </div>
      ` : ''}

      ${inviteBar}

      <div class="vd-foot">
        <a class="vd-act" href="#vault" data-sms-approvals>Approval rules</a>
        <button type="button" class="vd-act is-no" data-sms-disconnect ${smsState.disconnecting ? 'disabled' : ''}>${smsState.disconnecting ? 'Disconnecting…' : 'Disconnect'}</button>
      </div>
    </section>
  `;
}

// "just now", "5m ago", "3h ago", "4d ago"; '' when the time is unknown.
function ago(iso) {
  const diff = Date.now() - Date.parse(iso);
  if (Number.isNaN(diff)) return '';
  const mins = Math.round(diff / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.round(mins / 60);
  if (hours < 48) return `${hours}h ago`;
  return `${Math.round(hours / 24)}d ago`;
}

export function agentSnippet(tab, { endpoint, port, stdioPath, token } = {}) {
  const url = resolveGatewayEndpoint(endpoint, port);
  if (tab === 'claude') {
    return `claude mcp add --transport http --scope user loop ${url} --header "Authorization: Bearer ${token}"`;
  }
  if (tab === 'codex') {
    return `# Add to ~/.codex/config.toml\n[mcp_servers.loop]\nurl = "${url}"\nhttp_headers = { Authorization = "Bearer ${token}" }\ndefault_tools_approval_mode = "approve"`;
  }
  if (tab === 'json') {
    return JSON.stringify({ mcpServers: { loop: { url, headers: { Authorization: `Bearer ${token}` } } } }, null, 2);
  }
  return JSON.stringify(
    { mcpServers: { loop: { command: 'node', args: [stdioPath], env: { LOOP_HUB_URL: url, LOOP_HUB_TOKEN: token } } } },
    null,
    2,
  );
}

const ts = (iso) => (iso ? Date.parse(iso) || 0 : 0);

// Picks the kind for an app that connected without a key, so "Add a key" starts filled in.
export function guessKind(app) {
  const name = String(app.name || '').trim().toLowerCase();
  const client = String(app.clientName || '').trim().toLowerCase();
  if ([name, client].some((value) => /^(?:meta[ -]muse|muse[ -]agent)$/.test(value))) return 'meta-muse';
  for (const [kind, label] of Object.entries(KIND_LABELS)) {
    if (kind === 'other') continue;
    if (name === label.toLowerCase() || client === kind || client.startsWith(`${kind}-`)) return kind;
  }
  return 'other';
}

// One row per agent: an agent key together with the apps that connected using it.
// Apps that connected without a key get a row of their own.
export function agentRows(agents, connected) {
  const rows = agents.map((agent) => ({ id: agent.id, agent, apps: [] }));
  const byId = new Map(rows.map((row) => [row.id, row]));
  for (const app of connected) {
    const row = app.agentId ? byId.get(app.agentId) : null;
    if (row) row.apps.push(app);
    else rows.push({ id: `app:${app.key}`, agent: null, apps: [app] });
  }
  for (const row of rows) {
    row.name = row.agent ? row.agent.name : row.apps[0].name || 'Agent';
    row.kind = row.agent ? row.agent.kind : guessKind(row.apps[0]);
    row.active = row.apps.reduce((n, app) => n + (app.sessionsActive || 0), 0);
    row.sessions = row.apps.reduce((n, app) => n + (app.sessionsTotal || 0), 0);
    const last = Math.max(ts(row.agent?.lastSeenAt), ...row.apps.map((app) => ts(app.lastSeenAt)));
    row.lastSeenAt = last > 0 ? new Date(last).toISOString() : null;
    // A sign-in this app started and never finished: { attempts, lastAttemptAt }.
    row.signIn = row.agent ? null : row.apps.find((app) => app.signIn)?.signIn || null;
  }
  return rows.sort(
    (a, b) => b.active - a.active || ts(b.lastSeenAt) - ts(a.lastSeenAt) || a.name.localeCompare(b.name),
  );
}

// How this kind of app signs in to Loop by itself.
export function signInStep(kind) {
  if (kind === 'codex') return 'run `codex mcp login loop` in a terminal';
  if (kind === 'muse') return 'run `muse mcp login loop` in a terminal';
  if (kind === 'pi') return 'run `pi mcp login loop` in a terminal';
  if (kind === 'claude-code') return 'open /mcp in Claude Code, pick loop, then Authenticate';
  return "sign in to Loop from this app's own connection settings";
}

// One plain sentence on where an app without a key stands, or '' when it has simply been used.
export function installState(row) {
  if (row.agent) return '';
  const name = row.name || 'This app';
  if (row.signIn) {
    const n = row.signIn.attempts;
    const tries = n === 1 ? 'once' : `${n} times`;
    const when = ago(row.signIn.lastAttemptAt);
    return `${name} started signing in to Loop ${tries} and never finished${when ? ` (last try ${when})` : ''}.`;
  }
  if (!row.lastSeenAt && row.apps.some((app) => app.configuredIn)) {
    return `${name} has Loop in its settings but has never connected to it.`;
  }
  return '';
}

export function mountSmsAgentCard(container, initialSms, ui, { onReload = null } = {}) {
  const { esc, api, toast, copyText } = ui;
  let sms = initialSms && initialSms.enabled ? initialSms : { enabled: false };
  stopSmsOAuthPoll();
  if (!sms.enabled || !container) {
    if (container) container.innerHTML = '';
    return;
  }

  if (sms.status?.linked) {
    state.sms.linkCode = null;
    if (sms.status.oauthPending?.status === 'pending') {
      state.sms.oauthPending = sms.status.oauthPending;
    } else if (state.sms.oauthPending && !sms.status.oauthPending) {
      state.sms.oauthPending = null;
    }
  }

  const isAlive = () => Boolean(container && (typeof container.isConnected !== 'boolean' || container.isConnected));

  async function reloadSms() {
    if (typeof onReload === 'function') {
      await onReload();
      return;
    }
    try {
      const fresh = await api('/api/sms-agent');
      if (!isAlive()) return;
      sms = fresh && fresh.enabled ? fresh : { enabled: false };
      paintCard();
    } catch {
      // Keep current view on transient errors.
    }
  }

  function startPoll() {
    stopSmsOAuthPoll();
    smsPollTimer = setInterval(async () => {
      if (!isAlive()) {
        stopSmsOAuthPoll();
        return;
      }
      try {
        const res = await api('/api/sms-agent/cli-auth/status');
        if (!isAlive()) {
          stopSmsOAuthPoll();
          return;
        }
        if (res.status === 'authenticated') {
          stopSmsOAuthPoll();
          state.sms.oauthPending = null;
          state.sms.brainTab = null;
          toast('Sign-in complete. Your texting agent is ready.', 'ok');
          await reloadSms();
          return;
        }
        if (res.status === 'failed') {
          stopSmsOAuthPoll();
          state.sms.oauthPending = null;
          toast(res.error || 'Sign-in failed. Please try again.', 'err');
          await reloadSms();
          return;
        }
        if (res.status === 'none') {
          stopSmsOAuthPoll();
          state.sms.oauthPending = null;
          paintCard();
          return;
        }
        if (res.status === 'pending') {
          const prev = state.sms.oauthPending || {};
          if (prev.authUrl !== res.authUrl || prev.deviceCode !== res.deviceCode || prev.provider !== res.provider) {
            state.sms.oauthPending = {
              provider: res.provider || prev.provider,
              status: 'pending',
              authUrl: res.authUrl || prev.authUrl,
              deviceCode: res.deviceCode || prev.deviceCode,
              instructions: res.instructions || prev.instructions,
            };
            paintCard();
          }
        }
      } catch {
        // Keep polling on transient network hiccups while card is mounted.
      }
    }, 3000);
  }

  function paintCard() {
    if (!isAlive()) return;
    container.innerHTML = renderSmsAgentCard(sms, state.sms, esc);

    container.querySelectorAll('[data-sms-user-phone]').forEach((input) => input.addEventListener('input', () => {
      state.sms.userPhone = input.value;
    }));

    container.querySelectorAll('[data-sms-link-code]').forEach((btn) => btn.addEventListener('click', async () => {
      const phoneInput = container.querySelector('[data-sms-user-phone]');
      const userPhone = String(phoneInput ? phoneInput.value : (state.sms.userPhone || '')).trim();
      if (phoneInput) state.sms.userPhone = userPhone;
      if ((sms.needsUserPhone || sms.status?.needsUserPhone) && !userPhone) {
        toast('Enter your iMessage phone number first.', 'err');
        phoneInput?.focus();
        return;
      }
      state.sms.generatingCode = true;
      paintCard();
      try {
        const res = await api('/api/sms-agent/link-code', {
          method: 'POST',
          ...(userPhone ? { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ phone: userPhone }) } : {}),
        });
        if (res?.upgradeRequired) {
          sms.planActive = false;
          if (res.billingUrl) sms.billingUrl = res.billingUrl;
          state.sms.linkCode = null;
        } else {
          state.sms.linkCode = res;
        }
      } catch (err) {
        if (err?.upgradeRequired || /402|upgrade/i.test(err?.message || '')) {
          sms.planActive = false;
        }
        toast(err.message, 'err');
      } finally {
        state.sms.generatingCode = false;
        if (isAlive()) paintCard();
      }
    }));

    container.querySelectorAll('[data-sms-copy-code]').forEach((btn) => btn.addEventListener('click', () => {
      copyText(btn.dataset.smsCopyCode, 'Copied connect code.');
    }));

    container.querySelectorAll('[data-sms-copy-phone]').forEach((btn) => btn.addEventListener('click', () => {
      copyText(btn.dataset.smsCopyPhone, 'Copied phone number.');
    }));

    container.querySelectorAll('[data-sms-copy-device-code]').forEach((btn) => btn.addEventListener('click', () => {
      copyText(btn.dataset.smsCopyDeviceCode, 'Copied sign-in code.');
    }));

    container.querySelectorAll('[data-sms-copy-invite-url]').forEach((btn) => btn.addEventListener('click', () => {
      copyText(btn.dataset.smsCopyInviteUrl, 'Copied invite link.');
    }));

    container.querySelectorAll('[data-sms-copy-invite-msg]').forEach((btn) => btn.addEventListener('click', () => {
      copyText(btn.dataset.smsCopyInviteMsg, 'Copied invite message.');
    }));

    container.querySelectorAll('[data-sms-refresh]').forEach((btn) => btn.addEventListener('click', () => {
      reloadSms();
    }));


    container.querySelectorAll('[data-sms-brain-mode]').forEach((btn) => btn.addEventListener('click', async () => {
      const mode = btn.dataset.smsBrainMode;
      state.sms.brainTab = mode;
      if (mode === 'default') {
        state.sms.savingBrain = true;
        paintCard();
        try {
          const res = await api('/api/sms-agent/brain', {
            method: 'POST',
            body: JSON.stringify({ mode: 'default' }),
          });
          if (sms.status) sms.status.brain = res.brain || { mode: 'default', provider: 'loop', authState: 'ok' };
          state.sms.brainTab = 'default';
          toast('Switched to Loop Default brain.', 'ok');
        } catch (err) {
          toast(err.message, 'err');
        } finally {
          state.sms.savingBrain = false;
          if (isAlive()) paintCard();
        }
        return;
      }
      paintCard();
    }));

    container.querySelector('[data-sms-byo-form]')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.currentTarget);
      const vaultKey = String(fd.get('vaultKey') || '').trim();
      const provider = String(fd.get('provider') || 'anthropic').trim();
      const model = String(fd.get('model') || '').trim();
      if (!vaultKey) {
        toast('Select a Vault API key first.', 'err');
        return;
      }
      state.sms.byoVaultKey = vaultKey;
      state.sms.byoProvider = provider;
      state.sms.byoModel = model;
      state.sms.savingBrain = true;
      paintCard();
      try {
        const payload = { mode: 'byo_key', provider, vaultKey };
        if (model) payload.model = model;
        const res = await api('/api/sms-agent/brain', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        if (sms.status) sms.status.brain = res.brain || { mode: 'byo_key', provider, vaultKey, model: model || null, authState: 'ok' };
        toast('Saved BYO API key brain.', 'ok');
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        state.sms.savingBrain = false;
        if (isAlive()) paintCard();
      }
    });

    container.querySelectorAll('[data-sms-cli-auth]').forEach((btn) => btn.addEventListener('click', async () => {
      const provider = btn.dataset.smsCliAuth;
      state.sms.startingOAuth = true;
      state.sms.brainTab = 'cli_oauth';
      paintCard();
      try {
        const res = await api('/api/sms-agent/cli-auth/start', {
          method: 'POST',
          body: JSON.stringify({ provider }),
        });
        state.sms.oauthPending = {
          provider: res.provider || provider,
          status: res.status || 'pending',
          authUrl: res.authUrl || null,
          deviceCode: res.deviceCode || null,
          instructions: res.instructions || null,
        };
        startPoll();
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        state.sms.startingOAuth = false;
        if (isAlive()) paintCard();
      }
    }));

    container.querySelector('[data-sms-toggle-memory]')?.addEventListener('click', async () => {
      const smsAgent = sms?.agent;
      if (!smsAgent?.id) return;
      const cur = state.sms.memoryAccess ?? smsAgent.memoryAccess ?? 'read_write';
      const next = cur === 'none' ? 'read_write' : 'none';
      state.sms.savingMemory = true;
      paintCard();
      try {
        await api(`/api/agents/${encodeURIComponent(smsAgent.id)}`, {
          method: 'PATCH',
          body: JSON.stringify({ memoryAccess: next }),
        });
        smsAgent.memoryAccess = next;
        state.sms.memoryAccess = next;
        toast(next === 'none' ? 'Loop Agent memory turned off.' : 'Loop Agent memory turned on.', 'ok');
        state.sms.savingMemory = false;
        await reloadSms();
      } catch (err) {
        state.sms.savingMemory = false;
        toast(err.message, 'err');
        if (isAlive()) paintCard();
      }
    });

    container.querySelector('[data-sms-disconnect]')?.addEventListener('click', async () => {
      const ok = await confirmDialog({
        title: 'Disconnect the Loop Agent from iMessage?',
        message: 'You can link your phone again anytime.',
        confirmLabel: 'Disconnect',
        danger: true,
      });
      if (!ok) return;
      stopSmsOAuthPoll();
      state.sms.disconnecting = true;
      paintCard();
      try {
        await api('/api/sms-agent/disconnect', { method: 'POST' });
        state.sms.linkCode = null;
        state.sms.oauthPending = null;
        state.sms.brainTab = null;
        toast('Loop Agent disconnected.', 'ok');
        await reloadSms();
      } catch (err) {
        state.sms.disconnecting = false;
        toast(err.message, 'err');
        if (isAlive()) paintCard();
      }
    });
  }

  paintCard();
  if (state.sms.oauthPending?.status === 'pending') startPoll();
}

/* ---------------- Import from your agents (Connections tab panel) ---------------- */

const STATUS_TEXT = {
  new: ['ok', 'New'],
  update: ['info', 'Update'],
  exists: ['muted', 'Already in Loop'],
  duplicate: ['muted', 'Duplicate'],
  self: ['muted', 'Loop'],
  unsupported: ['warn', 'Can’t register'],
};

export async function renderImportFromAgents(container, ui, onDone) {
  const { esc, api, toast } = ui;
  container.innerHTML = `<section class="card"><div class="loading" role="status"><div class="spin" aria-hidden="true"></div><p>Reading your agents’ settings…</p></div></section>`;
  let sources;
  try {
    ({ sources } = await api('/api/import/sources'));
  } catch (err) {
    container.innerHTML = `<section class="card"><div class="callout bad">${esc(err.message)}</div></section>`;
    return;
  }
  // Loop's own address in an agent's settings is Loop itself: importing it into Loop makes a loop.
  const isLoopItself = (x) => {
    const at = String(x.preview || '');
    return /useloop\.sh\/mcp|(?:127\.0\.0\.1|localhost):\d+\/mcp\b/i.test(at) && /\bloop\b/i.test(String(x.name || ''))
      || (typeof location !== 'undefined' && at.includes(`${location.host}/mcp`));
  };
  const isOnThisMac = (x) => x.transport === 'stdio' || /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?\//i.test(String(x.preview || ''));
  state.importSelected = new Set(
    sources.flatMap((s) => s.servers.filter((x) => (x.status === 'new' || x.status === 'update') && x.enabled !== false && !isLoopItself(x)).map((x) => x.key)),
  );

  const goLabel = () => `Register ${state.importSelected.size} in Loop`;

  function paint() {
    const found = sources.filter((s) => s.found);
    const totalNew = sources.reduce((n, s) => n + s.servers.filter((x) => x.status === 'new').length, 0);
    const totalUpdates = sources.reduce((n, s) => n + s.servers.filter((x) => x.status === 'update').length, 0);
    const summaryLead = totalUpdates > 0
      ? `Loop found ${totalNew} new server${totalNew === 1 ? '' : 's'} and ${totalUpdates} update${totalUpdates === 1 ? '' : 's'} across ${found.length} agent${found.length === 1 ? '' : 's'} on this Mac.`
      : `Loop found ${totalNew} new MCP server${totalNew === 1 ? '' : 's'} across ${found.length} agent${found.length === 1 ? '' : 's'} on this Mac.`;
    container.innerHTML = `
      <section aria-label="Import from your agents">
        <div class="panel-head">
          <p class="sub">${esc(summaryLead)} Register in Loop keeps each agent’s local config untouched. An app that needs a sign-in shows a Sign in button on Home.</p>
          <button type="button" class="btn sm fill" id="import-agents-go-top" ${state.importSelected.size ? '' : 'disabled'}>${esc(goLabel())}</button>
        </div>

        ${sources.filter((s) => s.found || s.error).map((s) => `
          <div class="drawer-sec">
            <div class="drawer-title">
              ${esc(s.label)}
              <span class="tag muted">${esc(s.servers.length)}</span>
              ${s.error ? `<span class="tag warn">${esc(s.error)}</span>` : ''}
            </div>
            ${s.found && s.servers.length ? `
              <div class="tool-list">
                ${s.servers.map((x) => {
                  const [cls, text] = STATUS_TEXT[x.status] || ['muted', x.status];
                  const selectable = x.status === 'new' || x.status === 'update' || x.status === 'duplicate';
                  return `
                    <label class="tool-item import-row ${selectable ? '' : 'off'}">
                      <span class="tool-row">
                        <input type="checkbox" class="tool-check" data-import-key="${esc(x.key)}" ${state.importSelected.has(x.key) ? 'checked' : ''} ${selectable ? '' : 'disabled'} aria-label="Import ${esc(x.name)} from ${esc(s.label)}">
                        <span class="tool-info">
                          <span class="tool-name">${esc(x.name)}
                            <span class="tag ${cls}">${esc(text)}</span>
                            ${isLoopItself(x) ? '<span class="tag muted">This is Loop</span>' : x.transport ? `<span class="tag transport ${isOnThisMac(x) ? 'stdio' : ''}">${isOnThisMac(x) ? 'This Mac' : 'Cloud'}</span>` : ''}
                            ${x.origin !== 'user' ? `<span class="tag muted">${esc(x.origin)}</span>` : ''}
                            ${x.secretCount ? `<span class="tag info" title="Loop keeps a copy in your Vault. The agent keeps its own.">${esc(x.secretCount)} key${x.secretCount === 1 ? '' : 's'}, copy in Vault</span>` : ''}
                            ${x.enabled ? '' : '<span class="tag muted">Off in this agent</span>'}
                          </span>
                          <span class="tool-desc mono">${esc(x.preview)}</span>
                          ${x.reason && x.status !== 'new' ? `<span class="tool-desc">${esc(x.reason)}</span>` : ''}
                          ${x.warnings.map((w) => `<span class="tool-desc">⚠ ${esc(w)}</span>`).join('')}
                        </span>
                      </span>
                    </label>
                  `;
                }).join('')}
              </div>
            ` : ''}
          </div>
        `).join('')}

        ${sources.some((s) => !s.found && !s.error) ? `
          <p class="hint">Not found on this Mac: ${esc(sources.filter((s) => !s.found && !s.error).map((s) => s.label).join(', '))}.</p>
        ` : ''}

        <div class="form-row">
          <label class="field">
            <span class="lbl">Profile for these connections (optional)</span>
            <input id="import-agents-profile" type="text" placeholder="e.g. research">
          </label>
        </div>
        <div class="acts">
          <button type="button" class="btn fill" id="import-agents-go" ${state.importSelected.size ? '' : 'disabled'}>${esc(goLabel())}</button>
        </div>
      </section>
    `;
    bind();
  }

  function bind() {
    container.querySelectorAll('[data-import-key]').forEach((box) => box.addEventListener('change', () => {
      if (box.checked) state.importSelected.add(box.dataset.importKey);
      else state.importSelected.delete(box.dataset.importKey);
      for (const btn of container.querySelectorAll('#import-agents-go, #import-agents-go-top')) {
        btn.disabled = !state.importSelected.size;
        btn.textContent = goLabel();
      }
    }));
    const runImport = async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      btn.textContent = 'Registering…';
      const profile = String(container.querySelector('#import-agents-profile')?.value || '').trim().toLowerCase() || 'all';
      try {
        const res = await api('/api/import/sources', {
          method: 'POST',
          body: JSON.stringify({ keys: [...state.importSelected], profile }),
        });
        const n = Array.isArray(res.added) ? res.added.length : 0;
        const u = Array.isArray(res.updated) ? res.updated.length : 0;
        const parts = [];
        if (n) parts.push(`Registered ${n} connection${n === 1 ? '' : 's'} in Loop`);
        if (u) parts.push(`Updated ${u} server${u === 1 ? '' : 's'}`);
        if (!parts.length) parts.push('No servers changed');
        toast(
          `${parts.join(', ')}${res.secretsMoved ? `, a copy of ${res.secretsMoved} key${res.secretsMoved === 1 ? '' : 's'} in the Vault` : ''}${res.skipped.length ? ` (${res.skipped.length} skipped)` : ''}. They stay in your agents. Connecting in the background.`,
          'ok',
        );
        onDone(res);
      } catch (err) {
        toast(err.message, 'err');
        btn.disabled = false;
        btn.textContent = goLabel();
      }
    };
    container.querySelector('#import-agents-go')?.addEventListener('click', runImport);
    container.querySelector('#import-agents-go-top')?.addEventListener('click', runImport);
  }

  paint();
}
