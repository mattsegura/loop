import { getAuthStatus, loadClerkApp } from './clerk-app.js';

const els = {
  endpoint: document.getElementById('insp-endpoint'),
  agentSelect: document.getElementById('insp-agent'),
  profileSelect: document.getElementById('insp-profile'),
  elicitCapCheck: document.getElementById('insp-elicit-cap'),
  connectBtn: document.getElementById('insp-connect-btn'),
  banner: document.getElementById('insp-banner'),
  filterInput: document.getElementById('insp-filter'),
  refreshBtn: document.getElementById('insp-refresh-btn'),
  sideList: document.getElementById('insp-side-list'),
  reqTitle: document.getElementById('insp-req-title'),
  reqSub: document.getElementById('insp-req-sub'),
  rawToggle: document.getElementById('insp-raw-toggle'),
  runBtn: document.getElementById('insp-run-btn'),
  tabTraffic: document.getElementById('insp-tab-traffic'),
  presets: document.getElementById('insp-presets'),
  schemaWrap: document.getElementById('insp-schema-wrap'),
  schemaSummary: document.getElementById('insp-schema-summary'),
  schemaForm: document.getElementById('insp-schema-form'),
  editorLabel: document.getElementById('insp-editor-label'),
  copyRpcBtn: document.getElementById('insp-copy-rpc'),
  copyCurlBtn: document.getElementById('insp-copy-curl'),
  jsonInput: document.getElementById('insp-json-input'),
  formatBtn: document.getElementById('insp-format-btn'),
  reqMeta: document.getElementById('insp-req-meta'),
  statusPill: document.getElementById('insp-status-pill'),
  latency: document.getElementById('insp-latency'),
  outResponse: document.getElementById('insp-out-response'),
  outProtocol: document.getElementById('insp-out-protocol'),
  responsePre: document.getElementById('insp-response-pre'),
  protocolList: document.getElementById('insp-protocol-list'),
  clearLogBtn: document.getElementById('insp-clear-log'),
  elicitDialog: document.getElementById('insp-elicit-dialog'),
  elicitMode: document.getElementById('insp-elicit-mode'),
  elicitGuard: document.getElementById('insp-elicit-guard'),
  elicitTitle: document.getElementById('insp-elicit-title'),
  elicitMsg: document.getElementById('insp-elicit-msg'),
  elicitForm: document.getElementById('insp-elicit-form'),
  elicitUrlBox: document.getElementById('insp-elicit-url-box'),
  elicitUrl: document.getElementById('insp-elicit-url'),
  elicitOpenUrl: document.getElementById('insp-elicit-open-url'),
  elicitCancel: document.getElementById('insp-elicit-cancel'),
  elicitDecline: document.getElementById('insp-elicit-decline'),
  elicitAccept: document.getElementById('insp-elicit-accept'),
};

const LOOP_TOOL_PRESETS = {
  loop__search: [
    { label: 'Overview (all)', args: { type: 'all' } },
    { label: 'Connections', args: { type: 'connections' } },
    { label: 'Tools', args: { type: 'tools', limit: 12 } },
    { label: 'Skills', args: { type: 'skills' } },
    { label: 'Memory', args: { type: 'memory' } },
    { label: 'Profiles', args: { type: 'profiles' } },
    { label: 'Vault metadata', args: { type: 'vault' } },
  ],
  loop__inspect: [
    { label: 'System Loop guide', args: { type: 'skill', id: 'system:loop' } },
    { label: 'Connect tool guide', args: { type: 'skill', id: 'system:connect-tool' } },
    { label: 'Vault & approvals guide', args: { type: 'skill', id: 'system:vault-and-approvals' } },
  ],
  loop__run: [
    { label: 'Run an upstream tool', args: { tool: '<connection>__<tool>', arguments: {} } },
  ],
  loop__save: [
    { label: 'Save a memory', args: { type: 'memory', data: { title: 'Example note', content: 'Remember this preference.' } } },
    { label: 'Vault capture link', args: { type: 'api_key', action: 'capture', id: 'Example Service' } },
  ],
};

const state = {
  clerk: null,
  context: null,
  sessionId: null,
  sideTab: 'tools',
  outTab: 'response',
  rawMode: false,
  selected: null, // { kind: 'tool' | 'resource' | 'prompt' | 'raw', item }
  tools: [],
  resources: [],
  prompts: [],
  trace: [],
  audit: null,
  wireLog: [],
  sseConnected: false,
  sseSource: null,
  sseReconnectTimer: null,
  pollTimer: null,
  replaySource: null, // { id, agentId, agentName, profile, ok, missingAgent }
  activeElicit: null,
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function safeHttpUrl(raw) {
  if (typeof raw !== 'string') return '';
  try {
    const u = new URL(raw.trim());
    if ((u.protocol === 'http:' || u.protocol === 'https:') && !u.username && !u.password) return u.href;
  } catch {
    return '';
  }
  return '';
}

function showBanner(msg, { isError = false, linkHref = '', linkText = '' } = {}) {
  els.banner.textContent = '';
  els.banner.className = `insp-banner${isError ? ' is-err' : ''}`;
  els.banner.appendChild(document.createTextNode(msg));
  if (linkHref && linkText) {
    els.banner.appendChild(document.createTextNode(' '));
    const a = el('a', '', linkText);
    a.href = linkHref;
    els.banner.appendChild(a);
  }
  els.banner.hidden = false;
}

function clearBanner() {
  els.banner.hidden = true;
  els.banner.textContent = '';
}

function setStatus(label, tone = '', latencyMs = null) {
  els.statusPill.textContent = label;
  els.statusPill.className = `insp-pill${tone ? ` is-${tone}` : ''}`;
  els.latency.textContent = Number.isFinite(latencyMs) ? `${Math.round(latencyMs)} ms` : '';
}

function summarizeWirePayload(payload) {
  if (!payload || typeof payload !== 'object') return payload;
  const contents = payload?.result?.contents;
  if (Array.isArray(contents) && contents.some((c) => typeof c?.text === 'string' && c.text.length > 4000)) {
    return {
      ...payload,
      result: {
        ...payload.result,
        contents: contents.map((c) => (
          typeof c?.text === 'string' && c.text.length > 4000
            ? { ...c, text: `[${(c.text.length / 1024).toFixed(1)} KB of text]` }
            : c
        )),
      },
    };
  }
  return payload;
}

function appendWireLog(direction, label, payload) {
  state.wireLog.unshift({
    at: new Date().toLocaleTimeString(),
    direction,
    label,
    payload: summarizeWirePayload(payload),
  });
  if (state.wireLog.length > 80) state.wireLog.length = 80;
  renderWireLog();
}

function renderWireLog() {
  els.protocolList.textContent = '';
  if (state.wireLog.length === 0) {
    els.protocolList.appendChild(el('div', 'insp-empty', 'No wire messages yet.'));
    return;
  }
  for (const row of state.wireLog) {
    const card = el('div', 'insp-proto-row');
    const head = el('div', 'insp-item-top');
    const left = el('div', 'insp-badges');
    const tone = row.direction.includes('Err') ? 'no' : 'ok';
    left.appendChild(el('span', `insp-pill is-${tone}`, row.direction));
    left.appendChild(el('strong', '', row.label));
    head.appendChild(left);
    head.appendChild(el('span', 'insp-muted', row.at));
    card.appendChild(head);
    const pre = el('pre', '', typeof row.payload === 'string' ? row.payload : JSON.stringify(row.payload, null, 2));
    card.appendChild(pre);
    els.protocolList.appendChild(card);
  }
}

async function authHeaders({ skipCache = false } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (state.clerk?.session) {
    const tok = await state.clerk.session.getToken(skipCache ? { skipCache: true } : undefined).catch(() => null);
    if (tok) headers.Authorization = `Bearer ${tok}`;
  }
  return headers;
}

async function api(route, opts = {}, retried = false) {
  const headers = await authHeaders({ skipCache: retried });
  const res = await fetch(route, {
    credentials: 'same-origin',
    cache: 'no-store',
    ...opts,
    headers: { ...headers, ...(opts.headers || {}) },
  });
  if (res.status === 401 && !retried && state.clerk?.session) {
    return api(route, opts, true);
  }
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  if (!res.ok) {
    const err = new Error(json?.error || `Request failed (HTTP ${res.status})`);
    err.status = res.status;
    throw err;
  }
  return json;
}

async function rpcCall(method, params = {}, extra = {}) {
  const payload = {
    rpc: { jsonrpc: '2.0', method, params },
    agentId: els.agentSelect.value || null,
    profile: els.profileSelect.value || 'all',
    sessionId: state.sessionId,
    mcpApps: false,
    elicit: Boolean(els.elicitCapCheck?.checked),
    ...(extra && typeof extra === 'object' ? extra : {}),
  };
  appendWireLog('Client -> MCP', method, payload.rpc);
  const out = await api('/api/inspector/rpc', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  if (out.sessionId) state.sessionId = out.sessionId;
  const isErr = Boolean(out.response?.error || out.response?.result?.isError);
  appendWireLog(isErr ? 'MCP -> Client (Err)' : 'MCP -> Client', `${method} (${out.durationMs} ms)`, out.response);
  return out;
}

function setOutTab(tab) {
  state.outTab = tab;
  document.querySelectorAll('[data-out-tab]').forEach((btn) => {
    const active = btn.dataset.outTab === tab;
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-selected', String(active));
  });
  els.outResponse.hidden = tab !== 'response';
  els.outProtocol.hidden = tab !== 'protocol';
}

function setSideTab(tab) {
  state.sideTab = tab;
  document.querySelectorAll('[data-side-tab]').forEach((btn) => {
    const active = btn.dataset.sideTab === tab;
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-selected', String(active));
  });
  if (tab === 'traffic') refreshTraffic();
  else if (tab === 'checks') refreshAudit();
  else renderSideList();
}

function buildSchemaForm(schema) {
  els.schemaForm.textContent = '';
  const props = schema && typeof schema.properties === 'object' ? schema.properties : null;
  const entries = props ? Object.entries(props) : [];
  if (entries.length === 0) {
    els.schemaWrap.hidden = true;
    return;
  }
  els.schemaWrap.hidden = false;
  els.schemaSummary.textContent = `Parameters (${entries.length})`;
  els.schemaWrap.open = entries.length <= 5;
  const required = new Set(Array.isArray(schema.required) ? schema.required : []);

  const readCurrentArgs = () => {
    try {
      const parsed = JSON.parse(els.jsonInput.value || '{}');
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
    } catch {
      return {};
    }
  };
  const initialArgs = readCurrentArgs();
  const writeArg = (key, value) => {
    const cur = readCurrentArgs();
    if (value === '' || value === undefined) delete cur[key];
    else cur[key] = value;
    els.jsonInput.value = JSON.stringify(cur, null, 2);
  };

  for (const [key, def] of entries) {
    const field = el('div', 'insp-field');
    const head = el('div', 'insp-field-head');
    head.appendChild(el('span', 'insp-field-name', key));
    const badges = el('div', 'insp-badges');
    if (required.has(key)) badges.appendChild(el('span', 'insp-pill is-warn', 'required'));
    badges.appendChild(el('span', 'insp-pill', def?.type || 'any'));
    head.appendChild(badges);
    field.appendChild(head);

    if (Array.isArray(def?.enum)) {
      const sel = document.createElement('select');
      sel.dataset.paramKey = key;
      sel.dataset.paramType = 'enum';
      const blank = document.createElement('option');
      blank.value = '';
      blank.textContent = '(unset)';
      sel.appendChild(blank);
      for (const opt of def.enum) {
        const o = document.createElement('option');
        o.value = String(opt);
        o.textContent = String(opt);
        if (initialArgs[key] === opt) o.selected = true;
        sel.appendChild(o);
      }
      sel.addEventListener('change', () => writeArg(key, sel.value || undefined));
      field.appendChild(sel);
    } else if (def?.type === 'boolean') {
      const wrap = el('label', 'insp-field-check');
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.dataset.paramKey = key;
      cb.dataset.paramType = 'boolean';
      cb.checked = initialArgs[key] === true;
      cb.addEventListener('change', () => writeArg(key, cb.checked ? true : undefined));
      wrap.appendChild(cb);
      wrap.appendChild(el('span', '', 'true'));
      field.appendChild(wrap);
    } else if (def?.type === 'integer' || def?.type === 'number') {
      const inp = document.createElement('input');
      inp.type = 'number';
      inp.dataset.paramKey = key;
      inp.dataset.paramType = 'number';
      if (initialArgs[key] !== undefined) inp.value = String(initialArgs[key]);
      inp.placeholder = def.description ? def.description.slice(0, 60) : '';
      inp.addEventListener('input', () => {
        const v = inp.value.trim();
        writeArg(key, v === '' ? undefined : Number(v));
      });
      field.appendChild(inp);
    } else if (def?.type === 'object' || def?.type === 'array') {
      const inp = document.createElement('input');
      inp.type = 'text';
      inp.dataset.paramKey = key;
      inp.dataset.paramType = 'json';
      if (initialArgs[key] !== undefined) inp.value = JSON.stringify(initialArgs[key]);
      inp.placeholder = def.type === 'array' ? 'JSON array, e.g. ["a", "b"]' : 'JSON object, e.g. {}';
      inp.addEventListener('change', () => {
        const v = inp.value.trim();
        if (!v) return writeArg(key, undefined);
        try {
          writeArg(key, JSON.parse(v));
        } catch {
          // Leave raw JSON editor editable for complex nested structures.
        }
      });
      field.appendChild(inp);
    } else {
      const inp = document.createElement('input');
      inp.type = 'text';
      inp.dataset.paramKey = key;
      inp.dataset.paramType = 'string';
      if (typeof initialArgs[key] === 'string') inp.value = initialArgs[key];
      inp.placeholder = def?.description ? def.description.slice(0, 80) : '';
      inp.addEventListener('input', () => writeArg(key, inp.value || undefined));
      field.appendChild(inp);
    }

    if (def?.description) {
      field.appendChild(el('div', 'insp-field-hint', def.description.slice(0, 180)));
    }
    els.schemaForm.appendChild(field);
  }
}

function syncFormFromJson() {
  let parsed;
  try {
    parsed = els.jsonInput.value.trim() ? JSON.parse(els.jsonInput.value) : {};
  } catch {
    return;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return;
  for (const ctrl of els.schemaForm.querySelectorAll('[data-param-key]')) {
    const key = ctrl.dataset.paramKey;
    const kind = ctrl.dataset.paramType;
    const val = parsed[key];
    if (kind === 'boolean') {
      ctrl.checked = val === true;
    } else if (kind === 'enum') {
      ctrl.value = val !== undefined && val !== null ? String(val) : '';
    } else if (kind === 'number') {
      ctrl.value = typeof val === 'number' && Number.isFinite(val) ? String(val) : '';
    } else if (kind === 'json') {
      ctrl.value = val !== undefined ? JSON.stringify(val) : '';
    } else {
      ctrl.value = typeof val === 'string' ? val : (val !== undefined && val !== null ? String(val) : '');
    }
  }
}

function buildCurrentRpcEnvelope() {
  const raw = els.jsonInput.value.trim();
  const parsed = raw ? JSON.parse(raw) : {};
  if (!state.selected || state.selected.kind === 'raw') {
    return {
      jsonrpc: '2.0',
      id: 1,
      method: typeof parsed?.method === 'string' ? parsed.method : 'tools/list',
      params: parsed?.params && typeof parsed.params === 'object' ? parsed.params : {},
    };
  }
  if (state.selected.kind === 'tool') {
    return {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: state.selected.item.name, arguments: parsed },
    };
  }
  if (state.selected.kind === 'resource') {
    return {
      jsonrpc: '2.0',
      id: 1,
      method: 'resources/read',
      params: { uri: parsed?.uri || state.selected.item.uri },
    };
  }
  if (state.selected.kind === 'prompt') {
    return {
      jsonrpc: '2.0',
      id: 1,
      method: 'prompts/get',
      params: { name: state.selected.item.name, arguments: parsed },
    };
  }
  return { jsonrpc: '2.0', id: 1, method: 'ping', params: {} };
}

async function copyTextToClipboard(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fallback below
    }
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch {
    ok = false;
  }
  ta.remove();
  return ok;
}

function flashButtonLabel(btn, nextText) {
  const prev = btn.dataset.origLabel || btn.textContent;
  btn.dataset.origLabel = prev;
  btn.textContent = nextText;
  clearTimeout(Number(btn.dataset.flashTimer || 0));
  const timer = setTimeout(() => {
    btn.textContent = prev;
  }, 1400);
  btn.dataset.flashTimer = String(timer);
}

function renderPresets(toolName) {
  const list = LOOP_TOOL_PRESETS[toolName] || [];
  els.presets.textContent = '';
  if (list.length === 0) {
    els.presets.hidden = true;
    return;
  }
  els.presets.hidden = false;
  for (const preset of list) {
    const btn = el('button', 'insp-btn is-sm', preset.label);
    btn.type = 'button';
    btn.addEventListener('click', () => {
      els.jsonInput.value = JSON.stringify(preset.args, null, 2);
      if (state.selected?.kind === 'tool') buildSchemaForm(state.selected.item.inputSchema);
      runSelected();
    });
    els.presets.appendChild(btn);
  }
}

function currentIdentityLabel() {
  const opt = els.agentSelect?.selectedOptions?.[0];
  return opt?.textContent || (els.agentSelect?.value ? els.agentSelect.value : 'Owner (full access)');
}

function renderReplayIdentityBanner() {
  const src = state.replaySource;
  if (!src || state.selected?.kind !== 'raw') return;
  els.reqMeta.hidden = false;
  els.reqMeta.textContent = '';
  const origActor = src.agentName || 'Owner';
  const origProfile = src.profile || 'all';
  const curAgentId = els.agentSelect.value || null;
  const curProfile = els.profileSelect.value || 'all';
  const sameAgent = (src.agentId || null) === curAgentId;
  const sameProfile = origProfile === curProfile;

  els.reqMeta.appendChild(el('strong', '', 'Trace replay'));
  els.reqMeta.appendChild(el('span', 'insp-pill', `Original: ${origActor} (${origProfile})`));
  if (src.missingAgent) {
    els.reqMeta.appendChild(el('span', 'insp-pill is-no', 'Recorded agent unavailable — choose an identity before running'));
    els.runBtn.disabled = true;
    return;
  }
  const mismatch = !sameAgent || !sameProfile;
  els.reqMeta.appendChild(
    el(
      'span',
      `insp-pill ${mismatch ? 'is-warn' : 'is-ok'}`,
      `Replay as: ${currentIdentityLabel()} (${curProfile})${mismatch ? ' · differs from original' : ''}`,
    ),
  );
  els.runBtn.disabled = false;
}

function selectItem(kind, item) {
  state.rawMode = kind === 'raw';
  state.selected = { kind, item };
  if (kind !== 'raw') state.replaySource = null;
  els.runBtn.disabled = false;
  els.rawToggle.textContent = state.rawMode ? 'Structured' : 'Raw RPC';
  els.reqMeta.hidden = true;
  els.reqMeta.textContent = '';

  if (kind === 'raw') {
    els.reqTitle.textContent = 'Raw JSON-RPC Request';
    els.reqSub.textContent = 'Send any MCP method directly to Loop (/api/inspector/rpc).';
    els.reqSub.title = els.reqSub.textContent;
    els.presets.hidden = true;
    els.schemaWrap.hidden = true;
    els.schemaForm.textContent = '';
    els.editorLabel.textContent = 'JSON-RPC Body ({ method, params })';
    if (!els.jsonInput.value.includes('"method"')) {
      els.jsonInput.value = JSON.stringify({ method: 'tools/list', params: {} }, null, 2);
    }
    return;
  }

  if (kind === 'tool') {
    els.reqTitle.textContent = item.name;
    els.reqSub.textContent = item.description || 'MCP tool';
    els.reqSub.title = els.reqSub.textContent;
    els.editorLabel.textContent = 'Tool Arguments JSON';
    els.jsonInput.value = JSON.stringify(LOOP_TOOL_PRESETS[item.name]?.[0]?.args || {}, null, 2);
    buildSchemaForm(item.inputSchema);
    renderPresets(item.name);
  } else if (kind === 'resource') {
    els.reqTitle.textContent = item.name || item.uri;
    els.reqSub.textContent = item.description || item.uri;
    els.reqSub.title = els.reqSub.textContent;
    els.presets.hidden = true;
    els.schemaWrap.hidden = true;
    els.schemaForm.textContent = '';
    els.editorLabel.textContent = 'resources/read Params JSON';
    els.jsonInput.value = JSON.stringify({ uri: item.uri }, null, 2);
  } else if (kind === 'prompt') {
    els.reqTitle.textContent = item.name;
    els.reqSub.textContent = item.description || 'MCP prompt';
    els.reqSub.title = els.reqSub.textContent;
    els.presets.hidden = true;
    els.editorLabel.textContent = 'Prompt Arguments JSON';
    const props = {};
    const required = [];
    for (const a of Array.isArray(item.arguments) ? item.arguments : []) {
      props[a.name] = { type: 'string', description: a.description || '' };
      if (a.required) required.push(a.name);
    }
    els.jsonInput.value = '{}';
    buildSchemaForm({ type: 'object', properties: props, required });
  }
  renderSideList();
}

function renderSideList() {
  els.sideList.textContent = '';
  const q = els.filterInput.value.trim().toLowerCase();

  if (state.sideTab === 'tools') {
    const items = state.tools.filter((t) =>
      !q || t.name.toLowerCase().includes(q) || String(t.description || '').toLowerCase().includes(q),
    );
    if (items.length === 0) {
      els.sideList.appendChild(el('div', 'insp-empty', 'No tools found. Click Initialize to load.'));
      return;
    }
    for (const t of items) {
      const isSelected = state.selected?.kind === 'tool' && state.selected.item?.name === t.name;
      const btn = el('button', `insp-item${isSelected ? ' is-selected' : ''}`);
      btn.type = 'button';
      const top = el('div', 'insp-item-top');
      top.appendChild(el('span', 'insp-item-name', t.name));
      const badges = el('div', 'insp-badges');
      if (t.annotations?.readOnlyHint) badges.appendChild(el('span', 'insp-pill is-ok', 'read'));
      if (t.annotations?.destructiveHint) badges.appendChild(el('span', 'insp-pill is-no', 'destructive'));
      top.appendChild(badges);
      btn.appendChild(top);
      if (t.description) btn.appendChild(el('div', 'insp-item-desc', t.description));
      btn.addEventListener('click', () => selectItem('tool', t));
      els.sideList.appendChild(btn);
    }
    return;
  }

  if (state.sideTab === 'resources') {
    const items = state.resources.filter((r) =>
      !q || r.uri.toLowerCase().includes(q) || String(r.name || '').toLowerCase().includes(q),
    );
    if (items.length === 0) {
      els.sideList.appendChild(el('div', 'insp-empty', 'No resources listed for this session.'));
      return;
    }
    for (const r of items) {
      const isSelected = state.selected?.kind === 'resource' && state.selected.item?.uri === r.uri;
      const btn = el('button', `insp-item${isSelected ? ' is-selected' : ''}`);
      btn.type = 'button';
      const top = el('div', 'insp-item-top');
      top.appendChild(el('span', 'insp-item-name', r.name || r.uri));
      if (r.mimeType) top.appendChild(el('span', 'insp-pill', r.mimeType));
      btn.appendChild(top);
      btn.appendChild(el('div', 'insp-item-desc', r.uri));
      btn.addEventListener('click', () => selectItem('resource', r));
      els.sideList.appendChild(btn);
    }
    return;
  }

  if (state.sideTab === 'prompts') {
    const items = state.prompts.filter((p) =>
      !q || p.name.toLowerCase().includes(q) || String(p.description || '').toLowerCase().includes(q),
    );
    if (items.length === 0) {
      els.sideList.appendChild(el('div', 'insp-empty', 'No upstream prompts connected.'));
      return;
    }
    for (const p of items) {
      const isSelected = state.selected?.kind === 'prompt' && state.selected.item?.name === p.name;
      const btn = el('button', `insp-item${isSelected ? ' is-selected' : ''}`);
      btn.type = 'button';
      btn.appendChild(el('span', 'insp-item-name', p.name));
      if (p.description) btn.appendChild(el('div', 'insp-item-desc', p.description));
      btn.addEventListener('click', () => selectItem('prompt', p));
      els.sideList.appendChild(btn);
    }
    return;
  }

  if (state.sideTab === 'traffic') {
    const headRow = el('div', 'insp-item-top');
    const leftMeta = el('div', 'insp-badges');
    leftMeta.appendChild(el('span', `insp-pill ${state.sseConnected ? 'is-ok' : 'is-warn'}`, state.sseConnected ? 'Live SSE' : 'Polling'));
    leftMeta.appendChild(el('span', 'insp-muted', `${state.trace.length} call(s)`));
    headRow.appendChild(leftMeta);
    const clearBtn = el('button', 'insp-link-btn', 'Clear');
    clearBtn.type = 'button';
    clearBtn.addEventListener('click', async () => {
      await api('/api/inspector/trace', { method: 'DELETE' });
      state.trace = [];
      updateTrafficTabLabel();
      renderSideList();
    });
    headRow.appendChild(clearBtn);
    els.sideList.appendChild(headRow);

    const items = state.trace.filter((e) =>
      !q || e.method.toLowerCase().includes(q) || String(e.target || '').toLowerCase().includes(q) || String(e.agentName || '').toLowerCase().includes(q),
    );
    if (items.length === 0) {
      els.sideList.appendChild(el('div', 'insp-empty', 'No traffic recorded yet.'));
      return;
    }
    for (const entry of items) {
      const btn = el('button', 'insp-item');
      btn.type = 'button';
      const top = el('div', 'insp-item-top');
      top.appendChild(el('span', 'insp-item-name', entry.target || entry.method));
      const badges = el('div', 'insp-badges');
      badges.appendChild(el('span', `insp-pill ${entry.ok ? 'is-ok' : 'is-no'}`, entry.ok ? `${entry.durationMs}ms` : 'err'));
      badges.appendChild(el('span', 'insp-pill', entry.source === 'mcp' ? 'Live' : 'Insp'));
      top.appendChild(badges);
      btn.appendChild(top);
      btn.appendChild(el('div', 'insp-item-desc', `${entry.agentName} · ${new Date(entry.at).toLocaleTimeString()}`));
      btn.addEventListener('click', () => {
        els.responsePre.textContent = JSON.stringify(entry.response, null, 2);
        const recAgentId = entry.agentId || null;
        const recProfile = entry.profile || 'all';
        const agentOpts = [...(els.agentSelect?.options || [])];
        const profileOpts = [...(els.profileSelect?.options || [])];
        let missingAgent = false;
        if (recAgentId) {
          if (agentOpts.some((o) => o.value === recAgentId)) {
            if (els.agentSelect.value !== recAgentId) state.sessionId = null;
            els.agentSelect.value = recAgentId;
          } else {
            missingAgent = true;
            state.sessionId = null;
          }
        } else {
          if (els.agentSelect.value !== '') state.sessionId = null;
          els.agentSelect.value = '';
        }
        if (profileOpts.some((o) => o.value === recProfile)) {
          if (els.profileSelect.value !== recProfile) state.sessionId = null;
          els.profileSelect.value = recProfile;
        }
        state.replaySource = {
          id: entry.id,
          agentId: recAgentId,
          agentName: entry.agentName || (recAgentId || 'Owner'),
          profile: recProfile,
          ok: entry.ok,
          missingAgent,
        };
        selectItem('raw', entry.request);
        renderReplayIdentityBanner();
        if (missingAgent) {
          showBanner(
            `Recorded agent "${entry.agentName || recAgentId}" is not available. Pick an identity in the toolbar to run this replay.`,
            { isError: true },
          );
        } else {
          clearBanner();
        }
        els.jsonInput.value = JSON.stringify(
          { method: entry.request?.method || entry.method, params: entry.request?.params || {} },
          null,
          2,
        );
        setOutTab('response');
      });
      els.sideList.appendChild(btn);
    }
    return;
  }

  if (state.sideTab === 'checks') {
    if (!state.audit) {
      els.sideList.appendChild(el('div', 'insp-empty', 'Running checks...'));
      return;
    }
    const s = state.audit.summary;
    const summaryCard = el('div', 'insp-check-card');
    const sumTop = el('div', 'insp-item-top');
    sumTop.appendChild(el('strong', '', 'Connector Readiness'));
    const badges = el('div', 'insp-badges');
    badges.appendChild(el('span', 'insp-pill is-ok', `${s.pass} pass`));
    if (s.warn) badges.appendChild(el('span', 'insp-pill is-warn', `${s.warn} warn`));
    if (s.fail) badges.appendChild(el('span', 'insp-pill is-no', `${s.fail} fail`));
    sumTop.appendChild(badges);
    summaryCard.appendChild(sumTop);
    els.sideList.appendChild(summaryCard);

    for (const check of state.audit.checks) {
      const card = el('div', `insp-check-card is-${check.status}`);
      const top = el('div', 'insp-item-top');
      top.appendChild(el('span', 'insp-item-name', check.title));
      const tone = check.status === 'pass' ? 'ok' : check.status === 'warn' ? 'warn' : 'no';
      top.appendChild(el('span', `insp-pill is-${tone}`, check.status));
      card.appendChild(top);
      card.appendChild(el('div', 'insp-item-desc', check.detail));
      els.sideList.appendChild(card);
    }
  }
}

async function runSelected() {
  if (!state.selected) return;
  let parsed;
  try {
    parsed = els.jsonInput.value.trim() ? JSON.parse(els.jsonInput.value) : {};
  } catch (err) {
    setStatus('Invalid JSON', 'no');
    els.responsePre.textContent = err.message || 'Invalid JSON input.';
    setOutTab('response');
    return;
  }

  els.runBtn.disabled = true;
  setStatus('Running...', 'warn');
  try {
    let out;
    if (state.selected.kind === 'raw') {
      if (!parsed || typeof parsed.method !== 'string' || !parsed.method.trim()) {
        throw new Error('Raw RPC JSON must include a "method" string.');
      }
      out = await rpcCall(parsed.method.trim(), parsed.params || {});
    } else if (state.selected.kind === 'tool') {
      out = await rpcCall('tools/call', { name: state.selected.item.name, arguments: parsed });
    } else if (state.selected.kind === 'resource') {
      out = await rpcCall('resources/read', { uri: parsed.uri || state.selected.item.uri });
    } else if (state.selected.kind === 'prompt') {
      out = await rpcCall('prompts/get', { name: state.selected.item.name, arguments: parsed });
    }

    const isErr = Boolean(out.response?.error || out.response?.result?.isError);
    setStatus(isErr ? 'Error' : 'OK', isErr ? 'no' : 'ok', out.durationMs);
    els.responsePre.textContent = JSON.stringify(out.response, null, 2);
    setOutTab('response');
  } catch (err) {
    setStatus('Failed', 'no');
    els.responsePre.textContent = err.message || 'Request failed.';
    setOutTab('response');
  } finally {
    els.runBtn.disabled = false;
  }
}

function updateTrafficTabLabel() {
  if (!els.tabTraffic) return;
  els.tabTraffic.textContent = state.trace.length > 0 ? `Traffic (${state.trace.length})` : 'Traffic';
}

function openElicitDialog(payload) {
  if (!payload || !payload.elicitId || !els.elicitDialog) return;
  state.activeElicit = payload;
  appendWireLog('MCP -> Client', 'elicitation/create', payload.rpc || payload.params);
  const isUrlMode = payload.mode === 'url' || payload.params?.mode === 'url';
  els.elicitMode.textContent = isUrlMode ? 'elicitation/create (url)' : 'elicitation/create (form)';
  els.elicitGuard.hidden = !payload.guard;
  els.elicitTitle.textContent = payload.title || 'MCP Elicitation Request';
  els.elicitMsg.textContent = payload.params?.message || 'Confirm this request.';
  els.elicitForm.textContent = '';

  if (isUrlMode) {
    const safeUrl = safeHttpUrl(payload.params?.url || '');
    els.elicitUrlBox.hidden = !safeUrl;
    els.elicitUrl.textContent = safeUrl;
    els.elicitOpenUrl.onclick = () => {
      if (safeUrl) window.open(safeUrl, '_blank', 'noopener,noreferrer');
    };
    els.elicitAccept.textContent = 'Opened (Wait)';
  } else {
    els.elicitUrlBox.hidden = true;
    els.elicitAccept.textContent = 'Accept';
    const props = payload.params?.requestedSchema?.properties || {};
    for (const [key, def] of Object.entries(props)) {
      const field = el('div', 'insp-field');
      const head = el('div', 'insp-field-head');
      head.appendChild(el('span', 'insp-field-name', def?.title || key));
      field.appendChild(head);
      if (Array.isArray(def?.enum) || Array.isArray(def?.oneOf)) {
        const sel = document.createElement('select');
        sel.dataset.elicitKey = key;
        const choices = Array.isArray(def.oneOf)
          ? def.oneOf.map((o) => ({ value: o.const, label: o.title || o.const }))
          : def.enum.map((v, i) => ({ value: v, label: (Array.isArray(def.enumNames) && def.enumNames[i]) || v }));
        for (const c of choices) {
          const opt = document.createElement('option');
          opt.value = String(c.value);
          opt.textContent = String(c.label);
          if (def.default === c.value) opt.selected = true;
          sel.appendChild(opt);
        }
        field.appendChild(sel);
      } else if (def?.type === 'boolean') {
        const wrap = el('label', 'insp-field-check');
        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.dataset.elicitKey = key;
        cb.dataset.elicitType = 'boolean';
        cb.checked = def.default === true;
        wrap.appendChild(cb);
        wrap.appendChild(el('span', '', def.description || 'Yes'));
        field.appendChild(wrap);
      } else {
        const inp = document.createElement('input');
        inp.type = 'text';
        inp.dataset.elicitKey = key;
        if (def?.default !== undefined) inp.value = String(def.default);
        field.appendChild(inp);
      }
      if (def?.description && def?.type !== 'boolean') {
        field.appendChild(el('div', 'insp-field-hint', def.description));
      }
      els.elicitForm.appendChild(field);
    }
  }
  if (!els.elicitDialog.open) els.elicitDialog.showModal();
}

async function submitElicitReply(action) {
  const active = state.activeElicit;
  if (!active) return;
  state.activeElicit = null;
  let content;
  const isUrlMode = active.mode === 'url' || active.params?.mode === 'url';
  if (action === 'accept' && !isUrlMode) {
    content = {};
    for (const ctrl of els.elicitForm.querySelectorAll('[data-elicit-key]')) {
      const k = ctrl.dataset.elicitKey;
      content[k] = ctrl.dataset.elicitType === 'boolean' ? Boolean(ctrl.checked) : ctrl.value;
    }
  }
  if (els.elicitDialog.open) els.elicitDialog.close();
  const replyBody = { action, ...(content ? { content } : {}) };
  appendWireLog('Client -> MCP', `elicitation/create (${action})`, replyBody);
  try {
    await api(`/api/inspector/elicit/${encodeURIComponent(active.elicitId)}`, {
      method: 'POST',
      body: JSON.stringify(replyBody),
    });
  } catch (err) {
    showBanner(err.message || 'Could not submit elicitation response.', { isError: true });
  }
}

function startTrafficPolling() {
  if (state.pollTimer) return;
  state.pollTimer = setInterval(() => {
    if (!state.sseConnected) void refreshTraffic();
  }, 2500);
}

function stopTrafficPolling() {
  if (!state.pollTimer) return;
  clearInterval(state.pollTimer);
  state.pollTimer = null;
}

function connectTraceEvents() {
  if (typeof EventSource !== 'function' || state.sseSource) return;
  try {
    const es = new EventSource('/events');
    state.sseSource = es;
    es.addEventListener('hello', () => {
      state.sseConnected = true;
      stopTrafficPolling();
      void refreshTraffic();
      if (state.sideTab === 'traffic') renderSideList();
    });
    es.addEventListener('inspector_elicit', (ev) => {
      try {
        openElicitDialog(JSON.parse(ev.data));
      } catch {
        // Ignore malformed elicitation frames.
      }
    });
    es.addEventListener('inspector_trace', (ev) => {
      try {
        const entry = JSON.parse(ev.data);
        if (!entry || !entry.id) return;
        if (state.trace.some((e) => e.id === entry.id)) return;
        state.trace.unshift(entry);
        if (state.trace.length > 150) state.trace.length = 150;
        updateTrafficTabLabel();
        if (state.sideTab === 'traffic') renderSideList();
      } catch {
        // Ignore malformed SSE trace frames.
      }
    });
    es.onerror = () => {
      state.sseConnected = false;
      es.close();
      if (state.sseSource === es) state.sseSource = null;
      startTrafficPolling();
      if (state.sideTab === 'traffic') renderSideList();
      clearTimeout(state.sseReconnectTimer);
      state.sseReconnectTimer = setTimeout(() => connectTraceEvents(), 4000);
    };
  } catch {
    state.sseConnected = false;
    startTrafficPolling();
  }
}

async function refreshTraffic() {
  try {
    const data = await api('/api/inspector/trace?limit=80');
    state.trace = Array.isArray(data.entries) ? data.entries : [];
    updateTrafficTabLabel();
    renderSideList();
  } catch (err) {
    showBanner(err.message || 'Could not load traffic.', { isError: true });
  }
}

async function refreshAudit() {
  try {
    state.audit = await api('/api/inspector/audit');
    renderSideList();
  } catch (err) {
    showBanner(err.message || 'Could not run readiness checks.', { isError: true });
  }
}

async function initializeSession() {
  clearBanner();
  setStatus('Initializing...', 'warn');
  state.sessionId = null;
  try {
    const caps = {};
    const initOut = await rpcCall('initialize', {
      protocolVersion: '2025-11-25',
      capabilities: caps,
      clientInfo: { name: 'loop-inspector', version: '2.0.0' },
    });
    const [toolsOut, resOut, promptsOut] = await Promise.all([
      rpcCall('tools/list', {}),
      rpcCall('resources/list', {}),
      rpcCall('prompts/list', {}),
    ]);
    state.tools = Array.isArray(toolsOut.response?.result?.tools) ? toolsOut.response.result.tools : [];
    state.resources = Array.isArray(resOut.response?.result?.resources) ? resOut.response.result.resources : [];
    state.prompts = Array.isArray(promptsOut.response?.result?.prompts) ? promptsOut.response.result.prompts : [];

    setStatus('Ready', 'ok', initOut.durationMs);
    els.responsePre.textContent = JSON.stringify(initOut.response, null, 2);
    renderSideList();

    if (!state.selected && state.tools.length > 0) {
      selectItem('tool', state.tools[0]);
    }
  } catch (err) {
    setStatus('Auth required', 'no');
    if (err.status === 401) {
      showBanner('Sign in to your Loop dashboard first, then reload this page.', {
        isError: true,
        linkHref: '/',
        linkText: 'Open Loop',
      });
    } else {
      showBanner(err.message || 'Could not initialize MCP session.', { isError: true });
    }
  }
}

async function boot() {
  try {
    const authStatus = await getAuthStatus().catch(() => null);
    if (authStatus?.mode === 'clerk' && authStatus.publishableKey && authStatus.frontendApi) {
      state.clerk = await loadClerkApp(authStatus, false).catch(() => null);
    }
  } catch {
    // Continue with cookie-based local auth.
  }

  try {
    const ctx = await api('/api/inspector/context');
    state.context = ctx;
    els.endpoint.textContent = ctx.endpoint || '/mcp';

    els.agentSelect.textContent = '';
    els.agentSelect.appendChild(el('option', '', 'Owner (full access)'));
    els.agentSelect.options[0].value = '';
    for (const a of ctx.agents || []) {
      const opt = el('option', '', `${a.name}${a.enabled === false ? ' (off)' : ''}`);
      opt.value = a.id;
      els.agentSelect.appendChild(opt);
    }

    els.profileSelect.textContent = '';
    for (const p of ctx.profiles || [{ id: 'all', name: 'All' }]) {
      const opt = el('option', '', p.name || p.id);
      opt.value = p.id;
      els.profileSelect.appendChild(opt);
    }
    await initializeSession();
    connectTraceEvents();
    refreshTraffic().catch(() => {});
  } catch (err) {
    if (err.status === 401) {
      showBanner('Sign in to your Loop dashboard first, then reload MCP Inspector.', {
        isError: true,
        linkHref: '/',
        linkText: 'Open Loop',
      });
    } else {
      showBanner(err.message || 'Could not load Loop Inspector context.', { isError: true });
    }
  }
}

document.querySelectorAll('[data-side-tab]').forEach((btn) => {
  btn.addEventListener('click', () => setSideTab(btn.dataset.sideTab));
});
document.querySelectorAll('[data-out-tab]').forEach((btn) => {
  btn.addEventListener('click', () => setOutTab(btn.dataset.outTab));
});

els.filterInput.addEventListener('input', () => renderSideList());
els.connectBtn.addEventListener('click', () => initializeSession());
els.agentSelect.addEventListener('change', async () => {
  if (state.replaySource) {
    state.replaySource.missingAgent = false;
    clearBanner();
    renderReplayIdentityBanner();
  }
  await initializeSession();
  if (state.replaySource) renderReplayIdentityBanner();
});
els.profileSelect.addEventListener('change', async () => {
  if (state.replaySource) renderReplayIdentityBanner();
  await initializeSession();
  if (state.replaySource) renderReplayIdentityBanner();
});
els.refreshBtn.addEventListener('click', () => {
  if (state.sideTab === 'traffic') refreshTraffic();
  else if (state.sideTab === 'checks') refreshAudit();
  else initializeSession();
});
els.runBtn.addEventListener('click', () => runSelected());
els.rawToggle.addEventListener('click', () => {
  if (state.rawMode && state.tools.length > 0) selectItem('tool', state.tools[0]);
  else selectItem('raw', null);
});
els.formatBtn.addEventListener('click', () => {
  try {
    els.jsonInput.value = JSON.stringify(JSON.parse(els.jsonInput.value || '{}'), null, 2);
    syncFormFromJson();
  } catch (err) {
    setStatus('Invalid JSON', 'no');
    els.responsePre.textContent = err.message;
  }
});
els.jsonInput.addEventListener('input', () => syncFormFromJson());
els.jsonInput.addEventListener('keydown', (ev) => {
  if ((ev.metaKey || ev.ctrlKey) && ev.key === 'Enter' && !els.runBtn.disabled) {
    ev.preventDefault();
    runSelected();
  }
});
els.copyRpcBtn.addEventListener('click', async () => {
  try {
    const env = buildCurrentRpcEnvelope();
    const ok = await copyTextToClipboard(JSON.stringify(env, null, 2));
    flashButtonLabel(els.copyRpcBtn, ok ? 'Copied RPC' : 'Copy failed');
  } catch (err) {
    setStatus('Invalid JSON', 'no');
    els.responsePre.textContent = err.message;
  }
});
els.copyCurlBtn.addEventListener('click', async () => {
  try {
    const env = buildCurrentRpcEnvelope();
    const endpoint = state.context?.endpoint || `${location.origin}/mcp`;
    const bodyStr = JSON.stringify(env).replace(/'/g, "'\\''");
    const cmd = `curl -sS -X POST '${endpoint}' \\\n  -H 'Content-Type: application/json' \\\n  -H 'Accept: application/json, text/event-stream' \\\n  -H 'Authorization: Bearer <LOOP_AGENT_TOKEN>' \\\n  -d '${bodyStr}'`;
    const ok = await copyTextToClipboard(cmd);
    flashButtonLabel(els.copyCurlBtn, ok ? 'Copied cURL' : 'Copy failed');
  } catch (err) {
    setStatus('Invalid JSON', 'no');
    els.responsePre.textContent = err.message;
  }
});
els.elicitAccept?.addEventListener('click', () => submitElicitReply('accept'));
els.elicitDecline?.addEventListener('click', () => submitElicitReply('decline'));
els.elicitCancel?.addEventListener('click', () => submitElicitReply('cancel'));
els.elicitDialog?.addEventListener('cancel', (ev) => {
  ev.preventDefault();
  submitElicitReply('cancel');
});
els.clearLogBtn.addEventListener('click', () => {
  state.wireLog = [];
  renderWireLog();
});
renderWireLog();
boot();
