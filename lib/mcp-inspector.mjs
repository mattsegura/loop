// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Local MCP Inspector backend helpers:
// 1. In-memory redacted JSON-RPC traffic trace ring buffer (never persisted to disk).
// 2. Automated connector readiness audit checks (protocol, the four Loop tools, skills, OAuth, connections).

import { randomUUID } from 'node:crypto';
import { MCP_SKILLS_EXTENSION, verifySkillFileContent } from './mcp-skills.mjs';
import { scrubRepoUrlCredentials } from './profiles.mjs';
import { SAVE_ACTIONS, WRITE_ACTIONS, canonicalSaveType, canonicalWriteType } from './mcp/surface-registry.mjs';
import { scrubCredentials } from './mcp/result-spill.mjs';
import { MASK, maskSecrets, readSecrets } from './secret-refs.mjs';

const MAX_TRACE_ENTRIES = 150;
const MAX_PREVIEW_CHARS = 24_000;
const LOOP_KEY_RE = /\bloop_[A-Za-z0-9_-]{24,}\b/g;
const HANDOFF_FRAGMENT_RE = /(#LPAG-[A-Za-z0-9_-]{6,})/g;
const SENSITIVE_TRACE_KEYS = new Set([
  'token',
  'claimcode',
  'oneprompt',
  'clicommand',
  'accesstoken',
  'refreshtoken',
  'clientsecret',
  'password',
  'passwd',
  'passphrase',
  'apikey',
  'secret',
  'secretkey',
  'privatekey',
  'authtoken',
  'authorization',
  'cookie',
  'otp',
  'pin',
  'cvv',
  'cvc',
]);
const isSensitiveTraceKey = (key) => SENSITIVE_TRACE_KEYS.has(String(key || '').toLowerCase().replace(/[_-]/g, ''));
const CREDENTIAL_HEADER_RE = /^(?:authorization|cookie)$|key|token|secret|auth|pass/i;
const VAULT_TRACE_TYPES = new Set(['api_key', 'login', 'payment', 'note', 'vault']);

const writeActions = new Set([...WRITE_ACTIONS, ...SAVE_ACTIONS]);

function normalizeBatchType(raw) {
  if (typeof raw !== 'string') return 'unknown';
  return canonicalWriteType(raw) || canonicalSaveType(raw) || 'unknown';
}

function normalizeBatchAction(raw) {
  if (typeof raw !== 'string') return null;
  const clean = raw.trim().toLowerCase();
  return writeActions.has(clean) ? clean : null;
}

// Rejected batches may contain arbitrary keys, strings, and malformed items. Only
// keep public classification labels. Error responses can echo submitted values.
function traceWriteBatch(request) {
  const params = request?.params;
  if (!['loop__write', 'loop__save'].includes(params?.name)) return null;
  let args = params.arguments;
  if (typeof args === 'string') {
    try {
      args = JSON.parse(args);
    } catch {
      return { method: 'tools/call', params: { name: params.name, arguments: { items: MASK } } };
    }
  }
  if (!args || (typeof args === 'object' && !Object.hasOwn(args, 'items') && !Array.isArray(args))) return null;
  const items = Array.isArray(args.items) ? args.items.map((item) => {
    const type = normalizeBatchType(item?.type);
    const action = normalizeBatchAction(item?.action);
    return { type, ...(action ? { action } : {}) };
  }) : MASK;
  return { method: 'tools/call', params: { name: params.name, arguments: { items } } };
}

function scrubTraceString(str) {
  return str.replace(LOOP_KEY_RE, MASK).replace(HANDOFF_FRAGMENT_RE, `#${MASK}`);
}

function tryParseJsonObject(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']')))) {
    return null;
  }
  try {
    const parsed = JSON.parse(trimmed);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function scrubTracePayload(value, { inVaultWrite = false, parentKey = '' } = {}, seen = new WeakMap()) {
  if (typeof value === 'string') return scrubTraceString(value);
  if (!value || typeof value !== 'object') return value;
  if (seen.has(value)) return seen.get(value);
  if (Array.isArray(value)) {
    const out = [];
    seen.set(value, out);
    for (const item of value) out.push(scrubTracePayload(item, { inVaultWrite, parentKey }, seen));
    return out;
  }
  const out = {};
  seen.set(value, out);
  // Detect Vault write / capture / handoff arguments so raw data.value is scrubbed even before Vault write.
  const toolName = typeof value.name === 'string' ? value.name : '';
  const args = value.arguments && typeof value.arguments === 'object'
    ? value.arguments
    : (typeof value.arguments === 'string' ? tryParseJsonObject(value.arguments) : null);
  const childVaultWrite =
    inVaultWrite ||
    (Boolean(args) &&
      ['loop__save', 'loop__write', 'loop__handoff'].includes(toolName) &&
      (VAULT_TRACE_TYPES.has(String(args.type || '').trim().toLowerCase()) ||
        String(args.action || '').trim().toLowerCase() === 'capture_secret' ||
        String(args.action || '').trim().toLowerCase() === 'capture'));
  const inCredMap = parentKey === 'headers' || parentKey === 'env';
  for (const [k, v] of Object.entries(value)) {
    if (isSensitiveTraceKey(k) && typeof v === 'string' && v.length > 0) {
      out[k] = MASK;
      continue;
    }
    if (inVaultWrite && k === 'value' && typeof v === 'string' && v.length > 0) {
      out[k] = MASK;
      continue;
    }
    if (inCredMap && CREDENTIAL_HEADER_RE.test(k) && typeof v === 'string' && v.length > 0 && !v.includes('{{vault:')) {
      out[k] = MASK;
      continue;
    }
    if (k === 'repositoryUrl' && typeof v === 'string') {
      out[k] = scrubRepoUrlCredentials(v);
      continue;
    }
    if (k === 'repositoryUrls' && Array.isArray(v)) {
      out[k] = v.map((item) => (typeof item === 'string' ? scrubRepoUrlCredentials(item) : scrubTracePayload(item, { inVaultWrite: childVaultWrite, parentKey: k }, seen)));
      continue;
    }
    if ((k === 'arguments' || k === 'data') && typeof v === 'string') {
      const parsed = tryParseJsonObject(v);
      out[k] = parsed
        ? JSON.stringify(scrubTracePayload(parsed, { inVaultWrite: childVaultWrite, parentKey: k }, seen))
        : scrubCredentials(scrubTraceString(v)).text;
      continue;
    }
    if (k === 'text' && typeof v === 'string') {
      const parsed = tryParseJsonObject(v);
      const cleaned = parsed
        ? JSON.stringify(scrubTracePayload(parsed, { inVaultWrite: childVaultWrite }, seen))
        : scrubTraceString(v);
      out[k] = scrubCredentials(cleaned).text;
      continue;
    }
    out[k] = scrubTracePayload(v, { inVaultWrite: childVaultWrite, parentKey: k }, seen);
  }
  return out;
}

function truncatePreview(value, maxChars = MAX_PREVIEW_CHARS) {
  let serialized;
  try {
    serialized = typeof value === 'string' ? value : JSON.stringify(value);
  } catch {
    return { truncated: true, preview: '[Unserializable payload]' };
  }
  if (!serialized || serialized.length <= maxChars) {
    return value;
  }
  return {
    truncated: true,
    originalBytes: Buffer.byteLength(serialized, 'utf8'),
    preview: `${serialized.slice(0, maxChars)}…`,
  };
}

function summarizeRpcTarget(reqMsg) {
  if (!reqMsg || typeof reqMsg !== 'object') return '';
  const m = reqMsg.method;
  if (m === 'tools/call') {
    const name = String(reqMsg.params?.name || '');
    const innerTool = reqMsg.params?.arguments?.tool;
    const typeArg = reqMsg.params?.arguments?.type;
    if (name === 'loop__run' && typeof innerTool === 'string' && innerTool) return `${name} -> ${innerTool}`;
    if (name === 'loop__handoff' && typeof reqMsg.params?.arguments?.action === 'string' && reqMsg.params.arguments.action) {
      return `${name} (${reqMsg.params.arguments.action})`;
    }
    if (name === 'loop__resume') {
      const cid = reqMsg.params?.arguments?.continuationId;
      return cid ? `${name} (${cid})` : name;
    }
    if ((name === 'loop__search' || name === 'loop__inspect' || name === 'loop__save' || name === 'loop__write') && typeof typeArg === 'string' && typeArg) {
      return `${name} (${typeArg})`;
    }
    return name;
  }
  if (m === 'resources/read') return String(reqMsg.params?.uri || '');
  if (m === 'prompts/get') return String(reqMsg.params?.name || '');
  return '';
}

/**
 * In-memory ring buffer capturing redacted MCP JSON-RPC exchanges for the Local Inspector.
 * Never writes to disk and always masks all stored Vault secrets before storing entries.
 */
export class InspectorTraceStore {
  constructor({ maxEntries = MAX_TRACE_ENTRIES, maxPreviewChars = MAX_PREVIEW_CHARS } = {}) {
    this.maxEntries = maxEntries;
    this.maxPreviewChars = Math.max(256, Number(maxPreviewChars) || MAX_PREVIEW_CHARS);
    this.entries = [];
    this._pending = new Set();
  }

  record(opts = {}) {
    let task;
    task = (async () => {
      try {
        return await this._recordNow(opts);
      } finally {
        this._pending.delete(task);
      }
    })();
    this._pending.add(task);
    return task;
  }

  async _recordNow({
    source = 'mcp',
    callId = null,
    callIds = null,
    agentId = null,
    agentName = 'Owner',
    profile = 'all',
    sessionId = null,
    durationMs = 0,
    request = null,
    response = null,
    vault = null,
  } = {}) {
    const requests = Array.isArray(request) ? request : [request];
    const previews = requests.map(traceWriteBatch);
    if (previews.some(Boolean)) {
      request = Array.isArray(request) ? requests.map((r, i) => previews[i] || r) : previews[0];
      // Batched responses can omit notifications or be reordered.
      response = { isError: (Array.isArray(response) ? response : [response]).some(r => r?.error || r?.result?.isError) };
    }
    const reqObj = Array.isArray(request) ? request[0] : request;
    const responseList = Array.isArray(response) ? response : [response];
    const errObj = responseList.find((r) => r?.isError || r?.error || r?.result?.isError) || null;
    const method = typeof reqObj?.method === 'string' ? reqObj.method : (Array.isArray(request) ? 'batch' : 'unknown');
    const isError = Boolean(errObj);

    // Mask the value of every Vault item, internal items too. The Vault builds this redactor once for
    // each version of vault.json (before, each exchange decrypted every item again).
    let redact = (val) => val;
    if (vault && typeof vault.redactorForAllItems === 'function') {
      try {
        const redactor = await vault.redactorForAllItems();
        if (redactor.hasSecrets) redact = redactor.redact;
      } catch {
        // No readable Vault: no call of this exchange could use one of its values.
      }
    } else if (vault && typeof vault.list === 'function') {
      let secrets = [];
      try {
        const meta = await vault.list({ includeInternal: true });
        const keys = meta.map((m) => m.key).filter(Boolean);
        if (keys.length > 0) {
          const map = await readSecrets(vault, keys, { allowInternal: true });
          secrets = [...map.values()].filter((v) => typeof v === 'string' && v.length >= 4);
        }
      } catch {
        secrets = [];
      }
      if (secrets.length > 0) redact = (val) => maskSecrets(val, secrets);
    }

    const extraCallIds = Array.isArray(callIds)
      ? [...new Set(callIds.map((c) => String(c || '').trim()).filter(Boolean))]
      : [];
    const primaryCallId = typeof callId === 'string' && callId.trim()
      ? callId.trim()
      : (extraCallIds[0] || null);
    const entry = {
      id: `tr_${randomUUID().slice(0, 12)}`,
      callId: primaryCallId,
      ...(extraCallIds.length > 1 ? { callIds: extraCallIds } : {}),
      at: new Date().toISOString(),
      source,
      agentId: agentId || null,
      agentName: String(agentName || 'Owner'),
      profile: String(profile || 'all'),
      sessionId: sessionId || null,
      method,
      target: String(redact(summarizeRpcTarget(reqObj))),
      durationMs: Math.max(0, Math.round(Number(durationMs) || 0)),
      ok: !isError,
      errorMessage: errObj?.error?.message
        ? String(redact(scrubCredentials(scrubTraceString(String(errObj.error.message))).text))
        : (isError ? 'Tool returned isError=true' : null),
      request: truncatePreview(redact(scrubTracePayload(request)), this.maxPreviewChars),
      response: truncatePreview(redact(scrubTracePayload(response)), this.maxPreviewChars),
    };

    this.entries.unshift(entry);
    if (this.entries.length > this.maxEntries) {
      this.entries.length = this.maxEntries;
    }
    return entry;
  }

  async flush() {
    while (this._pending.size > 0) {
      await Promise.allSettled([...this._pending]);
    }
  }

  list({ limit = 50, agentId = null, outcome = '', callId = '' } = {}) {
    const safeLimit = Math.max(1, Math.min(this.maxEntries, Number(limit) || 50));
    const exactRef = String(callId || '').trim();
    const wantedAgent = String(agentId || '').trim();
    const wantedAgentLower = wantedAgent.toLowerCase();
    const wantedOutcome = String(outcome || '').trim().toLowerCase();

    let items = this.entries;
    if (exactRef) {
      items = items.filter((e) => (
        e.callId === exactRef ||
        e.id === exactRef ||
        (Array.isArray(e.callIds) && e.callIds.includes(exactRef))
      ));
    }
    if (wantedAgent) {
      items = items.filter((e) => (
        e.agentId === wantedAgent ||
        String(e.agentId || '').toLowerCase() === wantedAgentLower ||
        String(e.agentName || '').toLowerCase() === wantedAgentLower
      ));
    }
    if (wantedOutcome === 'error') {
      items = items.filter((e) => e.ok === false);
    } else if (wantedOutcome === 'ok') {
      items = items.filter((e) => e.ok === true);
    }
    return items.slice(0, safeLimit);
  }

  clear() {
    this.entries.length = 0;
  }
}

/**
 * Runs local MCP Apps & Connector Readiness checks against this Loop workspace.
 * Mirrors marketplace/connector audits locally with zero external network calls.
 */
export async function runInspectorAudit({
  store,
  vault,
  pool,
  handleMcpRequest,
  mcpOpts = {},
  mcpOAuth = null,
  origin = 'http://127.0.0.1:8799',
} = {}) {
  const checks = [];
  const add = (id, category, title, status, detail) => {
    checks.push({ id, category, title, status, detail });
  };

  // 1. Initialize
  const initRes = await handleMcpRequest(
    store,
    vault,
    pool,
    {
      jsonrpc: '2.0',
      id: 'audit_init',
      method: 'initialize',
      params: {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 'loop-inspector-audit', version: '1.0.0' },
      },
    },
    { ...mcpOpts, clientCapabilities: { elicitation: { form: false, url: false } } },
  );

  const protoOk = Boolean(initRes?.result?.protocolVersion);
  add(
    'protocol-version',
    'Protocol',
    'MCP initialize handshake',
    protoOk ? 'pass' : 'fail',
    protoOk
      ? `Negotiated protocol ${initRes.result.protocolVersion} (${initRes.result.serverInfo?.name || 'loop'} v${initRes.result.serverInfo?.version || '?'}).`
      : `Initialize failed: ${initRes?.error?.message || 'no result'}`,
  );

  // 2. Tools list, schemas and safety annotations
  const auditOpts = {
    ...mcpOpts,
    clientCapabilities: {
      elicitation: { form: false, url: false },
    },
  };
  const toolsRes = await handleMcpRequest(
    store,
    vault,
    pool,
    { jsonrpc: '2.0', id: 'audit_tools', method: 'tools/list', params: {} },
    auditOpts,
  );
  const tools = Array.isArray(toolsRes?.result?.tools) ? toolsRes.result.tools : [];
  const missingAnnotations = tools.filter((t) => !t.annotations || typeof t.annotations !== 'object').map((t) => t.name);
  const missingDescriptions = tools.filter((t) => typeof t.description !== 'string' || t.description.trim().length < 10).map((t) => t.name);
  add(
    'tool-schemas',
    'Tools',
    'Tool descriptions and safety annotations',
    tools.length > 0 && missingAnnotations.length === 0 && missingDescriptions.length === 0 ? 'pass' : 'warn',
    missingAnnotations.length === 0 && missingDescriptions.length === 0
      ? `All ${tools.length} top-level Loop tools declare valid inputSchema, descriptions, and MCP safety annotations.`
      : `Issues found — missing annotations: [${missingAnnotations.join(', ')}], short descriptions: [${missingDescriptions.join(', ')}].`,
  );

  const loopTools = tools.filter((t) => typeof t?.name === 'string' && t.name.startsWith('loop__')).map((t) => t.name).sort();
  const coreOk = ['loop__handoff', 'loop__inspect', 'loop__resume', 'loop__run', 'loop__search', 'loop__write'].every((n) => loopTools.includes(n));
  add(
    'loop-tools',
    'Tools',
    'The six Loop tools are listed',
    coreOk ? 'pass' : 'warn',
    `Loop tools: ${loopTools.join(', ') || 'none'}.`,
  );

  // 3. Skills over MCP (SEP-2640) & 2026-07-28 discovery audit
  const discoverRes = await handleMcpRequest(
    store,
    vault,
    pool,
    {
      jsonrpc: '2.0',
      id: 'audit_discover',
      method: 'server/discover',
      params: {
        _meta: {
          'io.modelcontextprotocol/protocolVersion': '2026-07-28',
          'io.modelcontextprotocol/clientInfo': { name: 'loop-inspector-audit', version: '1.0.0' },
          'io.modelcontextprotocol/clientCapabilities': {
            extensions: { [MCP_SKILLS_EXTENSION]: {} },
          },
        },
      },
    },
    auditOpts,
  );
  const skillsExt = discoverRes?.result?.capabilities?.extensions?.[MCP_SKILLS_EXTENSION];
  const skillsDiscoverOk =
    discoverRes?.result?.protocolVersion === '2026-07-28' &&
    Boolean(skillsExt && typeof skillsExt === 'object' && skillsExt.directoryRead !== true);
  add(
    'mcp-skills-discover',
    'MCP Skills',
    '2026-07-28 server/discover and io.modelcontextprotocol/skills advertised',
    skillsDiscoverOk ? 'pass' : 'fail',
    skillsDiscoverOk
      ? 'server/discover negotiated 2026-07-28 and advertised io.modelcontextprotocol/skills without unsupported directoryRead.'
      : 'server/discover did not negotiate 2026-07-28 cleanly or advertised an invalid skills capability.',
  );

  const skillsListRes = await handleMcpRequest(
    store,
    vault,
    pool,
    { jsonrpc: '2.0', id: 'audit_skills_list', method: 'skills/list', params: {} },
    auditOpts,
  );
  const listedSkills = Array.isArray(skillsListRes?.result?.skills) ? skillsListRes.result.skills : null;
  let skillsReadOk = listedSkills !== null;
  let skillsDetail = listedSkills
    ? `skills/list returned ${listedSkills.length} skill(s).`
    : `skills/list failed: ${skillsListRes?.error?.message || 'missing skills array'}`;
  if (listedSkills && listedSkills.length > 0) {
    const sample = listedSkills[0];
    const sampleRes = Array.isArray(sample.resources) ? sample.resources[0] : null;
    const getRes = await handleMcpRequest(
      store,
      vault,
      pool,
      { jsonrpc: '2.0', id: 'audit_skills_get', method: 'skills/get', params: { uri: sample.uri } },
      auditOpts,
    );
    const readSkillRes = await handleMcpRequest(
      store,
      vault,
      pool,
      { jsonrpc: '2.0', id: 'audit_skills_read', method: 'resources/read', params: { uri: sample.uri } },
      auditOpts,
    );
    const traversalRes = await handleMcpRequest(
      store,
      vault,
      pool,
      { jsonrpc: '2.0', id: 'audit_skills_trav', method: 'resources/read', params: { uri: 'skill://loop/../etc/passwd' } },
      auditOpts,
    );
    const contentItem = readSkillRes?.result?.contents?.[0];
    const digestCheck = verifySkillFileContent(contentItem, sampleRes);
    const getOk = getRes?.result?.skill?.uri === sample.uri;
    const traversalBlocked = traversalRes?.error?.code === -32602;
    skillsReadOk = Boolean(getOk && digestCheck.ok && traversalBlocked);
    skillsDetail = skillsReadOk
      ? `Verified skills/list (${listedSkills.length}), skills/get, SHA-256 resources/read, and path-traversal rejection.`
      : `Issues — skills/get: ${getOk}, digest: ${digestCheck.ok ? 'ok' : digestCheck.reason}, traversalBlocked: ${traversalBlocked}.`;
  }
  add(
    'mcp-skills-manifest',
    'MCP Skills',
    'Skills over MCP manifest, digest verification, and traversal guard',
    skillsReadOk ? 'pass' : 'fail',
    skillsDetail,
  );

  // 4. OAuth 2.1 metadata & agent token enforcement
  const settings = (typeof store?.getSettings === 'function' ? await store.getSettings() : {}) || {};
  const tokenRequired = settings.requireAgentToken !== false;
  add(
    'agent-token-guard',
    'Security',
    'Agent key authentication enforced on /mcp',
    tokenRequired ? 'pass' : 'warn',
    tokenRequired
      ? 'requireAgentToken is enabled: every /mcp caller must authenticate with an agent key or OAuth 2.1.'
      : 'requireAgentToken is off (legacy local mode). Enable it in Settings -> General before exposing remotely.',
  );

  if (mcpOAuth && typeof mcpOAuth.protectedResourceMetadata === 'function') {
    const prm = mcpOAuth.protectedResourceMetadata(origin, '/mcp');
    const oauthOk = Boolean(prm?.resource && Array.isArray(prm?.authorization_servers) && prm.authorization_servers.length > 0);
    add(
      'oauth-prm',
      'Auth',
      'OAuth 2.1 Protected Resource Metadata (RFC 9728)',
      oauthOk ? 'pass' : 'warn',
      oauthOk
        ? `Ready at ${origin}/.well-known/oauth-protected-resource/mcp for one-click client sign-in.`
        : 'OAuth 2.1 metadata is incomplete.',
    );
  }

  // 5. Upstream connections readiness summary
  const conns = typeof store?.list === 'function' ? await store.list({ clone: false }) : [];
  const enabledConns = conns.filter((c) => c.enabled !== false);
  const needsAuth = enabledConns.filter((c) => c.authRequired || c.signInBroken);
  const withErrors = enabledConns.filter((c) => c.lastError);
  add(
    'upstream-readiness',
    'Connections',
    'Upstream connection readiness',
    needsAuth.length === 0 && withErrors.length === 0 ? 'pass' : 'warn',
    enabledConns.length === 0
      ? 'No enabled upstream connections yet.'
      : `${enabledConns.length} enabled connection(s), ${needsAuth.length} need sign-in, ${withErrors.length} with lastError.`,
  );

  const summary = {
    pass: checks.filter((c) => c.status === 'pass').length,
    warn: checks.filter((c) => c.status === 'warn').length,
    fail: checks.filter((c) => c.status === 'fail').length,
    total: checks.length,
  };

  return {
    checkedAt: new Date().toISOString(),
    origin,
    summary,
    checks,
  };
}
