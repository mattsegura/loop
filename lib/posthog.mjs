// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Lightweight, zero-dependency PostHog analytics client for hosted Loop Cloud and Local Loop.
// Modeled on lib/otel.mjs: off until configured, strict property allowlist, bounded memory queue,
// batched POST /batch/ delivery, .unref() flush timer, and clean shutdown flush.
//
// Privacy rule (enforced in code, not just docs):
// - Never sends Vault values, key names, MCP arguments, MCP results, memory/skill/saved/file text,
//   raw search queries, raw err.message strings, cookies, tokens, IPs, emails, names, or profiles.
// - Every property must exist in POSTHOG_PROPERTIES with a matching type; unknown keys are dropped.
// - Distinct IDs are one-way SHA-256 hashes of workspaceId (or a per-install anonymous local ID)
//   so Google Limited Use and workspace URL secrecy remain intact across browser, API, MCP, and jobs.

import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const MAX_QUEUE = 2_048;
const MAX_BATCH = 100;
const FLUSH_MS = 5_000;
const ROLLUP_FLUSH_MS = 5 * 60 * 1000;
const EXPORT_TIMEOUT_MS = 10_000;
const MAX_TEXT = 128;
const MAX_DEDUPE_ENTRIES = 20_000;
const MAX_ROLLUP_BUCKETS = 2_000;
const EVENT_NAME_RE = /^[a-z0-9_$][a-z0-9_.:$-]{0,80}$/i;
const SAFE_CODE_RE = /^[A-Z0-9_]{2,48}$/;
const SAFE_SLUG_RE = /^[a-z0-9][a-z0-9_.:/-]{0,63}$/i;

// Fixed allowlist of event and group properties -> expected primitive type.
// Any key not listed here is dropped before it enters the queue.
export const POSTHOG_PROPERTIES = Object.freeze({
  // Deployment & runtime context
  loop_version: 'string',
  loop_release: 'string',
  service_role: 'string',
  fly_region: 'string',
  node_version: 'string',
  uptime_sec: 'number',
  channel: 'string',
  surface: 'string',
  pathname_group: 'string',
  method: 'string',
  status: 'string',
  http_status: 'number',
  ok: 'boolean',
  error_code: 'string',
  error_name: 'string',
  reason: 'string',
  source: 'string',
  action: 'string',
  trigger: 'string',
  phase: 'string',
  mode: 'string',
  actor: 'string',
  actor_role: 'string',
  initiator: 'string',
  duration_ms: 'number',
  latency_ms: 'number',
  max_latency_ms: 'number',

  // Workspace / group / billing / plan
  hosted: 'boolean',
  workspace_kind: 'string',
  workspace_scoped: 'boolean',
  from_device: 'boolean',
  is_team: 'boolean',
  invited: 'boolean',
  plan_id: 'string',
  prev_plan_id: 'string',
  plan_choice: 'string',
  billing_status: 'string',
  prev_status: 'string',
  seats: 'number',
  extra_devices: 'number',
  delta: 'number',
  max_devices: 'number',
  device_count: 'number',
  paired_device_count: 'number',
  current_paired_devices: 'number',
  trial: 'boolean',
  trial_days: 'number',
  cancel_at_period_end: 'boolean',
  new_subscription: 'boolean',
  return_to: 'string',
  team_size: 'string',
  has_company: 'boolean',
  has_note: 'boolean',
  owner_name_set: 'boolean',
  paused: 'boolean',
  look: 'string',
  step: 'string',
  enabled: 'boolean',

  // Auth, OAuth, Device flow, Handoff, Invites, Sharing, Teams, People
  transport: 'string',
  grant_type: 'string',
  auth_method: 'string',
  auth_type: 'string',
  is_cimd: 'boolean',
  client_origin: 'string',
  client_family: 'string',
  oauth_error: 'string',
  token_kind: 'string',
  grace_hit: 'boolean',
  redirect_uri_count: 'number',
  agent_count: 'number',
  selected_agent_count: 'number',
  paired_device: 'boolean',
  has_custom_access: 'boolean',
  has_tool_grants: 'boolean',
  existing_agent_link: 'boolean',
  valid: 'boolean',
  expired: 'boolean',
  used: 'boolean',
  changed: 'boolean',
  changed_slug: 'boolean',
  changed_name: 'boolean',
  has_remaining_quota: 'boolean',
  already_claimed: 'boolean',
  is_self: 'boolean',
  sms_link_issued: 'boolean',
  share_kind: 'string',
  access_mode: 'string',
  has_expiry: 'boolean',
  auto_added_team: 'boolean',
  role: 'string',
  already_member: 'boolean',
  item_count: 'number',
  connection_count: 'number',
  skill_count: 'number',
  one_click: 'boolean',
  from_article: 'boolean',
  slug: 'string',
  kind: 'string',
  interest: 'string',
  format: 'string',
  unlocked: 'boolean',
  has_skill: 'boolean',
  connected: 'boolean',
  installed: 'boolean',
  asset: 'string',
  immutable: 'boolean',
  bytes: 'number',
  ua_family: 'string',

  // Loop Connect, SMS Agent, Fleets
  relinked: 'boolean',
  platform: 'string',
  has_ed25519_key: 'boolean',
  has_pending_setup: 'boolean',
  transport_mode: 'string',
  require_private_tunnel: 'boolean',
  fell_back_to_relay: 'boolean',
  same_device: 'boolean',
  error_kind: 'string',
  dry_run: 'boolean',
  already_in_cloud: 'boolean',
  needs_loop_app: 'boolean',
  sha256_verified: 'boolean',
  imported_count: 'number',
  skipped_count: 'number',
  collision_count: 'number',
  operation: 'string',
  brain_mode: 'string',
  provider: 'string',
  model: 'string',
  effort: 'string',
  prompt_version: 'string',
  provided_phone: 'boolean',
  remote_revoked: 'boolean',
  approval_mode: 'string',
  trust_level: 'string',
  epoch: 'number',

  // MCP, Connections, Approvals, Policies, Agents, Tasks
  agent_kind: 'string',
  creation_source: 'string',
  harness_id: 'string',
  protocol_version: 'string',
  tool_mode: 'string',
  tool_kind: 'string',
  tool_name: 'string',
  upstream_tool: 'string',
  connection_id: 'string',
  is_builtin: 'boolean',
  is_catalog: 'boolean',
  catalog_id: 'string',
  hub_provider: 'string',
  url_visibility: 'string',
  tool_count: 'number',
  omitted_operations: 'number',
  from_spec_text: 'boolean',
  block_reason: 'string',
  pause_reason: 'string',
  outcome: 'string',
  ready_count: 'number',
  setup_count: 'number',
  catalog_count: 'number',
  entity_type: 'string',
  is_batch: 'boolean',
  approval_kind: 'string',
  decision: 'string',
  always_allow_scope: 'string',
  owner_confirmed: 'boolean',
  ephemeral: 'boolean',
  from_template: 'boolean',
  has_parent: 'boolean',
  hop_count: 'number',
  has_assignee: 'boolean',
  notify_on_complete: 'boolean',
  deduplicated: 'boolean',
  took_over_lease: 'boolean',
  state: 'string',
  failures: 'number',
  was_asking: 'boolean',

  // Library, Memory, Skills, Vault, Saved, Files, Schedules, Chat, Apps
  from_kind: 'string',
  to_kind: 'string',
  relation: 'string',
  link_count: 'number',
  item_kind: 'string',
  has_section: 'boolean',
  stale_source_count: 'number',
  layer_count: 'number',
  returned_count: 'number',
  total_count: 'number',
  is_project_scoped: 'boolean',
  source_count: 'number',
  saved_count: 'number',
  offer_kind: 'string',
  category: 'string',
  scope: 'string',
  pinned: 'boolean',
  memory_mode: 'string',
  import_source_kind: 'string',
  tidy_action: 'string',
  namespace: 'string',
  is_bundled: 'boolean',
  file_count: 'number',
  size_bytes: 'number',
  integrity_ok: 'boolean',
  source_agent_kind: 'string',
  stub_count: 'number',
  auto_enabled: 'boolean',
  has_allowed_sinks: 'boolean',
  sink_count: 'number',
  is_capture_key: 'boolean',
  has_destination: 'boolean',
  is_guest: 'boolean',
  own_agent: 'boolean',
  refusal_code: 'string',
  created: 'boolean',
  merged: 'boolean',
  needs_fetch: 'boolean',
  fetch_status: 'string',
  has_ui: 'boolean',
  storage_backend: 'string',
  upload_mode: 'string',
  download_mode: 'string',
  mime_category: 'string',
  schedule_kind: 'string',
  action_kind: 'string',
  manual: 'boolean',
  run_status: 'string',
  retry_count: 'number',
  turn_count: 'number',
  step_count: 'number',
  tool_error_count: 'number',
  approval_count: 'number',
  created_item_count: 'number',
  table_count: 'number',
  field_count: 'number',
  record_count: 'number',

  // Search, Recall & Background jobs
  search_type: 'string',
  has_query: 'boolean',
  query_len_bucket: 'string',
  query_token_count: 'number',
  search_mode: 'string',
  strategy: 'string',
  match_mode: 'string',
  reranked: 'boolean',
  fallback_gear: 'string',
  batch_size: 'number',
  zero_results: 'boolean',
  no_good_match: 'boolean',
  low_confidence: 'boolean',
  ambiguous: 'boolean',
  needs_warmup: 'boolean',
  top_score_bucket: 'string',
  outside_project: 'boolean',
  budget_truncated: 'boolean',
  learned: 'boolean',
  scorer: 'string',
  fact_count: 'number',
  selected_cap_count: 'number',
  overflow_count: 'number',
  zero_facts: 'boolean',
  proposal_count: 'number',
  applied_count: 'number',
  queued_count: 'number',
  verdict_source: 'string',
  timed_out: 'boolean',
  pairs_reviewed: 'number',
  sms_attempted: 'boolean',
  delivered_sms: 'boolean',
  event_type: 'string',
  attempt: 'number',
  failed_count: 'number',
  indexed_count: 'number',
  skipped_batches: 'number',
  expired_count: 'number',
  masked: 'boolean',
  hidden: 'boolean',
  left_count: 'number',
  cost_usd: 'number',

  // Rollup counters
  call_count: 'number',
  success_count: 'number',
  error_count: 'number',
  search_count: 'number',
  no_match_count: 'number',
  zero_result_count: 'number',
  hub_discovery_count: 'number',
  total_latency_ms: 'number',
});

// Built-in Loop tool names used to flag `is_builtin: true` vs third-party MCP tools.
const BUILTIN_LOOP_TOOLS = new Set([
  'loop__search',
  'loop__run',
  'loop__inspect',
  'loop__resume',
  'loop__write',
  'loop__handoff',
  'loop__save',
  'loop_host__import',
]);

function cleanText(value, max = MAX_TEXT) {
  return String(value).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max);
}

function deriveAssetsHost(hostOrigin) {
  try {
    const u = new URL(hostOrigin);
    if (u.hostname === 'us.i.posthog.com' || u.hostname === 'app.posthog.com') return 'https://us-assets.i.posthog.com';
    if (u.hostname === 'eu.i.posthog.com' || u.hostname === 'eu.posthog.com') return 'https://eu-assets.i.posthog.com';
    return u.origin;
  } catch {
    return '';
  }
}

function parseHttpOrigin(raw, label) {
  const trimmed = String(raw || '').trim().replace(/\/+$/, '');
  if (!trimmed) return { origin: '', error: '' };
  let url;
  try { url = new URL(trimmed); } catch { return { origin: '', error: `${label} is not a valid URL.` }; }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    return { origin: '', error: `${label} must use http or https.` };
  }
  if (url.username || url.password) {
    return { origin: '', error: `${label} must not embed credentials.` };
  }
  return { origin: url.origin, error: '' };
}

// True inside a test run. The run is a property of this process, not of the env that a caller passes in (a test
// can hand startServer a posthogEnv with real-looking keys): process.env counts as well as `env`. A test file
// that node --test runs in its own process has NODE_TEST_CONTEXT but no --test in its execArgv.
export function isTestRuntime(env = process.env) {
  return Boolean(
    env?.NODE_TEST_CONTEXT ||
    process.env.NODE_TEST_CONTEXT ||
    String(env?.NODE_ENV || '').trim() === 'test' ||
    process.execArgv.includes('--test'),
  );
}

/**
 * Reads PostHog configuration from environment variables. Never throws.
 * Works for both hosted Loop Cloud and Local Loop whenever LOOP_POSTHOG_KEY and LOOP_POSTHOG_HOST
 * are set; stays off during test runs unless allowInTests is true, and respects LOOP_POSTHOG_DISABLED
 * and DO_NOT_TRACK=1.
 */
export function posthogConfigFromEnv(env = process.env, { hosted = false, allowInTests = false } = {}) {
  const off = {
    enabled: false,
    hosted: Boolean(hosted),
    apiKey: '',
    host: '',
    assetsHost: '',
    idSalt: '',
    browserEnabled: false,
  };
  const disabledRaw = String(env?.LOOP_POSTHOG_DISABLED || '').trim().toLowerCase();
  if (disabledRaw === 'true' || disabledRaw === '1') return off;
  if (String(env?.DO_NOT_TRACK || '').trim() === '1') return off;
  if (!allowInTests && isTestRuntime(env)) return off;

  const apiKey = String(
    env?.LOOP_POSTHOG_KEY ||
    env?.POSTHOG_PROJECT_API_KEY ||
    env?.POSTHOG_API_KEY ||
    env?.POSTHOG_KEY ||
    '',
  ).trim();
  const rawHost = String(env?.LOOP_POSTHOG_HOST || env?.POSTHOG_HOST || '').trim();
  if (!apiKey || !rawHost) return off;

  const parsedHost = parseHttpOrigin(rawHost, 'LOOP_POSTHOG_HOST');
  if (!parsedHost.origin) return { ...off, error: parsedHost.error };

  const rawAssets = String(env?.LOOP_POSTHOG_ASSETS_HOST || env?.POSTHOG_ASSETS_HOST || '').trim();
  let assetsHost = deriveAssetsHost(parsedHost.origin);
  if (rawAssets) {
    const parsedAssets = parseHttpOrigin(rawAssets, 'LOOP_POSTHOG_ASSETS_HOST');
    if (!parsedAssets.origin) return { ...off, error: parsedAssets.error };
    assetsHost = parsedAssets.origin;
  }

  return {
    enabled: true,
    hosted: Boolean(hosted),
    apiKey,
    host: parsedHost.origin,
    assetsHost,
    idSalt: String(env?.LOOP_POSTHOG_ID_SALT || '').trim(),
    browserEnabled: String(env?.LOOP_POSTHOG_BROWSER_DISABLED || '').trim().toLowerCase() !== 'true',
  };
}

/**
 * Reads or creates an anonymous random per-install key in `<dataDir>/analytics-id` for Local Loop.
 * Never embeds hostnames, usernames, or machine identifiers. Falls back to `'local'` on FS errors.
 */
export function loadOrCreateLocalAnalyticsKey(dataDir) {
  if (typeof dataDir !== 'string' || !dataDir.trim()) return 'local';
  const filePath = path.join(dataDir, 'analytics-id');
  try {
    const existing = readFileSync(filePath, 'utf8').trim();
    if (/^[0-9a-f]{64}$/.test(existing)) return existing;
  } catch {
    // Missing file; create one below.
  }
  const fresh = randomBytes(32).toString('hex');
  try {
    mkdirSync(dataDir, { recursive: true });
    writeFileSync(filePath, `${fresh}\n`, { mode: 0o600, flag: 'wx' });
    return fresh;
  } catch (err) {
    if (err?.code === 'EEXIST') {
      try {
        const existing = readFileSync(filePath, 'utf8').trim();
        if (/^[0-9a-f]{64}$/.test(existing)) return existing;
      } catch { /* fall through */ }
    }
    return 'local';
  }
}

/**
 * One-way, deterministic analytics ID derived from workspaceId.
 * Never reveals Clerk userId, Google profile, email, or raw /w/<id>/mcp workspace URLs.
 */
export function deriveAnalyticsId(workspaceKey, salt = '') {
  const raw = typeof workspaceKey === 'string' ? workspaceKey.trim() : '';
  if (!raw || raw === 'local') return 'ws_local';
  const digest = createHash('sha256')
    .update(`loop-posthog-v1:${salt}:${raw}`)
    .digest('hex')
    .slice(0, 32);
  return `ws_${digest}`;
}

export function deriveGroupId(groupType, rawId, salt = '') {
  const kind = groupType === 'team' ? 'team' : 'workspace';
  const raw = typeof rawId === 'string' ? rawId.trim() : '';
  if (!raw || raw === 'local') return `${kind}_local`;
  const digest = createHash('sha256')
    .update(`loop-posthog-group-v1:${kind}:${salt}:${raw}`)
    .digest('hex')
    .slice(0, 32);
  return `${kind}_${digest}`;
}

/** Maps a raw HTTP pathname into a safe coarse route group; returns '' for Vault and static routes. */
export function classifyRouteGroup(pathname) {
  const p = String(pathname || '').split('?')[0];
  if (!p) return '';
  // Never emit diagnostics for Vault or Vault intake endpoints.
  if (
    p === '/api/vault' ||
    p.startsWith('/api/vault/') ||
    p.startsWith('/vault/intake')
  ) {
    return '';
  }
  if (p === '/mcp' || /^\/w\/[0-9a-f]{64}\/mcp$/.test(p)) return '/mcp';
  if (p === '/sse' || p === '/messages' || /^\/w\/[0-9a-f]{64}\/(?:sse|messages)$/.test(p)) return '/mcp-sse';
  if (p.startsWith('/oauth/') || p.startsWith('/.well-known/')) return '/oauth';
  if (p.startsWith('/api/')) {
    const seg = p.slice('/api/'.length).split('/')[0] || '';
    if (!seg) return '/api';
    if (/^[a-z0-9_-]{1,32}$/i.test(seg)) return `/api/${seg.toLowerCase()}`;
    return '/api/other';
  }
  if (p.startsWith('/p/') || p.startsWith('/invite')) return '/invite';
  return '';
}

/** Classifies a connection sync error string into a safe enum without emitting raw error text. */
export function classifySyncError(rawMessage) {
  const s = String(rawMessage || '').toLowerCase();
  if (!s) return 'SYNC_FAILED';
  if (s.includes('401') || s.includes('403') || s.includes('unauth') || s.includes('sign in') || s.includes('token') || s.includes('oauth')) return 'AUTH_REQUIRED';
  if (s.includes('timeout') || s.includes('timed out') || s.includes('abort')) return 'TIMEOUT';
  if (s.includes('429') || s.includes('rate limit')) return 'RATE_LIMITED';
  if (s.includes('enotfound') || s.includes('econnrefused') || s.includes('econnreset') || s.includes('fetch failed') || s.includes('network')) return 'NETWORK_ERROR';
  if (s.includes('cert') || s.includes('tls') || s.includes('ssl')) return 'TLS_ERROR';
  if (s.includes('enoent') || s.includes('spawn') || s.includes('exited')) return 'STDIO_SPAWN_FAILED';
  if (/\b5\d\d\b/.test(s)) return 'HTTP_5XX';
  if (/\b4\d\d\b/.test(s)) return 'HTTP_4XX';
  return 'SYNC_FAILED';
}

/** Maps any Error or code value to a bounded UPPER_SNAKE error enum. Never reads err.message. */
export function classifyErrorCode(err, fallback = 'UNKNOWN_ERROR') {
  if (!err) return fallback;
  const rawCode = typeof err === 'string' ? err : err?.code;
  if (typeof rawCode === 'string') {
    const normalized = rawCode.trim().toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '');
    if (SAFE_CODE_RE.test(normalized)) return normalized;
  }
  const name = typeof err === 'object' ? String(err?.name || '') : '';
  if (name === 'TimeoutError' || name === 'AbortError') return 'TIMEOUT';
  const status = typeof err === 'object' ? Number(err?.status ?? err?.statusCode) : NaN;
  if (Number.isInteger(status) && status >= 400 && status <= 599) return `HTTP_${status}`;
  return fallback;
}

export function bucketLength(len) {
  const n = Number(len);
  if (!Number.isFinite(n) || n <= 0) return '0';
  if (n <= 15) return '1-15';
  if (n <= 50) return '16-50';
  if (n <= 200) return '51-200';
  return '201+';
}

export function bucketScore(score) {
  const n = Number(score);
  if (!Number.isFinite(n) || n <= 0) return 'none';
  if (n < 0.35) return 'low';
  if (n < 0.7) return 'mid';
  return 'high';
}

export function coarseUserAgent(rawUa) {
  const ua = String(rawUa || '').toLowerCase();
  if (!ua) return 'none';
  if (ua.includes('loop-cli') || ua.includes('loop/')) return 'loop_cli';
  if (ua.includes('curl/')) return 'curl';
  if (ua.includes('wget/')) return 'wget';
  if (ua.includes('node') || ua.includes('undici')) return 'node';
  if (ua.includes('mozilla/') || ua.includes('safari/') || ua.includes('chrome/') || ua.includes('firefox/')) return 'browser';
  return 'other';
}

export function mimeCategory(mime) {
  const m = String(mime || '').toLowerCase().split(';')[0].trim();
  if (!m) return 'binary';
  if (m.startsWith('image/')) return 'image';
  if (m === 'application/pdf') return 'pdf';
  if (m.startsWith('text/') || m === 'application/xml') return 'text';
  if (m === 'application/json') return 'json';
  if (m.startsWith('audio/')) return 'audio';
  if (m.startsWith('video/')) return 'video';
  if (m.includes('zip') || m.includes('gzip') || m.includes('tar')) return 'archive';
  return 'binary';
}

export function clientFamily(rawName) {
  const s = String(rawName || '').toLowerCase();
  if (!s) return 'other';
  if (s.includes('claude')) return 'claude_code';
  if (s.includes('codex')) return 'codex';
  if (s.includes('cursor')) return 'cursor';
  if (s.includes('chatgpt') || s.includes('openai')) return 'chatgpt';
  if (s.includes('windsurf')) return 'windsurf';
  if (s.includes('cline')) return 'cline';
  if (s.includes('grok')) return 'grok';
  if (s.includes('antigravity') || s.includes('gemini')) return 'gemini';
  if (s.includes('loop_web') || s.includes('dashboard')) return 'loop_web';
  if (s.includes('sms') || s.includes('imessage') || s.includes('loop_text')) return 'loop_sms';
  if (s.includes('loop_cli') || s.includes('cli')) return 'loop_cli';
  return 'other';
}

const SAFE_TOOL_IDENT_RE = /^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$/;
const UNSAFE_TOOL_VALUE_RE = /:\/\/|@|\bBearer\b|\bloop_(?:rt|rc|enr)_/i;

export function safeBuiltinToolName(name) {
  const clean = typeof name === 'string' ? name.trim() : '';
  return BUILTIN_LOOP_TOOLS.has(clean) ? clean : '';
}

export function sanitizeToolName(name) {
  const clean = cleanText(typeof name === 'string' ? name : '', 128);
  if (!clean || !SAFE_TOOL_IDENT_RE.test(clean) || UNSAFE_TOOL_VALUE_RE.test(clean)) return '';
  return clean;
}

export function sanitizeProperties(rawProps = {}) {
  const out = {};
  if (!rawProps || typeof rawProps !== 'object' || Array.isArray(rawProps)) return out;
  for (const [key, value] of Object.entries(rawProps)) {
    const type = POSTHOG_PROPERTIES[key];
    if (!type || value === undefined || value === null) continue;
    if (type === 'string' && typeof value === 'string') {
      const text = cleanText(value);
      if (!text) continue;
      if (key === 'tool_name' || key === 'upstream_tool' || key === 'connection_id') {
        const safeIdent = sanitizeToolName(text);
        if (!safeIdent) continue;
        out[key] = safeIdent;
        continue;
      }
      if (key === 'slug' && !SAFE_SLUG_RE.test(text)) continue;
      out[key] = text;
    } else if (type === 'boolean' && typeof value === 'boolean') {
      out[key] = value;
    } else if (type === 'number' && typeof value === 'number' && Number.isFinite(value)) {
      out[key] = Math.round(value * 1000) / 1000;
    }
  }
  return out;
}

function utcDayOf(ms) {
  return new Date(ms).toISOString().slice(0, 10);
}

export class PosthogClient {
  constructor(
    config = {},
    {
      fetchImpl = globalThis.fetch,
      now = () => Date.now(),
      version = '',
      release = '',
      serviceRole = '',
      flyRegion = '',
      flushMs = FLUSH_MS,
      rollupFlushMs = ROLLUP_FLUSH_MS,
      onError = null,
    } = {},
  ) {
    this.enabled = config.enabled === true && Boolean(config.apiKey) && Boolean(config.host);
    this.hosted = config.hosted === true;
    this.apiKey = this.enabled ? config.apiKey : '';
    this.host = this.enabled ? config.host : '';
    this.assetsHost = this.enabled ? (config.assetsHost || config.host) : '';
    this.idSalt = this.enabled ? String(config.idSalt || '') : '';
    this.browserEnabled = this.enabled && config.browserEnabled !== false;
    this.batchEndpoint = this.enabled ? `${this.host}/batch/` : '';

    this.version = cleanText(version || '', 64);
    this.release = cleanText(release || '', 64);
    this.serviceRole = cleanText(serviceRole || '', 64);
    this.flyRegion = cleanText(flyRegion || '', 32);

    this._fetch = fetchImpl;
    this._now = now;
    this._flushMs = flushMs;
    this._rollupFlushMs = rollupFlushMs;
    this._onError = onError;

    this._queue = [];
    this._timer = null;
    this._rollupTimer = null;
    this._inFlight = new Set();
    this._dedupe = new Map();
    this._throttles = new Map();
    this._rollups = new Map();
    this._closed = false;

    this.stats = { queued: 0, exported: 0, dropped: 0, failedBatches: 0 };
  }

  /** Opaque, deterministic non-PII analytics ID for a workspace. */
  analyticsId(workspaceKey) {
    return deriveAnalyticsId(workspaceKey, this.idSalt);
  }

  /** Serialized browser bootstrap metadata injected into HTML <meta name="loop-posthog">. */
  browserMetaContent() {
    if (!this.enabled || !this.browserEnabled) return '';
    return JSON.stringify({ key: this.apiKey, host: '/ph' });
  }

  /** Enqueues one sanitized event. Never throws; no-op when disabled or closed. */
  capture(
    event,
    {
      distinctId = '',
      workspaceId = '',
      teamId = '',
      anonymousId = '',
      props = {},
      processPersonProfile = undefined,
    } = {},
  ) {
    if (!this.enabled || this._closed) return false;
    if (typeof event !== 'string' || !EVENT_NAME_RE.test(event)) return false;

    let resolvedDistinct = typeof distinctId === 'string' && distinctId.trim() ? cleanText(distinctId, 96) : '';
    let isAnonymous = false;
    if (!resolvedDistinct && workspaceId) {
      resolvedDistinct = this.analyticsId(workspaceId);
    }
    if (!resolvedDistinct) {
      resolvedDistinct = anonymousId ? cleanText(anonymousId, 96) : `anon_${randomUUID().replace(/-/g, '').slice(0, 24)}`;
      isAnonymous = true;
    }

    const cleanProps = sanitizeProperties(props);
    if (cleanProps.hosted === undefined) cleanProps.hosted = this.hosted;
    if (this.version && !cleanProps.loop_version) cleanProps.loop_version = this.version;
    if (this.release && !cleanProps.loop_release) cleanProps.loop_release = this.release;
    if (this.serviceRole && !cleanProps.service_role) cleanProps.service_role = this.serviceRole;
    if (this.flyRegion && !cleanProps.fly_region) cleanProps.fly_region = this.flyRegion;

    const groups = {};
    if (workspaceId && workspaceId !== 'local') {
      groups.workspace = deriveGroupId('workspace', workspaceId, this.idSalt);
    }
    if (teamId) {
      groups.team = deriveGroupId('team', teamId, this.idSalt);
    }
    if (Object.keys(groups).length > 0) cleanProps.$groups = groups;

    if (processPersonProfile === false || (processPersonProfile === undefined && isAnonymous)) {
      cleanProps.$process_person_profile = false;
    }
    // Always suppress server IP GeoIP so internal Fly/container IPs do not pollute locations.
    cleanProps.$ip = null;

    this._enqueue({
      event,
      distinct_id: resolvedDistinct,
      properties: cleanProps,
      timestamp: new Date(this._now()).toISOString(),
    });
    return true;
  }

  /** Emits at most once per UTC day for `dedupeKey` (e.g. daily active agent). */
  captureOncePerDay(dedupeKey, event, opts = {}) {
    if (!this.enabled || this._closed || !dedupeKey) return false;
    const today = utcDayOf(this._now());
    const fullKey = `${dedupeKey}:${today}`;
    if (this._dedupe.has(fullKey)) return false;
    if (this._dedupe.size >= MAX_DEDUPE_ENTRIES) {
      const oldest = this._dedupe.keys().next().value;
      if (oldest !== undefined) this._dedupe.delete(oldest);
    }
    this._dedupe.set(fullKey, true);
    return this.capture(event, opts);
  }

  /** Emits at most once per `windowMs` for `throttleKey` (e.g. repeated paywall blocks). */
  captureThrottled(throttleKey, windowMs, event, opts = {}) {
    if (!this.enabled || this._closed || !throttleKey) return false;
    const nowMs = this._now();
    const until = this._throttles.get(throttleKey) || 0;
    if (until > nowMs) return false;
    if (this._throttles.size >= MAX_DEDUPE_ENTRIES) {
      for (const [k, exp] of this._throttles) {
        if (exp <= nowMs) this._throttles.delete(k);
        if (this._throttles.size < MAX_DEDUPE_ENTRIES) break;
      }
      if (this._throttles.size >= MAX_DEDUPE_ENTRIES) {
        const oldest = this._throttles.keys().next().value;
        if (oldest !== undefined) this._throttles.delete(oldest);
      }
    }
    this._throttles.set(throttleKey, nowMs + Math.max(1000, Number(windowMs) || 60_000));
    return this.capture(event, opts);
  }

  /** Aggregates high-frequency counters into periodic rollup events (flushed every 5 min and on shutdown). */
  recordRollup(bucketKey, event, { workspaceId = '', distinctId = '', props = {} } = {}, deltas = {}) {
    if (!this.enabled || this._closed || !bucketKey || !EVENT_NAME_RE.test(event)) return;
    let bucket = this._rollups.get(bucketKey);
    if (!bucket) {
      if (this._rollups.size >= MAX_ROLLUP_BUCKETS) {
        this._drainRollups();
      }
      bucket = {
        event,
        workspaceId,
        distinctId,
        props: sanitizeProperties(props),
        counters: {},
      };
      this._rollups.set(bucketKey, bucket);
    }
    for (const [k, delta] of Object.entries(deltas || {})) {
      if (POSTHOG_PROPERTIES[k] !== 'number') continue;
      const n = Number(delta);
      if (!Number.isFinite(n)) continue;
      if (k.startsWith('max_')) {
        bucket.counters[k] = bucket.counters[k] === undefined ? n : Math.max(bucket.counters[k], n);
      } else {
        bucket.counters[k] = (bucket.counters[k] || 0) + n;
      }
    }
    if (!this._rollupTimer && this._rollupFlushMs > 0) {
      this._rollupTimer = setTimeout(() => {
        this._rollupTimer = null;
        this._drainRollups();
      }, this._rollupFlushMs);
      this._rollupTimer.unref?.();
    }
  }

  /** Updates safe workspace or team group metadata in PostHog. */
  groupIdentify(groupType, rawGroupId, props = {}, { distinctId = '', workspaceId = '' } = {}) {
    if (!this.enabled || this._closed) return false;
    if (groupType !== 'workspace' && groupType !== 'team') return false;
    if (!rawGroupId || rawGroupId === 'local') return false;
    const groupKey = deriveGroupId(groupType, rawGroupId, this.idSalt);
    const groupSet = sanitizeProperties(props);
    if (Object.keys(groupSet).length === 0) return false;
    const resolvedDistinct = distinctId
      ? cleanText(distinctId, 96)
      : workspaceId
        ? this.analyticsId(workspaceId)
        : this.analyticsId(rawGroupId);

    this._enqueue({
      event: '$groupidentify',
      distinct_id: resolvedDistinct,
      properties: {
        $group_type: groupType,
        $group_key: groupKey,
        $group_set: groupSet,
        $ip: null,
      },
      timestamp: new Date(this._now()).toISOString(),
    });
    return true;
  }

  _drainRollups() {
    if (this._rollupTimer) {
      clearTimeout(this._rollupTimer);
      this._rollupTimer = null;
    }
    if (this._rollups.size === 0) return;
    const entries = [...this._rollups.values()];
    this._rollups.clear();
    for (const item of entries) {
      this.capture(item.event, {
        workspaceId: item.workspaceId,
        distinctId: item.distinctId,
        props: { ...item.props, ...item.counters },
      });
    }
  }

  _enqueue(item) {
    if (this._closed) return;
    if (this._queue.length >= MAX_QUEUE) {
      this._queue.shift();
      this.stats.dropped += 1;
    }
    this._queue.push(item);
    this.stats.queued += 1;
    if (this._queue.length >= MAX_BATCH) {
      void this.flush();
    } else if (!this._timer) {
      this._timer = setTimeout(() => {
        this._timer = null;
        void this.flush();
      }, this._flushMs);
      this._timer.unref?.();
    }
  }

  /** Flushes pending rollups and queued events. Never throws. */
  async flush() {
    this._drainRollups();
    if (this._timer) {
      clearTimeout(this._timer);
      this._timer = null;
    }
    while (this._queue.length > 0) {
      const batch = this._queue.splice(0, MAX_BATCH);
      const send = this._send(batch);
      this._inFlight.add(send);
      await send;
      this._inFlight.delete(send);
    }
    await Promise.all([...this._inFlight]);
  }

  async _send(batch) {
    try {
      const res = await this._fetch(this.batchEndpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ api_key: this.apiKey, batch }),
        redirect: 'error',
        signal: AbortSignal.timeout(EXPORT_TIMEOUT_MS),
      });
      await res.arrayBuffer?.().catch(() => {});
      if (res.ok) {
        this.stats.exported += batch.length;
      } else {
        this.stats.failedBatches += 1;
        this.stats.dropped += batch.length;
        this._onError?.(`PostHog export failed: HTTP ${res.status}`);
      }
    } catch (err) {
      this.stats.failedBatches += 1;
      this.stats.dropped += batch.length;
      this._onError?.(`PostHog export failed: ${err?.name === 'TimeoutError' ? 'timeout' : 'network error'}`);
    }
  }

  /** Flushes remaining events and stops accepting new ones. */
  async shutdown() {
    if (this._closed) return;
    await this.flush();
    this._closed = true;
    this._dedupe.clear();
    this._throttles.clear();
    this._rollups.clear();
  }
}

export function createPosthogClientFromEnv(env = process.env, { hosted = false, allowInTests = false, ...extra } = {}) {
  return new PosthogClient(posthogConfigFromEnv(env, { hosted, allowInTests }), extra);
}
