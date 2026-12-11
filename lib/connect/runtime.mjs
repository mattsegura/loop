// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// LoopNode: The Minimal Layer 0 Add-On Host, Live Capability Registry, `0600` Unix Socket,
// and Zero-Token `mcp-stdio` Agent Bridge.
//
// Core provides ONLY 4 primitives (Pi-style "primitives, not features"):
//   1. `LoopNet` machine-to-machine E2E-encrypted stream pipe
//   2. Live Service & Capability Registry (instant cross-machine discovery)
//   3. Non-bypassable Hook Pipeline (grants, approvals, Vault injection, secret redaction)
//   4. Hot-reloadable Add-On Loader (`installAddon`, `reloadAddon`, `removeAddon`)
//
// Everything else (MCP, A2A, CLI commands) plugs in via built-in adapters.

import { createHash, randomBytes } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { existsSync, mkdirSync } from 'node:fs';
import { chmod, mkdir, readFile, rm, unlink } from 'node:fs/promises';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { defaultDataDir } from '../base/data-dir.mjs';
import { atomicWriteFile, createWriteQueue } from '../base/json-file-store.mjs';
import { ApprovalQueue } from '../policy/policies.mjs';
import { isInternalVaultKey } from '../policy/secret-refs.mjs';
import { closeWorkspaceDbsInDir } from '../storage/workspace-db.mjs';
import { Vault } from '../policy/vault.mjs';
import {
  BUILTIN_ADDONS_DIR,
  computeAddonDigest,
  installAddonFromSource,
  listBuiltinAddons,
  loadAddonManifest,
} from './addon-manifest.mjs';
import { mergeAddonConfig, removeExposedItem } from './expose.mjs';
import { REMOTE_ACCESS_MODES } from './grants.mjs';
import { CoreGateError, CorePipeline } from './hooks.mjs';
import { handleHttpOnStream } from './http-over-stream.mjs';
import { INTERNAL_CP_SERVICE, LoopNet, assertSafeControlPlaneUrl, encodeInviteTicket, inviteAddress } from './loop-net.mjs';
import { CONTROL_PLANE_STATE_FILE, startLoopControlPlane } from './relay-broker.mjs';
import {
  isTargetAllowedByScope,
  matchesCapabilityPattern,
  resolveFolderScope,
} from './scopes.mjs';
import {
  assignPeerHandles,
  formatCapabilitySignature,
  renderCompactMap,
  runLoopConnectMcpStdio,
  validateArgsAgainstSchema,
} from './mcp-surface.mjs';

const MAX_CALL_JOBS = 200;
const CALL_JOB_TTL_MS = 15 * 60 * 1000;

const HEALTH_PROBE_INTERVAL_MS = 30_000;
const HEALTH_PROBE_TIMEOUT_MS = 3_000;
const INTERNAL_RPC_SERVICE = '_loop.rpc';
const MAX_SOCKET_BODY_BYTES = 4 * 1024 * 1024;
const REMOTE_ACCESS_SET = new Set(REMOTE_ACCESS_MODES);

export function defaultCoreDir({ home = os.homedir(), env = process.env } = {}) {
  const custom = String(env.LOOP_CONNECT_DIR || env.LOOP_CORE_DIR || '').trim();
  if (custom) return path.resolve(custom);
  return path.join(home, '.loop', 'connect');
}

const MAX_UNIX_SOCKET_BYTES = 95;

function safeUnixSocketPath(preferredPath, seed) {
  if (process.platform === 'win32') return preferredPath;
  if (Buffer.byteLength(preferredPath, 'utf8') <= MAX_UNIX_SOCKET_BYTES) return preferredPath;
  const uid = typeof process.getuid === 'function' ? process.getuid() : 'u';
  const digest = createHash('sha256').update(String(seed), 'utf8').digest('hex').slice(0, 12);
  return `/tmp/lc-${uid}-${digest}.sock`;
}

export function corePaths(dir = defaultCoreDir()) {
  const root = path.resolve(dir);
  const preferredSock = process.platform === 'win32'
    ? `\\\\.\\pipe\\loop-connect-${createHash('sha256').update(root, 'utf8').digest('hex').slice(0, 16)}`
    : path.join(root, 'connect.sock');
  return {
    root,
    addonsDir: path.join(root, 'addons'),
    addonsStateFile: path.join(root, 'addons.json'),
    pinsStateFile: path.join(root, 'pins.json'),
    approvalRulesFile: path.join(root, 'approval-rules.json'),
    outputsDir: path.join(root, 'outputs'),
    addonDataDir: path.join(root, 'addon-data'),
    approvalsDir: path.join(root, 'approvals'),
    controlPlaneDir: path.join(root, 'control-plane'),
    vaultDir: path.join(root, 'vault'),
    socketPath: safeUnixSocketPath(preferredSock, root),
    pidFile: path.join(root, 'connect.pid'),
    logFile: path.join(root, 'connect.log'),
  };
}

/**
 * Resolves the Vault directory used by `LoopNode`:
 *   1. Explicit `vaultDir` argument
 *   2. `LOOP_VAULT_DIR` environment variable
 *   3. Shared local Loop Hub Vault when running on the default core directory and Hub's `vault.json` exists
 *   4. Isolated `<dataDir>/vault` fallback (preserving test & custom `dataDir` isolation)
 */
export function resolveCoreVaultDir({
  dataDir,
  vaultDir = null,
  hubDataDir = defaultDataDir(),
  env = process.env,
} = {}) {
  const explicitVault = typeof vaultDir === 'string' ? vaultDir.trim() : '';
  if (explicitVault) return path.resolve(explicitVault);

  const envVault = typeof env?.LOOP_VAULT_DIR === 'string' ? env.LOOP_VAULT_DIR.trim() : '';
  if (envVault) return path.resolve(envVault);

  const defaultDir = path.resolve(defaultCoreDir({ env }));
  const resolvedDataDir = dataDir ? path.resolve(dataDir) : defaultDir;
  const resolvedHubDir = typeof hubDataDir === 'string' && hubDataDir.trim() ? path.resolve(hubDataDir) : '';
  if (resolvedDataDir === defaultDir && resolvedHubDir && existsSync(path.join(resolvedHubDir, 'vault.json'))) {
    return resolvedHubDir;
  }

  return corePaths(resolvedDataDir).vaultDir;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let len = 0;
    req.on('data', (chunk) => {
      len += chunk.length;
      if (len > MAX_SOCKET_BODY_BYTES) {
        req.destroy();
        reject(new Error('Request body too large.'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('Invalid JSON body.'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, data, status = 200) {
  const body = Buffer.from(JSON.stringify(data), 'utf8');
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(body.length),
  });
  res.end(body);
}

/**
 * Sends a local HTTP JSON request to the running `LoopNode` daemon over its `0600` Unix socket.
 */
export function coreSocketRequest(socketPath, method, reqPath, body = null, { timeoutMs = 30_000 } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body !== null && body !== undefined ? Buffer.from(JSON.stringify(body), 'utf8') : null;
    const req = http.request(
      {
        socketPath,
        path: reqPath,
        method,
        headers: payload
          ? { 'content-type': 'application/json', 'content-length': String(payload.length) }
          : {},
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let parsed;
          try {
            parsed = text ? JSON.parse(text) : {};
          } catch {
            parsed = { ok: false, error: text || `HTTP ${res.statusCode}` };
          }
          if (res.statusCode >= 400) {
            const err = new Error(parsed.error || `Core daemon returned HTTP ${res.statusCode}`);
            err.status = res.statusCode;
            err.code = parsed.code;
            err.data = parsed;
            reject(err);
          } else {
            resolve(parsed);
          }
        });
      },
    );
    req.on('timeout', () => {
      req.destroy(new Error('Timed out talking to Loop Connect socket.'));
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

/**
 * Layer 0 Core Daemon (`LoopNode`).
 */
export class LoopNode extends EventEmitter {
  constructor({
    dataDir = defaultCoreDir(),
    deviceName = os.hostname(),
    builtinAddonsDir = BUILTIN_ADDONS_DIR,
    enableDirectLan = true,
    directPort = 0,
    preferIroh = true,
    transportMode = 'auto',
    healthIntervalMs = HEALTH_PROBE_INTERVAL_MS,
    controlPlane = null, // Optional in-process LoopControlPlane when running `loop up`
    vaultDir = null,
    approvalWebhookUrl = process.env.LOOP_APPROVAL_WEBHOOK_URL || null,
  } = {}) {
    super();

    const rawWebhookUrl = typeof approvalWebhookUrl === 'string' ? approvalWebhookUrl.trim() : '';
    if (rawWebhookUrl) {
      const validatedWebhook = assertSafeControlPlaneUrl(rawWebhookUrl, { insecure: false });
      if (!/^https?:\/\//i.test(validatedWebhook)) {
        throw new Error(`Approval webhook URL must use https:// or loopback http://, got "${rawWebhookUrl}".`);
      }
      this._approvalWebhookUrl = validatedWebhook;
    } else {
      this._approvalWebhookUrl = null;
    }

    this.paths = corePaths(dataDir);
    this.dataDir = this.paths.root;
    this.deviceName = deviceName;
    this.transportMode = transportMode;
    this.builtinAddonsDir = builtinAddonsDir;
    this.controlPlane = controlPlane;
    this._controlPlaneError = null;
    this._controlPlanePromise = null;
    this._healthIntervalMs = healthIntervalMs;
    this._notifiedApprovalIds = new Set();

    this.vaultDir = resolveCoreVaultDir({ dataDir: this.dataDir, vaultDir });
    this.vault = new Vault(this.vaultDir);

    mkdirSync(this.paths.approvalsDir, { recursive: true, mode: 0o700 });
    this.approvals = new ApprovalQueue({
      dir: this.paths.approvalsDir,
      onChange: (event) => this._handleApprovalEvent(event),
    });
    for (const existing of this.approvals.listPending()) {
      if (existing?.id) this._notifiedApprovalIds.add(existing.id);
    }

    this.net = new LoopNet({
      dataDir: this.dataDir,
      deviceName,
      enableDirectLan,
      directPort,
      preferIroh,
      transportMode,
    });
    this.pipeline = null;

    this._writeQueue = createWriteQueue();
    this._installedRecords = {}; // addonId -> { id, source, sourceKind, installDir, sha256, remoteAccess, config, enabled }
    this._loadedAddons = new Map(); // addonId -> { manifest, cleanupFns, serviceIds, capabilityIds, loadedAt }
    this._services = new Map(); // serviceId -> ServiceEntry
    this._capabilities = new Map(); // capabilityId -> CapabilityEntry
    this._socketServer = null;
    this._healthTimer = null;
    this._reloadCounter = 0;
    this._calls = new Map(); // callId -> async call job record
    this._pins = []; // Array<{ target, toolName?, pinnedAt }>
    this._approvalRules = []; // Array<{ id, deviceId, capabilityPattern, expiresAt, createdAt }>
  }

  _handleApprovalEvent(event) {
    if (!this._approvalWebhookUrl) return;
    const pending = Array.isArray(event)
      ? event
      : event && typeof event === 'object'
        ? [event.approval || event]
        : [];
    const activeIds = new Set();
    for (const rec of pending) {
      if (!rec || typeof rec !== 'object' || !rec.id || rec.status !== 'pending') continue;
      activeIds.add(rec.id);
      if (this._notifiedApprovalIds.has(rec.id)) continue;
      this._notifiedApprovalIds.add(rec.id);
      this._postApprovalWebhook(rec);
    }
    if (Array.isArray(event)) {
      for (const id of [...this._notifiedApprovalIds]) {
        if (!activeIds.has(id)) this._notifiedApprovalIds.delete(id);
      }
    }
  }

  _postApprovalWebhook(rec) {
    if (!this._approvalWebhookUrl) return;
    const payload = {
      event: 'approval_required',
      approvalId: rec.id,
      deviceId: this.net?.deviceId || null,
      deviceName: this.deviceName,
      capabilityId: rec.detail?.capabilityId || rec.tool || rec.target || null,
      caller: rec.agentName || rec.detail?.remoteDeviceId || rec.agentId || null,
      command: `loop approve ${rec.id}`,
      expiresAt: rec.expiresAt || null,
    };
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5_000);
    timer.unref?.();
    Promise.resolve()
      .then(() =>
        fetch(this._approvalWebhookUrl, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(payload),
          signal: controller.signal,
        }),
      )
      .catch(() => {
        // Best-effort non-blocking webhook notification.
      })
      .finally(() => clearTimeout(timer));
  }

  async start({ listenSocket = true, connectRelay = true } = {}) {
    await mkdir(this.paths.root, { recursive: true, mode: 0o700 });
    await mkdir(this.paths.addonsDir, { recursive: true, mode: 0o700 });
    await mkdir(this.paths.addonDataDir, { recursive: true, mode: 0o700 });
    await mkdir(this.paths.approvalsDir, { recursive: true, mode: 0o700 });
    await mkdir(this.vaultDir, { recursive: true, mode: 0o700 });

    await this.net.init();
    this.pipeline = new CorePipeline({
      vault: this.vault,
      approvalQueue: this.approvals,
      deviceId: this.net.deviceId,
      deviceName: this.deviceName,
      instanceDir: this.dataDir === defaultCoreDir({ env: {} }) ? null : this.dataDir,
      getIssuerPublicKey: () => this.net.issuerPublicKey,
      getIssuerPublicKeys: () => this.net.issuerPublicKeys,
      hasApprovalRule: (req) => this._matchesApprovalRule(req),
    });

    // Expose internal Layer 0 RPC service (`_loop.rpc`) so any paired peer can invoke
    // capabilities exposed by add-ons on this machine through the exact same Layer 0 pipeline!
    this.net.expose(INTERNAL_RPC_SERVICE, (stream, peerCtx) => {
      handleHttpOnStream(stream, async (req, res) => {
        if (req.method === 'POST' && req.url === '/call') {
          const body = req.json();
          const cap = this._capabilities.get(body.capabilityId);
          if (!cap) {
            return res.json({ ok: false, error: `Capability "${body.capabilityId}" not found on this machine.` }, 404);
          }
          try {
            const output = await this.pipeline.executeCapability({
              capability: cap,
              args: body.arguments || {},
              remote: true,
              remoteDeviceId: peerCtx.remoteDeviceId,
              remotePublicKey: peerCtx.remotePublicKey,
              verifiedGrant: peerCtx.grant,
              approvalId: body.approvalId || null,
              buildContext: (gateCtx) => this._buildExecutionContext(cap.addonId, gateCtx),
            });
            return res.json({ ok: true, output });
          } catch (err) {
            return res.json(
              {
                ok: false,
                code: err.code || 'CALL_FAILED',
                error: err.message,
                ...(err.approvalId ? { approvalId: err.approvalId } : {}),
                ...(err.key ? { key: err.key } : {}),
                ...(err.ownerAction ? { ownerAction: err.ownerAction } : {}),
                ...(err.nextStep ? { nextStep: err.nextStep } : {}),
              },
              Number(err.status) || 403,
            );
          }
        }
        return res.json({ ok: false, error: 'Not found.' }, 404);
      });
    });

    // Load persisted add-ons from addons.json
    if (existsSync(this.paths.addonsStateFile)) {
      const saved = JSON.parse(await readFile(this.paths.addonsStateFile, 'utf8'));
      this._installedRecords = saved?.addons && typeof saved.addons === 'object' ? saved.addons : {};
    }

    // Load explicitly pinned MCP capabilities from pins.json
    if (existsSync(this.paths.pinsStateFile)) {
      try {
        const savedPins = JSON.parse(await readFile(this.paths.pinsStateFile, 'utf8'));
        this._pins = Array.isArray(savedPins?.pins) ? savedPins.pins : [];
      } catch {
        this._pins = [];
      }
    }

    // Load persisted scoped approval rules from approval-rules.json
    if (existsSync(this.paths.approvalRulesFile)) {
      try {
        const savedRules = JSON.parse(await readFile(this.paths.approvalRulesFile, 'utf8'));
        const now = Date.now();
        this._approvalRules = (Array.isArray(savedRules?.rules) ? savedRules.rules : []).filter(
          (r) => r && (!r.expiresAt || Date.parse(r.expiresAt) > now),
        );
      } catch {
        this._approvalRules = [];
      }
    }

    if (this.controlPlane) {
      this._exposeControlPlaneOverIroh();
    }

    for (const rec of Object.values(this._installedRecords)) {
      if (rec && rec.enabled !== false) {
        try {
          await this._loadAddonRecord(rec);
        } catch (err) {
          this.pipeline.recordActivity({
            outcome: 'error',
            code: 'ADDON_LOAD_FAILED',
            addonId: rec.id,
            error: String(err?.message || err),
          });
        }
      }
    }

    // Reconnect relay automatically if already paired (unless caller starts an in-process CP first).
    if (connectRelay && this.net.pairing) {
      await this.net.connectRelay().catch(() => {});
      await this._publishDirectory();
    }

    if (this._healthIntervalMs > 0) {
      this._healthTimer = setInterval(() => {
        this.runHealthChecks().catch(() => {});
      }, this._healthIntervalMs);
      this._healthTimer.unref?.();
    }

    if (listenSocket) {
      await this._startSocketServer();
    }

    return this;
  }

  async _persistAddons() {
    const payload = JSON.stringify({ v: 1, addons: this._installedRecords }, null, 2);
    await this._writeQueue(async () => {
      await atomicWriteFile(this.paths.addonsStateFile, `${payload}\n`, { mode: 0o600 });
    });
  }

  _buildExecutionContext(addonId, gateCtx) {
    return {
      addonId,
      deviceId: this.net.deviceId,
      caller: gateCtx.caller,
      remote: gateCtx.remote,
      remoteDeviceId: gateCtx.remoteDeviceId,
      grant: gateCtx.grant,
      dial: (targetDeviceId, serviceId, opts = {}) => this.net.dial(targetDeviceId, serviceId, opts),
      httpFetch: (targetDeviceId, serviceId, opts = {}) => this.net.httpFetch(targetDeviceId, serviceId, opts),
      vault: {
        has: async (key) => {
          if (isInternalVaultKey(key)) return false;
          return (await this.vault.getMeta(key)) !== null;
        },
        resolve: async (key) => {
          if (isInternalVaultKey(key)) {
            throw new CoreGateError(`Vault key "${key}" is reserved.`, 'RESERVED_SECRET', 403);
          }
          const val = await this.vault.get(key);
          if (val !== null) gateCtx.trackSecret(val);
          return val;
        },
      },
    };
  }

  /**
   * Builds the Pi-inspired `LoopExtensionAPI` passed into an add-on's default export.
   */
  _createExtensionApi(manifest, rec, runtimeState) {
    const addonId = manifest.id;
    const defaultRemoteAccess = REMOTE_ACCESS_SET.has(rec.remoteAccess) ? rec.remoteAccess : manifest.remoteAccess;
    const addonDataDir = path.join(this.paths.addonDataDir, addonId);

    return {
      addonId,
      deviceId: this.net.deviceId,
      config: { ...manifest.defaultConfig, ...(rec.config || {}) },
      dataDir: addonDataDir,

      log: (msg) => {
        process.stderr.write(`[loop-connect:${addonId}] ${msg}\n`);
      },

      /** Register a named network service (HTTP or raw Duplex stream) exposed over LoopNet. */
      registerService: (spec) => {
        const id = String(spec?.id || '').trim();
        if (!id || id.startsWith('_')) {
          throw new Error(`Add-on "${addonId}" cannot register invalid or reserved service id "${id}".`);
        }
        const protocol = String(spec.protocol || 'http').trim().toLowerCase();
        const remoteAccess = REMOTE_ACCESS_SET.has(spec.remoteAccess) ? spec.remoteAccess : defaultRemoteAccess;
        const entry = {
          id,
          addonId,
          protocol,
          description: String(spec.description || manifest.description || '').slice(0, 240),
          remoteAccess,
          healthCheck: typeof spec.healthCheck === 'function' ? spec.healthCheck : null,
          handleStream: typeof spec.handleStream === 'function' ? spec.handleStream : null,
          status: 'ready',
          lastHealthError: null,
        };
        this._services.set(id, entry);
        runtimeState.serviceIds.add(id);

        if (entry.handleStream) {
          this.net.expose(id, (stream, peerCtx) => {
            // Enforce Layer 0 remoteAccess gate before handing stream to add-on!
            try {
              this.pipeline.checkAccess({
                serviceId: id,
                capabilityId: '*',
                remoteAccess: entry.remoteAccess,
                remote: true,
                remoteDeviceId: peerCtx.remoteDeviceId,
                remotePublicKey: peerCtx.remotePublicKey,
                verifiedGrant: peerCtx.grant,
              });
            } catch (err) {
              stream.destroy(err);
              return;
            }
            if (protocol === 'http') {
              handleHttpOnStream(stream, (req, res) => entry.handleStream(req, res, peerCtx));
            } else {
              entry.handleStream(stream, peerCtx);
            }
          });
        }
      },

      /** Register a searchable, callable capability in Loop's compact discovery index. */
      registerCapability: (spec) => {
        const id = String(spec?.id || '').trim();
        if (!id || typeof spec.run !== 'function') {
          throw new Error(`Add-on "${addonId}" capability requires "id" and "run(args, ctx)".`);
        }
        const serviceId = String(spec.serviceId || addonId).trim();
        const remoteAccess = REMOTE_ACCESS_SET.has(spec.remoteAccess)
          ? spec.remoteAccess
          : this._services.get(serviceId)?.remoteAccess || defaultRemoteAccess;
        const entry = {
          id,
          addonId,
          serviceId,
          summary: String(spec.summary || '').slice(0, 240),
          description: String(spec.description || spec.summary || '').slice(0, 600),
          inputSchema: spec.inputSchema && typeof spec.inputSchema === 'object'
            ? spec.inputSchema
            : { type: 'object', properties: {}, additionalProperties: true },
          remoteAccess,
          run: spec.run,
        };
        this._capabilities.set(id, entry);
        runtimeState.capabilityIds.add(id);
      },

      /** Subscribe to core lifecycle & call hooks (`beforeCall`, `afterCall`, `peerChange`, `directoryChange`). */
      on: (event, fn) => {
        if (event === 'beforeCall' || event === 'afterCall') {
          const off = this.pipeline.registerHook(addonId, event, fn);
          runtimeState.cleanupFns.push(off);
          return off;
        }
        if (event === 'peerChange') {
          const off = this.net.onPeerChange(fn);
          runtimeState.cleanupFns.push(off);
          return off;
        }
        if (event === 'directoryChange') {
          const off = this.net.onDirectoryChange(fn);
          runtimeState.cleanupFns.push(off);
          return off;
        }
        throw new Error(`Unknown Loop Connect event "${event}".`);
      },

      /** Register a teardown callback invoked on hot-reload or remove. */
      onStop: (fn) => {
        if (typeof fn === 'function') runtimeState.cleanupFns.push(fn);
      },

      /** Peer-to-peer stream helpers exposed cleanly to add-ons. */
      dial: (targetDeviceId, serviceId, opts = {}) => this.net.dial(targetDeviceId, serviceId, opts),
      httpFetch: (targetDeviceId, serviceId, opts = {}) => this.net.httpFetch(targetDeviceId, serviceId, opts),
      peers: () => this.net.peers(),
      directory: () => this.net.directory(),

      /** Safe Vault lookup (metadata & scoped resolution; never dumps the vault). */
      vault: {
        has: async (key) => {
          if (isInternalVaultKey(key)) return false;
          return (await this.vault.getMeta(key)) !== null;
        },
        get: async (key) => {
          if (isInternalVaultKey(key)) throw new Error(`Vault key "${key}" is reserved.`);
          return this.vault.get(key);
        },
      },
    };
  }

  async _loadAddonRecord(rec) {
    // Unload prior instance cleanly if reloading.
    await this._unloadAddon(rec.id);

    const manifest = await loadAddonManifest(rec.installDir);
    // Verify integrity for non-builtin installed add-ons (fail closed if tampered on disk!).
    if (rec.sourceKind !== 'builtin' && rec.sha256) {
      const actual = await computeAddonDigest(rec.installDir);
      if (actual !== rec.sha256) {
        throw new Error(`Integrity check failed for add-on "${rec.id}" (SHA-256 mismatch).`);
      }
    }

    const addonDataDir = path.join(this.paths.addonDataDir, manifest.id);
    await mkdir(addonDataDir, { recursive: true, mode: 0o700 });

    const runtimeState = {
      manifest,
      serviceIds: new Set(),
      capabilityIds: new Set(),
      cleanupFns: [],
      isolated: rec.sourceKind !== 'builtin',
      loadedAt: new Date().toISOString(),
    };

    if (rec.sourceKind !== 'builtin') {
      throw new Error(`External add-on "${manifest.id}" is not supported in Loop Core. Built-in adapters: mcp, a2a, cmd.`);
    }

    const api = this._createExtensionApi(manifest, rec, runtimeState);
    // Cache-busting query string enables real ESM hot-reload without restarting the daemon!
    this._reloadCounter += 1;
    const entryUrl = `${pathToFileURL(manifest.entryPath).href}?v=${this._reloadCounter}`;
    const mod = await import(entryUrl);
    const factory = typeof mod.default === 'function' ? mod.default : typeof mod.setup === 'function' ? mod.setup : null;
    if (!factory) {
      throw new Error(`Adapter "${manifest.id}" entry "${manifest.entry}" must export a default setup function.`);
    }

    const maybeStop = await factory(api);
    if (typeof maybeStop === 'function') runtimeState.cleanupFns.push(maybeStop);
    this._loadedAddons.set(manifest.id, runtimeState);

    // Run initial health checks for services registered by this adapter.
    await this._probeServices([...runtimeState.serviceIds]);
    return runtimeState;
  }

  async _unloadAddon(addonId) {
    const prev = this._loadedAddons.get(addonId);
    if (!prev) return;
    for (const fn of prev.cleanupFns.reverse()) {
      try {
        await fn();
      } catch {
        // Best-effort teardown
      }
    }
    this.pipeline?.removeAddonHooks(addonId);
    for (const svcId of prev.serviceIds) {
      this.net.unexpose(svcId);
      this._services.delete(svcId);
    }
    for (const capId of prev.capabilityIds) {
      this._capabilities.delete(capId);
    }
    this._loadedAddons.delete(addonId);
  }

  async _probeServices(serviceIds) {
    let changed = false;
    for (const svcId of serviceIds) {
      const svc = this._services.get(svcId);
      if (!svc || !svc.healthCheck) continue;
      const prevStatus = svc.status;
      try {
        const res = await Promise.race([
          Promise.resolve(svc.healthCheck()),
          new Promise((_, reject) => setTimeout(() => reject(new Error('health check timed out')), HEALTH_PROBE_TIMEOUT_MS)),
        ]);
        if (res === false || (res && typeof res === 'object' && res.ok === false)) {
          svc.status = 'degraded';
          svc.lastHealthError = String(res?.error || 'unhealthy');
        } else {
          svc.status = 'ready';
          svc.lastHealthError = null;
        }
      } catch (err) {
        svc.status = 'offline';
        svc.lastHealthError = String(err?.message || err);
      }
      if (svc.status !== prevStatus) changed = true;
    }
    return changed;
  }

  async runHealthChecks() {
    const changed = await this._probeServices([...this._services.keys()]);
    if (changed) await this._publishDirectory();
  }

  _buildLocalServiceCatalog() {
    const list = [];
    // Always include internal RPC service so paired peers can invoke capabilities hosted here.
    const capByService = new Map();
    for (const cap of this._capabilities.values()) {
      const key = cap.serviceId || cap.addonId;
      if (!capByService.has(key)) capByService.set(key, []);
      capByService.get(key).push({
        id: cap.id,
        addonId: cap.addonId,
        serviceId: key,
        summary: cap.summary,
        description: cap.description,
        inputSchema: cap.inputSchema,
        remoteAccess: cap.remoteAccess,
      });
    }

    const seenServices = new Set();
    for (const svc of this._services.values()) {
      seenServices.add(svc.id);
      list.push({
        id: svc.id,
        addonId: svc.addonId,
        protocol: svc.protocol,
        description: svc.description,
        remoteAccess: svc.remoteAccess,
        status: svc.status,
        capabilities: capByService.get(svc.id) || [],
      });
    }
    // Include capability-only add-ons that didn't call registerService explicitly.
    for (const [svcId, caps] of capByService) {
      if (seenServices.has(svcId)) continue;
      const first = caps[0];
      list.push({
        id: svcId,
        addonId: first.addonId,
        protocol: 'rpc',
        description: this._loadedAddons.get(first.addonId)?.manifest.description || '',
        remoteAccess: first.remoteAccess,
        status: 'ready',
        capabilities: caps,
      });
    }
    return list;
  }

  async _publishDirectory() {
    const catalog = this._buildLocalServiceCatalog();
    await this.net.publishServices(catalog).catch(() => {});
  }

  /** Installs (or updates) an add-on, hot-loads it immediately, and publishes it to all peers. */
  async installAddon(source, { config = {}, remoteAccess = null } = {}) {
    const installed = await installAddonFromSource(source, {
      addonsDir: this.paths.addonsDir,
      builtinDir: this.builtinAddonsDir,
    });
    const m = installed.manifest;
    const prev = this._installedRecords[m.id];
    const effectiveRemote = remoteAccess && REMOTE_ACCESS_SET.has(remoteAccess)
      ? remoteAccess
      : prev?.remoteAccess || m.remoteAccess;
    const mergedConfig = mergeAddonConfig(m.id, prev?.config, config);

    const rec = {
      id: m.id,
      name: m.name,
      version: m.version,
      description: m.description,
      source: installed.source,
      sourceKind: installed.sourceKind,
      installDir: installed.installDir,
      sha256: m.sha256,
      remoteAccess: effectiveRemote,
      config: mergedConfig,
      enabled: true,
      installedAt: prev?.installedAt || new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    this._installedRecords[m.id] = rec;
    await this._persistAddons();

    const loaded = await this._loadAddonRecord(rec);
    await this._publishDirectory();
    return {
      addon: rec,
      services: [...loaded.serviceIds],
      capabilities: [...loaded.capabilityIds],
    };
  }

  /** Hot-reloads an already-installed add-on with zero agent restarts. */
  async reloadAddon(addonId, { config = null, remoteAccess = null } = {}) {
    const rec = this._installedRecords[addonId];
    if (!rec) throw new Error(`Add-on "${addonId}" is not installed.`);
    if (config && typeof config === 'object') {
      rec.config = { ...(rec.config || {}), ...config };
    }
    if (remoteAccess && REMOTE_ACCESS_SET.has(remoteAccess)) {
      rec.remoteAccess = remoteAccess;
    }
    // Refresh digest on explicit reload for local development add-ons.
    if (rec.sourceKind === 'local') {
      rec.sha256 = await computeAddonDigest(rec.installDir);
    }
    rec.updatedAt = new Date().toISOString();
    await this._persistAddons();
    const loaded = await this._loadAddonRecord(rec);
    await this._publishDirectory();
    return {
      addon: rec,
      services: [...loaded.serviceIds],
      capabilities: [...loaded.capabilityIds],
    };
  }

  /** Removes an add-on, unloads its hooks/services, and withdraws them from all peers immediately. */
  async removeAddon(addonId) {
    const rec = this._installedRecords[addonId];
    if (!rec) throw new Error(`Add-on "${addonId}" is not installed.`);
    await this._unloadAddon(addonId);
    delete this._installedRecords[addonId];
    await this._persistAddons();
    if (rec.sourceKind !== 'builtin' && rec.installDir.startsWith(`${this.paths.addonsDir}${path.sep}`)) {
      await rm(rec.installDir, { recursive: true, force: true }).catch(() => {});
    }
    await this._publishDirectory();
    return { removed: addonId };
  }

  /**
   * Removes a single exposed item (`mcp` server, `cmd` command, or `a2a` agent)
   * without deleting sibling items in the same adapter. Falls back to removing an exact adapter ID.
   */
  async unexposeItem(rawName) {
    const clean = String(rawName || '').trim();
    if (!clean) throw new CoreGateError('Usage: loop unexpose <name>', 'INVALID_REQUEST', 400);

    for (const addonId of ['mcp', 'cmd', 'a2a']) {
      const rec = this._installedRecords[addonId];
      if (!rec) continue;
      const res = removeExposedItem(addonId, rec.config, clean);
      if (!res.matched) continue;
      if (res.remaining === 0) {
        await this.removeAddon(addonId);
        return { removed: clean, addonId, addonRemoved: true, capabilities: [] };
      }
      rec.config = res.nextConfig;
      rec.updatedAt = new Date().toISOString();
      await this._persistAddons();
      const loaded = await this._loadAddonRecord(rec);
      await this._publishDirectory();
      return {
        removed: clean,
        addonId,
        addonRemoved: false,
        remaining: res.remaining,
        capabilities: [...loaded.capabilityIds],
      };
    }

    if (this._installedRecords[clean]) {
      await this.removeAddon(clean);
      return { removed: clean, addonId: clean, addonRemoved: true, capabilities: [] };
    }

    throw new CoreGateError(
      `No exposed item or add-on named "${clean}" was found.`,
      'NOT_FOUND',
      404,
      { nextStep: 'Run `loop addons` or `loop map` to see active items.' },
    );
  }

  /** Searches capabilities & services across THIS machine and ALL allowed paired peers. */
  discover(query = '') {
    const q = String(query || '').trim().toLowerCase();
    const tokens = q ? q.split(/\s+/).filter(Boolean) : [];
    const matches = (haystack) => {
      if (!tokens.length) return true;
      const lower = String(haystack || '').toLowerCase();
      return tokens.every((t) => lower.includes(t));
    };

    const items = [];
    // 1. Local capabilities on this machine
    for (const cap of this._capabilities.values()) {
      const svc = this._services.get(cap.serviceId);
      const row = {
        capabilityId: cap.id,
        serviceId: cap.serviceId,
        addonId: cap.addonId,
        deviceId: this.net.deviceId,
        deviceName: this.deviceName,
        location: 'local',
        online: true,
        status: svc?.status || 'ready',
        remoteAccess: cap.remoteAccess,
        summary: cap.summary,
        inputSchema: cap.inputSchema,
      };
      if (matches(`${row.capabilityId} ${row.serviceId} ${row.addonId} ${row.summary} ${row.deviceName}`)) {
        items.push(row);
      }
    }

    // 2. Remote capabilities advertised by paired machines in the live Loop directory
    const dir = this.net.directory();
    for (const svc of dir.services) {
      if (svc.deviceId === this.net.deviceId) continue;
      for (const cap of svc.capabilities || []) {
        const row = {
          capabilityId: cap.id,
          serviceId: svc.id,
          addonId: cap.addonId || svc.addonId,
          deviceId: svc.deviceId,
          deviceName: svc.deviceName,
          location: 'remote',
          online: Boolean(svc.online),
          status: svc.status || 'ready',
          remoteAccess: cap.remoteAccess || svc.remoteAccess,
          summary: cap.summary || svc.description || '',
          inputSchema: cap.inputSchema,
        };
        if (matches(`${row.capabilityId} ${row.serviceId} ${row.addonId} ${row.summary} ${row.deviceName}`)) {
          items.push(row);
        }
      }
    }

    return items;
  }

  _allMachines() {
    const byId = new Map();
    byId.set(this.net.deviceId, {
      deviceId: this.net.deviceId,
      deviceName: this.deviceName,
      location: 'local',
      online: true,
      status: 'allowed',
      transport: this.net.activeTransport,
    });

    const peerSources = [
      ...(this.controlPlane ? this.controlPlane.listPeers({ includeAll: true }) : this.net.peers()),
    ];
    for (const p of peerSources) {
      if (!p?.deviceId || p.deviceId === this.net.deviceId) continue;
      byId.set(p.deviceId, {
        deviceId: p.deviceId,
        deviceName: p.name || p.deviceName || p.deviceId,
        location: 'remote',
        online: Boolean(p.online),
        status: p.status || 'allowed',
        transport: p.transport || this.net.activeTransport,
      });
    }

    const dir = this.net.directory();
    for (const svc of dir.services || []) {
      if (!svc?.deviceId || byId.has(svc.deviceId)) continue;
      byId.set(svc.deviceId, {
        deviceId: svc.deviceId,
        deviceName: svc.deviceName || svc.deviceId,
        location: 'remote',
        online: Boolean(svc.online),
        status: 'allowed',
        transport: this.net.activeTransport,
      });
    }

    return assignPeerHandles([...byId.values()]);
  }

  _matchMachine(machines, ref) {
    const clean = String(ref || '').trim();
    if (!clean) return null;
    const lower = clean.toLowerCase();
    if (lower === 'local' || lower === 'self') {
      return machines.find((m) => m.location === 'local') || null;
    }
    return (
      machines.find((m) => m.deviceId === clean)
      || machines.find((m) => m.handle.toLowerCase() === lower)
      || machines.find((m) => m.deviceName.toLowerCase() === lower)
      || null
    );
  }

  /** Builds the unified machine + capability signature map consumed by CLI (`map`) and MCP (`loop_map`). */
  buildMap({ query = '', device = '', verbose = false, scope = null } = {}) {
    const machines = this._allMachines();
    const byId = new Map(machines.map((m) => [m.deviceId, m]));
    const self = byId.get(this.net.deviceId);

    let filteredPeers = machines;
    let deviceFilterId = null;
    if (device) {
      const cleanDev = String(device).trim().toLowerCase();
      if (cleanDev === 'remote') {
        filteredPeers = machines.filter((m) => m.location === 'remote');
      } else {
        const matched = this._matchMachine(machines, device);
        filteredPeers = matched ? [matched] : [];
        deviceFilterId = matched?.deviceId || '__none__';
      }
    }

    const rawItems = this.discover(query);
    const capabilities = [];
    for (const item of rawItems) {
      if (deviceFilterId && item.deviceId !== deviceFilterId) continue;
      if (device && String(device).trim().toLowerCase() === 'remote' && item.location !== 'remote') continue;
      const machine = byId.get(item.deviceId);
      const handle = machine?.handle || item.deviceName || item.deviceId;
      const target = `${handle}/${item.capabilityId}`;
      const entry = {
        target,
        capabilityId: item.capabilityId,
        serviceId: item.serviceId,
        addonId: item.addonId,
        deviceId: item.deviceId,
        deviceName: item.deviceName,
        handle,
        location: item.location,
        online: item.online,
        status: item.status,
        remoteAccess: item.remoteAccess,
        summary: item.summary,
        signature: formatCapabilitySignature(target, item.inputSchema),
        ...(verbose ? { inputSchema: item.inputSchema } : {}),
      };
      if (scope && !isTargetAllowedByScope(scope, entry)) continue;
      capabilities.push(entry);
    }

    const warnings = [];
    if (this._controlPlaneError) {
      warnings.push(
        `Control plane unavailable on port ${this._controlPlaneError.port} (${this._controlPlaneError.code}) — local capabilities are active; remote peers cannot connect until resolved.`,
      );
    }
    if (scope?.parseError) {
      warnings.push(`${scope.parseError} (failing closed — fix or run \`loop use --clear\`).`);
    }

    const text = renderCompactMap({
      peers: filteredPeers,
      capabilities,
      query: String(query || '').trim(),
      device: String(device || '').trim(),
      warnings,
      scope,
    });

    return {
      ok: true,
      self,
      peers: filteredPeers,
      capabilities,
      ...(scope ? { scope: { source: scope.source, file: scope.file, dir: scope.dir, allow: scope.allow, deny: scope.deny, pin: scope.pin } } : {}),
      ...(warnings.length ? { warnings } : {}),
      text,
    };
  }

  _suggestTargets(rawQuery, machines, limit = 5) {
    const byId = new Map(machines.map((m) => [m.deviceId, m]));
    const all = this.discover('').map((item) => {
      const handle = byId.get(item.deviceId)?.handle || item.deviceName || item.deviceId;
      return {
        target: `${handle}/${item.capabilityId}`,
        capabilityId: item.capabilityId,
        haystack: `${handle} ${item.deviceName} ${item.capabilityId} ${item.serviceId} ${item.summary}`.toLowerCase(),
        online: item.online,
      };
    });
    const tokens = String(rawQuery || '')
      .toLowerCase()
      .split(/[^a-z0-9._-]+/)
      .filter((t) => t.length >= 2);
    if (tokens.length === 0) {
      return all.filter((a) => a.online).slice(0, limit).map((a) => a.target);
    }
    return all
      .map((item) => {
        let score = item.online ? 1 : 0;
        for (const t of tokens) {
          if (item.capabilityId.toLowerCase().includes(t)) score += 4;
          else if (item.haystack.includes(t)) score += 2;
        }
        return { target: item.target, score };
      })
      .filter((x) => x.score > 1)
      .sort((a, b) => b.score - a.score)
      .slice(0, limit)
      .map((x) => x.target);
  }

  /** Resolves a unified `device/capability` target or bare `capabilityId` into a concrete machine + schema. */
  resolveTarget({ target = '', capabilityId = '', device = null, deviceId = null } = {}) {
    const machines = this._allMachines();
    const byId = new Map(machines.map((m) => [m.deviceId, m]));
    const rawInput = String(target || capabilityId || '').trim();
    if (!rawInput) {
      throw new CoreGateError('Missing capability target.', 'INVALID_REQUEST', 400, {
        nextStep: 'Call loop_map first to list valid capability targets.',
      });
    }

    let resolvedMachine = null;
    let resolvedCapId = rawInput;

    const explicitDevice = deviceId || device;
    if (explicitDevice) {
      resolvedMachine = this._matchMachine(machines, explicitDevice);
      if (!resolvedMachine) {
        const online = machines.filter((m) => m.online).map((m) => m.handle);
        throw new CoreGateError(`Machine "${explicitDevice}" not found.`, 'PEER_NOT_FOUND', 404, {
          suggestions: online,
          nextStep: online.length ? `Available machines: ${online.join(', ')}` : 'Run loop_map to check connected peers.',
        });
      }
      // Strip redundant leading `<handle>/` if the caller passed both `target: "HostA/cap"` and `device: "HostA"`.
      const slash = rawInput.indexOf('/');
      if (slash > 0) {
        const prefixMachine = this._matchMachine(machines, rawInput.slice(0, slash));
        if (prefixMachine && prefixMachine.deviceId === resolvedMachine.deviceId && rawInput.slice(slash + 1)) {
          resolvedCapId = rawInput.slice(slash + 1);
        }
      }
    } else {
      const slash = rawInput.indexOf('/');
      if (slash > 0 && slash < rawInput.length - 1) {
        const prefix = rawInput.slice(0, slash);
        const rest = rawInput.slice(slash + 1);
        const matched = this._matchMachine(machines, prefix);
        if (matched) {
          resolvedMachine = matched;
          resolvedCapId = rest;
        }
      }
    }

    if (resolvedMachine) {
      if (resolvedMachine.location === 'local') {
        const cap = this._capabilities.get(resolvedCapId);
        if (!cap) {
          const suggestions = this._suggestTargets(resolvedCapId, machines);
          throw new CoreGateError(
            `Capability "${resolvedCapId}" not found on local machine "${resolvedMachine.handle}".`,
            'NOT_FOUND',
            404,
            {
              ...(suggestions.length ? { suggestions } : {}),
              nextStep: suggestions.length ? `Did you mean: ${suggestions.join(', ')}?` : 'Call loop_map to see installed capabilities.',
            },
          );
        }
        return {
          deviceId: resolvedMachine.deviceId,
          deviceName: resolvedMachine.deviceName,
          handle: resolvedMachine.handle,
          location: 'local',
          capabilityId: resolvedCapId,
          target: `${resolvedMachine.handle}/${resolvedCapId}`,
          inputSchema: cap.inputSchema,
          localCap: cap,
        };
      }

      if (!resolvedMachine.online) {
        throw new CoreGateError(
          `Machine "${resolvedMachine.handle}" (${resolvedMachine.deviceId}) is offline.`,
          'PEER_OFFLINE',
          503,
          {
            deviceId: resolvedMachine.deviceId,
            deviceName: resolvedMachine.deviceName,
            nextStep: `Wait for "${resolvedMachine.handle}" to come online or run \`loop status\` on that machine.`,
          },
        );
      }

      const remoteItem = this.discover('').find(
        (i) => i.location === 'remote' && i.deviceId === resolvedMachine.deviceId && i.capabilityId === resolvedCapId,
      );
      if (!remoteItem) {
        const suggestions = this._suggestTargets(resolvedCapId, machines);
        throw new CoreGateError(
          `Capability "${resolvedCapId}" not found on machine "${resolvedMachine.handle}".`,
          'NOT_FOUND',
          404,
          {
            deviceId: resolvedMachine.deviceId,
            deviceName: resolvedMachine.deviceName,
            ...(suggestions.length ? { suggestions } : {}),
            nextStep: suggestions.length ? `Did you mean: ${suggestions.join(', ')}?` : 'Call loop_map to check exposed capabilities.',
          },
        );
      }

      return {
        deviceId: resolvedMachine.deviceId,
        deviceName: resolvedMachine.deviceName,
        handle: resolvedMachine.handle,
        location: 'remote',
        capabilityId: resolvedCapId,
        target: `${resolvedMachine.handle}/${resolvedCapId}`,
        inputSchema: remoteItem.inputSchema,
        localCap: null,
      };
    }

    // Bare capabilityId (no machine prefix): local first, then unambiguous online remote peer.
    if (this._capabilities.has(resolvedCapId)) {
      const localCap = this._capabilities.get(resolvedCapId);
      const self = byId.get(this.net.deviceId);
      const handle = self?.handle || this.deviceName;
      return {
        deviceId: this.net.deviceId,
        deviceName: this.deviceName,
        handle,
        location: 'local',
        capabilityId: resolvedCapId,
        target: `${handle}/${resolvedCapId}`,
        inputSchema: localCap.inputSchema,
        localCap,
      };
    }

    const remoteMatches = this.discover('').filter((i) => i.location === 'remote' && i.capabilityId === resolvedCapId);
    const onlineMatches = remoteMatches.filter((i) => i.online);

    if (onlineMatches.length === 1) {
      const m = onlineMatches[0];
      const handle = byId.get(m.deviceId)?.handle || m.deviceName || m.deviceId;
      return {
        deviceId: m.deviceId,
        deviceName: m.deviceName,
        handle,
        location: 'remote',
        capabilityId: resolvedCapId,
        target: `${handle}/${resolvedCapId}`,
        inputSchema: m.inputSchema,
        localCap: null,
      };
    }

    if (onlineMatches.length > 1) {
      const suggestions = onlineMatches.map((m) => `${byId.get(m.deviceId)?.handle || m.deviceId}/${m.capabilityId}`);
      throw new CoreGateError(
        `Capability "${resolvedCapId}" exists on multiple online machines.`,
        'AMBIGUOUS_TARGET',
        409,
        {
          suggestions,
          nextStep: `Specify the machine prefix: ${suggestions.join(' or ')}`,
        },
      );
    }

    if (remoteMatches.length > 0) {
      const offline = remoteMatches[0];
      const handle = byId.get(offline.deviceId)?.handle || offline.deviceName || offline.deviceId;
      throw new CoreGateError(
        `Capability "${resolvedCapId}" is on "${handle}", which is currently offline.`,
        'PEER_OFFLINE',
        503,
        {
          deviceId: offline.deviceId,
          deviceName: offline.deviceName,
          nextStep: `Bring "${handle}" back online with: loop up`,
        },
      );
    }

    const suggestions = this._suggestTargets(rawInput, machines);
    throw new CoreGateError(
      `Capability "${rawInput}" not found locally or on any paired peer.`,
      'NOT_FOUND',
      404,
      {
        ...(suggestions.length ? { suggestions } : {}),
        nextStep: suggestions.length ? `Closest targets: ${suggestions.join(', ')}` : 'Call loop_map to see available targets.',
      },
    );
  }

  /** Internal helper executing a resolved target and returning `{ target, deviceId, capabilityId, output }`. */
  async _executeResolvedCall({
    target = null,
    capabilityId = null,
    arguments: args = undefined,
    args: altArgs = undefined,
    device = null,
    deviceId = null,
    approvalId = null,
    caller = null,
    scope = null,
  }) {
    const resolved = this.resolveTarget({ target, capabilityId, device, deviceId });
    if (scope && !isTargetAllowedByScope(scope, resolved)) {
      throw new CoreGateError(
        `Target "${resolved.target}" is outside the active folder scope (${scope.file}).`,
        'SCOPE_DENIED',
        403,
        {
          nextStep: `Allow it in this folder with: loop use ${resolved.target}`,
        },
      );
    }
    const callArgs = args !== undefined ? args : altArgs !== undefined ? altArgs : {};

    // Fail fast on malformed arguments with self-healing signature + schema before crossing the wire or creating an approval.
    if (resolved.inputSchema) {
      const check = validateArgsAgainstSchema(callArgs, resolved.inputSchema);
      if (!check.ok) {
        const signature = formatCapabilitySignature(resolved.target, resolved.inputSchema);
        throw new CoreGateError(
          `Invalid arguments for "${resolved.target}": ${check.errors.join('; ')}.`,
          'INVALID_ARGUMENTS',
          400,
          {
            signature,
            validationErrors: check.errors,
            inputSchema: resolved.inputSchema,
            nextStep: `Retry with arguments matching: ${signature}`,
          },
        );
      }
    }

    // Local execution on this machine
    if (resolved.location === 'local') {
      const output = await this.pipeline.executeCapability({
        capability: resolved.localCap,
        args: callArgs,
        remote: false,
        approvalId,
        caller,
        buildContext: (gateCtx) => this._buildExecutionContext(resolved.localCap.addonId, gateCtx),
      });
      return {
        target: resolved.target,
        deviceId: resolved.deviceId,
        capabilityId: resolved.capabilityId,
        output,
      };
    }

    // Remote execution over E2E-encrypted LoopNet stream (`_loop.rpc`) — ZERO control-plane round-trips on the hot path!
    const remoteService = this._findRemoteServiceForCapability(resolved.deviceId, resolved.capabilityId);
    const res = await this.net.httpFetch(resolved.deviceId, INTERNAL_RPC_SERVICE, {
      method: 'POST',
      path: '/call',
      capability: resolved.capabilityId,
      caller: caller || { actor: 'local-agent', deviceId: this.net.deviceId },
      body: {
        capabilityId: resolved.capabilityId,
        serviceId: remoteService?.id || null,
        arguments: callArgs,
        ...(approvalId ? { approvalId } : {}),
      },
    });
    const parsed = res.json();
    if (!parsed.ok) {
      throw new CoreGateError(
        parsed.error || `Remote call failed (${res.status}).`,
        parsed.code || 'REMOTE_CALL_FAILED',
        res.status,
        {
          ...(parsed.approvalId ? { approvalId: parsed.approvalId } : {}),
          ...(parsed.key ? { key: parsed.key } : {}),
          ...(parsed.ownerAction ? { ownerAction: parsed.ownerAction } : {}),
          ...(parsed.nextStep ? { nextStep: parsed.nextStep } : {}),
        },
      );
    }
    return {
      target: resolved.target,
      deviceId: resolved.deviceId,
      capabilityId: resolved.capabilityId,
      output: parsed.output,
    };
  }

  /** Invokes any local OR remote capability seamlessly through Layer 0. */
  async callCapability(params) {
    const res = await this._executeResolvedCall(params);
    return res.output;
  }

  _pruneCallJobs() {
    const now = Date.now();
    for (const [id, job] of this._calls.entries()) {
      if (job.finishedAt && now - job.finishedAt > CALL_JOB_TTL_MS) {
        this._calls.delete(id);
      }
    }
    while (this._calls.size > MAX_CALL_JOBS) {
      const oldest = this._calls.keys().next().value;
      if (oldest === undefined) break;
      this._calls.delete(oldest);
    }
  }

  _serializeCallJob(job) {
    if (job.status === 'running') {
      return {
        ok: true,
        status: 'running',
        callId: job.callId,
        target: job.target,
        deviceId: job.deviceId,
        capabilityId: job.capabilityId,
        elapsedMs: Date.now() - job.startedAt,
        nextStep: `Retry with callId "${job.callId}" to wait for completion.`,
      };
    }
    if (job.status === 'ok') {
      return {
        ok: true,
        status: 'ok',
        callId: job.callId,
        target: job.target,
        deviceId: job.deviceId,
        capabilityId: job.capabilityId,
        output: job.output,
      };
    }
    return {
      ok: false,
      status: job.status,
      callId: job.callId,
      target: job.target,
      code: job.code,
      error: job.error,
      ...(job.approvalId ? { approvalId: job.approvalId } : {}),
      ...(job.key ? { key: job.key } : {}),
      ...(job.signature ? { signature: job.signature } : {}),
      ...(job.validationErrors ? { validationErrors: job.validationErrors } : {}),
      ...(job.inputSchema ? { inputSchema: job.inputSchema } : {}),
      ...(job.suggestions ? { suggestions: job.suggestions } : {}),
      ...(job.ownerAction ? { ownerAction: job.ownerAction } : {}),
      ...(job.nextStep ? { nextStep: job.nextStep } : {}),
    };
  }

  /** Starts a tracked call and waits up to `waitMs` before returning `status: "running"`. */
  async startCallJob(params, { waitMs = 0 } = {}) {
    // Validate & resolve target up front so bad targets/args fail synchronously with exact HTTP status.
    const resolved = this.resolveTarget({
      target: params?.target,
      capabilityId: params?.capabilityId,
      device: params?.device,
      deviceId: params?.deviceId,
    });
    if (params?.scope && !isTargetAllowedByScope(params.scope, resolved)) {
      throw new CoreGateError(
        `Target "${resolved.target}" is outside the active folder scope (${params.scope.file}).`,
        'SCOPE_DENIED',
        403,
        {
          nextStep: `Allow it in this folder with: loop use ${resolved.target}`,
        },
      );
    }
    const callArgs = params?.arguments !== undefined ? params.arguments : params?.args !== undefined ? params.args : {};
    if (resolved.inputSchema) {
      const check = validateArgsAgainstSchema(callArgs, resolved.inputSchema);
      if (!check.ok) {
        const signature = formatCapabilitySignature(resolved.target, resolved.inputSchema);
        throw new CoreGateError(
          `Invalid arguments for "${resolved.target}": ${check.errors.join('; ')}.`,
          'INVALID_ARGUMENTS',
          400,
          {
            signature,
            validationErrors: check.errors,
            inputSchema: resolved.inputSchema,
            nextStep: `Retry with arguments matching: ${signature}`,
          },
        );
      }
    }

    this._pruneCallJobs();
    const callId = `call_${randomBytes(8).toString('hex')}`;
    const job = {
      callId,
      status: 'running',
      target: resolved.target,
      deviceId: resolved.deviceId,
      capabilityId: resolved.capabilityId,
      startedAt: Date.now(),
      finishedAt: null,
      output: undefined,
      error: null,
      code: null,
      errObj: null,
      done: null,
    };

    // Save the original input only while a call may still need owner approval.
    // Bind by device ID so renaming machines cannot redirect a resumed operation.
    const invocation = {
      deviceId: resolved.deviceId,
      capabilityId: resolved.capabilityId,
      arguments: callArgs,
      caller: params.caller,
      scope: params.scope,
    };
    job.run = (approvalId) => {
      job.status = 'running';
      job.finishedAt = null;
      job.errObj = null;
      job.done = this._executeResolvedCall({ ...invocation, approvalId }).then(
        (res) => {
          job.status = 'ok';
          job.output = res.output;
          job.finishedAt = Date.now();
        },
        (err) => {
          job.errObj = err;
          job.code = err?.code || 'ERROR';
          job.error = String(err?.message || err);
          job.approvalId = err?.approvalId || approvalId || null;
          job.ownerAction = err?.ownerAction || null;
          job.key = err?.key || null;
          job.signature = err?.signature || null;
          job.validationErrors = err?.validationErrors || null;
          job.inputSchema = err?.inputSchema || null;
          job.suggestions = err?.suggestions || null;
          job.nextStep = err?.nextStep || null;
          job.status = job.code === 'APPROVAL_REQUIRED'
            ? 'approval_required'
            : job.code === 'MISSING_SECRET'
              ? 'vault_missing'
              : 'error';
          job.finishedAt = Date.now();
        },
      ).finally(() => {
        if (job.status !== 'approval_required') job.run = null;
      });
    };
    job.run(params.approvalId);

    this._calls.set(callId, job);

    const wait = Math.max(0, Math.min(60_000, Number(waitMs) || 0));
    if (wait > 0) {
      let timer;
      await Promise.race([
        job.done,
        new Promise((resolve) => {
          timer = setTimeout(resolve, wait);
          timer.unref?.();
        }),
      ]);
      clearTimeout(timer);
    }

    if (job.status === 'running' || job.status === 'approval_required') {
      return { httpStatus: 202, body: this._serializeCallJob(job) };
    }
    if (job.errObj) {
      throw job.errObj;
    }
    return { httpStatus: 200, body: this._serializeCallJob(job) };
  }

  async resumeCallJob(callId, approvalId, { waitMs } = {}) {
    this._pruneCallJobs();
    const job = this._calls.get(callId);
    if (!job) throw new CoreGateError('Call not found or expired.', 'CALL_NOT_FOUND', 404);
    if (!approvalId || approvalId !== job.approvalId) {
      throw new CoreGateError('Approval does not match the original call.', 'APPROVAL_MISMATCH', 403);
    }
    // Only the first concurrent resume dispatches. Later callers observe that same job.
    if (job.status === 'approval_required') job.run(approvalId);
    return this.getCallJob(callId, { waitMs });
  }

  /** Polls or waits up to `waitMs` for a previously started async call job. */
  async getCallJob(callId, { waitMs = 0 } = {}) {
    const job = this._calls.get(String(callId || '').trim());
    if (!job) {
      throw new CoreGateError(`Call "${callId}" not found or expired.`, 'CALL_NOT_FOUND', 404);
    }
    const wait = Math.max(0, Math.min(60_000, Number(waitMs) || 0));
    if (job.status === 'running' && wait > 0) {
      let timer;
      await Promise.race([
        job.done,
        new Promise((resolve) => {
          timer = setTimeout(resolve, wait);
          timer.unref?.();
        }),
      ]);
      clearTimeout(timer);
    }
    return {
      httpStatus: job.status === 'running' ? 202 : 200,
      body: this._serializeCallJob(job),
    };
  }

  _findRemoteServiceForCapability(deviceId, capabilityId) {
    const dir = this.net.directory();
    return dir.services.find(
      (s) => s.deviceId === deviceId && (s.capabilities || []).some((c) => c.id === capabilityId),
    ) || null;
  }

  setControlPlaneError(err, { port = 8899, host = '127.0.0.1' } = {}) {
    const code = err?.code || 'CONTROL_PLANE_ERROR';
    const message = code === 'EADDRINUSE'
      ? `Port ${port} is already in use by another process.`
      : String(err?.message || err);
    this._controlPlaneError = {
      code,
      port,
      host,
      message,
      nextStep: code === 'EADDRINUSE'
        ? `Free port ${port} and run: loop up (or pass --port <other> if no remote peers depend on ${port}).`
        : 'Run: loop up',
    };
  }

  async joinControlPlane({ controlPlaneUrl, code, deviceName, insecure = false }) {
    const url = assertSafeControlPlaneUrl(controlPlaneUrl, { insecure });
    if (!code) throw new CoreGateError('An invite code is required.', 'INVALID_INVITE', 400);
    if (this.controlPlane || this._controlPlanePromise) {
      throw new CoreGateError('This machine already hosts a Loop network.', 'ALREADY_HOSTING', 409);
    }
    if (this._joinPromise) {
      throw new CoreGateError('A join is already in progress. Retry when it finishes.', 'JOIN_IN_PROGRESS', 409);
    }
    if (this.net.pairing) {
      if (this.net.pairing.controlPlaneUrl === url) return this.getStatus();
      throw new CoreGateError('This machine is already paired to a different Loop network.', 'ALREADY_PAIRED', 409);
    }
    const name = deviceName || this.deviceName;
    this._joinPromise = this.net.join({ controlPlaneUrl: url, code, deviceName: name, insecure });
    try {
      await this._joinPromise;
      this.net.deviceName = name;
      this.deviceName = name;
      await atomicWriteFile(
        path.join(this.paths.root, 'service-config.json'),
        JSON.stringify({ name, hostCp: false, transport: this.transportMode }, null, 2) + '\n',
        { mode: 0o600 },
      );
      await this._publishDirectory();
      return await this.getStatus();
    } finally {
      this._joinPromise = null;
    }
  }

  /**
   * Starts (or returns) the in-process Control Plane + Zero-Knowledge Relay.
   * Local-only daemons boot with zero open TCP ports and promote cleanly on `up` or `invite`.
   */
  async ensureControlPlane({
    port = 8899,
    host = '127.0.0.1',
    autoAllow = false,
    allowFallbackPort = true,
    persistConfig = true,
  } = {}) {
    if (this.controlPlane) {
      return {
        running: true,
        url: `http://${this.controlPlane.host === '0.0.0.0' ? '127.0.0.1' : this.controlPlane.host}:${this.controlPlane.port}`,
        host: this.controlPlane.host,
        port: this.controlPlane.port,
        requestedPort: this.controlPlane.requestedPort ?? this.controlPlane.port,
        fallbackUsed: Boolean(this.controlPlane.fallbackUsed),
        issuerFingerprint: this.controlPlane.issuerFingerprint,
      };
    }

    if (this._joinPromise) throw new CoreGateError('This machine is joining another Loop network.', 'JOIN_IN_PROGRESS', 409);
    if (this._controlPlanePromise) return this._controlPlanePromise;

    this._controlPlanePromise = (async () => {
      if (!this.net.deviceId) await this.net.init();

      const hasLocalCpState = existsSync(path.join(this.paths.controlPlaneDir, CONTROL_PLANE_STATE_FILE));
      if (this.net.pairing && !hasLocalCpState) {
        throw new CoreGateError(
          'This machine is joined to a remote control plane and is not hosting one.',
          'REMOTE_PAIRED',
          400,
        );
      }

      let cpInfo;
      try {
        cpInfo = await startLoopControlPlane({
          dataDir: this.paths.controlPlaneDir,
          port,
          host,
          autoAllow: Boolean(autoAllow),
          allowFallbackPort: Boolean(allowFallbackPort),
          localDeviceId: this.net.deviceId,
        });
      } catch (err) {
        if (err?.code === 'EADDRINUSE') {
          throw new CoreGateError(
            `Port ${port} is already in use by another process.`,
            'EADDRINUSE',
            409,
            {
              nextStep: `Free port ${port} or pass --port <other> if no remote peers depend on port ${port}.`,
            },
          );
        }
        throw err;
      }

      this.controlPlane = cpInfo.controlPlane;
      this._controlPlaneError = null;
      this._exposeControlPlaneOverIroh();

      if (!this.net.pairing) {
        const invite = await this.controlPlane.createInvite({ maxUses: 1, autoAllow: true, label: 'host-self' });
        await this.net.join({
          controlPlaneUrl: cpInfo.url,
          code: invite.code,
          deviceName: this.deviceName,
          insecure: true, // Local in-process control plane owned by this host
        });
      } else {
        await this.net.updateControlPlaneUrl(cpInfo.url);
        await this.net.connectRelay().catch(() => {});
      }

      await this._publishDirectory();

      if (persistConfig) {
        const serviceConfigPath = path.join(this.paths.root, 'service-config.json');
        await atomicWriteFile(
          serviceConfigPath,
          `${JSON.stringify({
            name: this.deviceName,
            hostCp: true,
            cpPort: cpInfo.port,
            cpHost: host,
            portPinned: !allowFallbackPort,
            autoAllow: Boolean(autoAllow),
            transport: this.transportMode,
          }, null, 2)}\n`,
          { mode: 0o600 },
        ).catch(() => {});
      }

      return {
        running: true,
        url: cpInfo.url,
        host,
        port: cpInfo.port,
        requestedPort: cpInfo.requestedPort,
        fallbackUsed: Boolean(cpInfo.fallbackUsed),
        issuerFingerprint: cpInfo.controlPlane.issuerFingerprint,
      };
    })().finally(() => {
      this._controlPlanePromise = null;
    });

    return this._controlPlanePromise;
  }

  _exposeControlPlaneOverIroh() {
    this.net.expose(INTERNAL_CP_SERVICE, (stream) => {
      const port = this.controlPlane?.port;
      if (!port) {
        stream.destroy();
        return;
      }
      const cpSock = net.connect({ host: '127.0.0.1', port });
      cpSock.setNoDelay(true);
      // Do NOT forward client half-close FIN into Node's http.Server (`end: false`), because
      // `sendHttpOverStream` ends its write half immediately after sending the HTTP request.
      // Node's http.Server closes `cpSock` cleanly after writing the full response (`Connection: close`).
      stream.pipe(cpSock, { end: false });
      cpSock.pipe(stream);
      stream.once('error', () => cpSock.destroy());
      cpSock.once('error', () => stream.destroy());
      stream.once('close', () => cpSock.destroy());
      cpSock.once('close', () => {
        if (!stream.destroyed) stream.end();
      });
    });
  }

  async _persistPins() {
    const payload = JSON.stringify({ v: 1, pins: this._pins }, null, 2);
    await this._writeQueue(async () => {
      await atomicWriteFile(this.paths.pinsStateFile, `${payload}\n`, { mode: 0o600 });
    });
  }

  listPins() {
    return this._pins.map((p) => ({ ...p }));
  }

  async pinCapability(target, { toolName = null } = {}) {
    const resolved = this.resolveTarget({ target });
    const canonical = resolved.target;
    const cleanName = toolName ? String(toolName).trim() : null;
    const existingIdx = this._pins.findIndex((p) => p.target.toLowerCase() === canonical.toLowerCase());
    const entry = {
      target: canonical,
      ...(cleanName ? { toolName: cleanName } : {}),
      pinnedAt: new Date().toISOString(),
    };
    if (existingIdx !== -1) this._pins[existingIdx] = entry;
    else this._pins.push(entry);
    await this._persistPins();
    return entry;
  }

  async unpinCapability(target) {
    const clean = String(target || '').trim().toLowerCase();
    const before = this._pins.length;
    this._pins = this._pins.filter(
      (p) => p.target.toLowerCase() !== clean && String(p.toolName || '').toLowerCase() !== clean,
    );
    const removed = before - this._pins.length;
    if (removed > 0) await this._persistPins();
    return { removed: removed > 0, count: removed };
  }

  async _persistApprovalRules() {
    const now = Date.now();
    this._approvalRules = this._approvalRules.filter((r) => !r.expiresAt || Date.parse(r.expiresAt) > now);
    const payload = JSON.stringify({ v: 1, rules: this._approvalRules }, null, 2);
    await this._writeQueue(async () => {
      await atomicWriteFile(this.paths.approvalRulesFile, `${payload}\n`, { mode: 0o600 });
    });
  }

  _matchesApprovalRule({ remoteDeviceId, serviceId, capabilityId }) {
    const now = Date.now();
    for (const r of this._approvalRules) {
      if (r.expiresAt && Date.parse(r.expiresAt) <= now) continue;
      if (r.deviceId !== '*' && r.deviceId !== remoteDeviceId) continue;
      if (matchesCapabilityPattern(r.capabilityPattern, { target: capabilityId, capabilityId, serviceId })) {
        return true;
      }
    }
    return false;
  }

  listApprovalRules() {
    const now = Date.now();
    return this._approvalRules
      .filter((r) => !r.expiresAt || Date.parse(r.expiresAt) > now)
      .map((r) => ({ ...r }));
  }

  async addApprovalRule({ deviceId = '*', capabilityPattern, ttlMs = null }) {
    const cleanDevice = String(deviceId || '*').trim() || '*';
    const cleanPat = String(capabilityPattern || '').trim();
    if (!cleanPat) throw new CoreGateError('capabilityPattern is required.', 'INVALID_REQUEST', 400);
    const now = Date.now();
    const expiresAt = ttlMs && Number(ttlMs) > 0 ? new Date(now + Number(ttlMs)).toISOString() : null;
    const existing = this._approvalRules.find(
      (r) => r.deviceId === cleanDevice && r.capabilityPattern.toLowerCase() === cleanPat.toLowerCase(),
    );
    const rule = existing || {
      id: `rule_${randomBytes(6).toString('hex')}`,
      deviceId: cleanDevice,
      capabilityPattern: cleanPat,
      createdAt: new Date(now).toISOString(),
    };
    rule.expiresAt = expiresAt;
    if (!existing) this._approvalRules.push(rule);
    await this._persistApprovalRules();
    return { ...rule };
  }

  async removeApprovalRule(ruleId) {
    const clean = String(ruleId || '').trim();
    const before = this._approvalRules.length;
    this._approvalRules = this._approvalRules.filter((r) => r.id !== clean);
    const removed = before - this._approvalRules.length;
    if (removed > 0) await this._persistApprovalRules();
    return { removed: removed > 0 };
  }

  async isSocketAlive() {
    if (process.platform === 'win32' || !existsSync(this.paths.socketPath)) return false;
    return new Promise((resolve) => {
      const probe = net.createConnection(this.paths.socketPath);
      probe.once('connect', () => {
        probe.destroy();
        resolve(true);
      });
      probe.once('error', () => resolve(false));
    });
  }

  listAddons() {
    return Object.values(this._installedRecords).map((r) => {
      const loaded = this._loadedAddons.get(r.id);
      return {
        id: r.id,
        name: r.name,
        version: r.version,
        sourceKind: r.sourceKind,
        isolated: Boolean(loaded?.isolated),
        sandboxed: Boolean(loaded?.sandboxed),
        ...(loaded?.sandbox ? { sandbox: loaded.sandbox } : {}),
        remoteAccess: r.remoteAccess,
        loaded: Boolean(loaded),
        services: [...(loaded?.serviceIds || [])],
        capabilities: [...(loaded?.capabilityIds || [])],
      };
    });
  }

  async getStatus() {
    const builtins = await listBuiltinAddons(this.builtinAddonsDir);
    return {
      ok: true,
      deviceId: this.net.deviceId,
      deviceName: this.deviceName,
      dataDir: this.dataDir,
      vaultDir: this.vaultDir,
      approvalsDir: this.paths.approvalsDir,
      approvalWebhookConfigured: Boolean(this._approvalWebhookUrl),
      socketPath: this.paths.socketPath,
      transport: this.net.activeTransport,
      pairing: this.net.pairing,
      controlPlane: this.controlPlane
        ? {
          running: true,
          url: `http://${this.controlPlane.host === '0.0.0.0' ? '127.0.0.1' : this.controlPlane.host}:${this.controlPlane.port}`,
          port: this.controlPlane.port,
          ...(this.controlPlane.fallbackUsed
            ? { fallbackUsed: true, requestedPort: this.controlPlane.requestedPort }
            : {}),
          issuerFingerprint: this.controlPlane.issuerFingerprint,
        }
        : this._controlPlaneError
          ? { running: false, ...this._controlPlaneError }
          : null,
      peers: this.net.peers(),
      addons: this.listAddons(),
      availableBuiltins: builtins.map((b) => ({
        id: b.id,
        name: b.name,
        description: b.description,
        installed: Boolean(this._installedRecords[b.id]),
      })),
      pendingApprovals: this.approvals.listPending().length,
    };
  }

  async _startSocketServer() {
    if (process.platform !== 'win32' && existsSync(this.paths.socketPath)) {
      // Check if an active daemon already holds this socket.
      const alive = await new Promise((resolve) => {
        const probe = net.createConnection(this.paths.socketPath);
        probe.once('connect', () => {
          probe.destroy();
          resolve(true);
        });
        probe.once('error', () => resolve(false));
      });
      if (alive) {
        throw Object.assign(new Error(`Loop Connect is already running on ${this.paths.socketPath}.`), {
          code: 'CORE_ALREADY_RUNNING',
        });
      }
      await unlink(this.paths.socketPath).catch(() => {});
    }

    this._socketServer = http.createServer((req, res) => this._handleLocalSocketHttp(req, res));
    await new Promise((resolve, reject) => {
      this._socketServer.once('error', reject);
      this._socketServer.listen(this.paths.socketPath, () => {
        this._socketServer.off('error', reject);
        resolve();
      });
    });

    if (process.platform !== 'win32') {
      await chmod(this.paths.socketPath, 0o600);
    }
    await atomicWriteFile(
      this.paths.pidFile,
      `${JSON.stringify({ pid: process.pid, socketPath: this.paths.socketPath, startedAt: new Date().toISOString() }, null, 2)}\n`,
      { mode: 0o600 },
    );
  }

  async _handleLocalSocketHttp(req, res) {
    const url = new URL(req.url || '/', 'http://localhost');
    const pathname = url.pathname;
    const method = req.method || 'GET';

    try {
      if (pathname === '/status' && method === 'GET') {
        return sendJson(res, await this.getStatus());
      }
      if (pathname === '/discover' && method === 'GET') {
        const q = url.searchParams.get('q') || '';
        return sendJson(res, { ok: true, items: this.discover(q) });
      }
      if (pathname === '/map' && method === 'GET') {
        const query = url.searchParams.get('q') || '';
        const device = url.searchParams.get('device') || '';
        const verbose = url.searchParams.get('verbose') === '1' || url.searchParams.get('verbose') === 'true';
        const cwd = url.searchParams.get('cwd') || '';
        const scope = cwd ? await resolveFolderScope({ cwd, connectDir: this.dataDir }) : null;
        return sendJson(res, this.buildMap({ query, device, verbose, scope }));
      }
      if (pathname === '/peers' && method === 'GET') {
        const peers = this.controlPlane ? this.controlPlane.listPeers({ includeAll: true }) : this.net.peers();
        return sendJson(res, { ok: true, peers });
      }
      if (pathname === '/addons' && method === 'GET') {
        const status = await this.getStatus();
        return sendJson(res, { ok: true, addons: status.addons, availableBuiltins: status.availableBuiltins });
      }
      if (pathname === '/addons/install' && method === 'POST') {
        const body = await readBody(req);
        const result = await this.installAddon(body.source, {
          config: body.config,
          remoteAccess: body.remoteAccess,
        });
        return sendJson(res, { ok: true, ...result }, 201);
      }
      const addonReload = /^\/addons\/([^/]+)\/reload$/.exec(pathname);
      if (addonReload && method === 'POST') {
        const body = await readBody(req);
        const result = await this.reloadAddon(decodeURIComponent(addonReload[1]), body);
        return sendJson(res, { ok: true, ...result });
      }
      const addonDel = /^\/addons\/([^/]+)$/.exec(pathname);
      if (addonDel && method === 'DELETE') {
        const result = await this.removeAddon(decodeURIComponent(addonDel[1]));
        return sendJson(res, { ok: true, ...result });
      }
      if (pathname === '/unexpose' && method === 'POST') {
        const body = await readBody(req);
        const result = await this.unexposeItem(body.name || body.target || '');
        return sendJson(res, { ok: true, ...result });
      }
      if (pathname === '/call' && method === 'POST') {
        const body = await readBody(req);
        const scope = body.cwd ? await resolveFolderScope({ cwd: body.cwd, connectDir: this.dataDir }) : null;
        const callParams = {
          target: body.target || null,
          capabilityId: body.capabilityId || null,
          arguments: body.arguments !== undefined ? body.arguments : body.args || {},
          device: body.device || null,
          deviceId: body.deviceId || null,
          approvalId: body.approvalId || null,
          caller: body.caller || null,
          scope,
        };
        if (body.waitMs !== undefined && body.waitMs !== null) {
          const { httpStatus, body: jobBody } = await this.startCallJob(callParams, { waitMs: body.waitMs });
          return sendJson(res, jobBody, httpStatus);
        }
        const executed = await this._executeResolvedCall(callParams);
        return sendJson(res, {
          ok: true,
          status: 'ok',
          target: executed.target,
          deviceId: executed.deviceId,
          capabilityId: executed.capabilityId,
          output: executed.output,
        });
      }
      const callPoll = /^\/calls\/([^/]+)$/.exec(pathname);
      if (callPoll && method === 'POST') {
        const body = await readBody(req);
        const result = await this.resumeCallJob(decodeURIComponent(callPoll[1]), body.approvalId, { waitMs: body.waitMs });
        return sendJson(res, result.body, result.httpStatus);
      }
      if (callPoll && method === 'GET') {
        const waitMs = Number(url.searchParams.get('waitMs') || 0);
        const { httpStatus, body: jobBody } = await this.getCallJob(decodeURIComponent(callPoll[1]), { waitMs });
        return sendJson(res, jobBody, httpStatus);
      }
      if (pathname === '/join' && method === 'POST') {
        return sendJson(res, await this.joinControlPlane(await readBody(req)));
      }
      if (pathname === '/control-plane/start' && method === 'POST') {
        const body = await readBody(req);
        const cpInfo = await this.ensureControlPlane({
          port: body.port !== undefined && body.port !== null ? Number(body.port) : 8899,
          host: body.host || '127.0.0.1',
          autoAllow: Boolean(body.autoAllow),
          allowFallbackPort: body.allowFallbackPort !== undefined ? Boolean(body.allowFallbackPort) : true,
          persistConfig: body.persistConfig !== false,
        });
        return sendJson(res, { ok: true, controlPlane: cpInfo, status: await this.getStatus() });
      }
      if (pathname === '/invite' && method === 'POST') {
        const body = await readBody(req);
        if (!this.controlPlane) {
          // Lazily promote a local-only daemon into a control-plane host on first invite.
          await this.ensureControlPlane({
            port: this._controlPlaneError?.port ?? 8899,
            host: this._controlPlaneError?.host ?? '127.0.0.1',
            autoAllow: Boolean(body.autoAllow),
            allowFallbackPort: true,
            persistConfig: true,
          });
        }
        const cpUrl = `http://${this.controlPlane.host === '0.0.0.0' ? '127.0.0.1' : this.controlPlane.host}:${this.controlPlane.port}`;
        const irohEp = this.net.irohEndpointId;
        // Check that the guest can use the invite before consuming a code or showing it.
        const httpJoinUrl = body.remoteInvite && (body.publicUrl || !irohEp)
          ? inviteAddress(body.publicUrl || cpUrl, { insecure: body.insecure === true }).origin
          : null;
        const invite = await this.controlPlane.createInvite(body);
        const ticket = irohEp ? encodeInviteTicket({ endpointId: irohEp, code: invite.code }) : null;
        return sendJson(
          res,
          {
            ok: true,
            controlPlaneUrl: cpUrl,
            ...(body.remoteInvite ? { httpJoinUrl } : {}),
            ...(ticket ? { ticket, irohEndpointId: irohEp } : {}),
            ...invite,
          },
          201,
        );
      }
      if (pathname === '/pins' && method === 'GET') {
        const cwd = url.searchParams.get('cwd') || '';
        const scope = cwd ? await resolveFolderScope({ cwd, connectDir: this.dataDir }) : null;
        let pins = this.listPins();
        if (scope) {
          // Filter global pins by folder scope so out-of-scope tools never leak, and include folder pins.
          pins = pins.filter((p) => isTargetAllowedByScope(scope, p.target));
          const seen = new Set(pins.map((p) => p.target.toLowerCase()));
          for (const rawPin of scope.pin || []) {
            try {
              const resolved = this.resolveTarget({ target: rawPin });
              if (!isTargetAllowedByScope(scope, resolved)) continue;
              if (!seen.has(resolved.target.toLowerCase())) {
                seen.add(resolved.target.toLowerCase());
                pins.push({ target: resolved.target, source: scope.source });
              }
            } catch {
              // Ignore unresolved folder pin if peer/add-on is currently offline
            }
          }
        }
        return sendJson(res, { ok: true, pins });
      }
      if (pathname === '/pins' && method === 'POST') {
        const body = await readBody(req);
        const pin = await this.pinCapability(body.target, { toolName: body.toolName || body.name || null });
        return sendJson(res, { ok: true, pin, pins: this.listPins() }, 201);
      }
      const pinDel = /^\/pins\/(.+)$/.exec(pathname);
      if (pinDel && method === 'DELETE') {
        const target = decodeURIComponent(pinDel[1]);
        const result = await this.unpinCapability(target);
        return sendJson(res, { ok: true, target, ...result, pins: this.listPins() });
      }
      const peerAction = /^\/peers\/([^/]+)\/(allow|revoke)$/.exec(pathname);
      if (peerAction && method === 'POST') {
        if (!this.controlPlane) {
          return sendJson(res, { ok: false, error: 'This machine is not hosting a local control plane.' }, 400);
        }
        const body = await readBody(req);
        const targetId = decodeURIComponent(peerAction[1]);
        const peer = peerAction[2] === 'allow'
          ? await this.controlPlane.allowPeer(targetId, {
            ...(body.only !== undefined || body.allowedCapabilities !== undefined
              ? { allowedCapabilities: body.only ?? body.allowedCapabilities }
              : {}),
            ...(body.peers !== undefined || body.allowedPeers !== undefined
              ? { allowedPeers: body.peers ?? body.allowedPeers }
              : {}),
          })
          : await this.controlPlane.revokePeer(targetId);
        return sendJson(res, { ok: true, peer });
      }
      if (pathname === '/approvals' && method === 'GET') {
        return sendJson(res, { ok: true, approvals: this.approvals.listPending(), rules: this.listApprovalRules() });
      }
      if (pathname === '/approvals/rules' && method === 'GET') {
        return sendJson(res, { ok: true, rules: this.listApprovalRules() });
      }
      const ruleDel = /^\/approvals\/rules\/([^/]+)$/.exec(pathname);
      if (ruleDel && method === 'DELETE') {
        const result = await this.removeApprovalRule(decodeURIComponent(ruleDel[1]));
        return sendJson(res, { ok: true, ...result, rules: this.listApprovalRules() });
      }
      const approvalAct = /^\/approvals\/([^/]+)\/(approve|deny)$/.exec(pathname);
      if (approvalAct && method === 'POST') {
        const id = decodeURIComponent(approvalAct[1]);
        const body = await readBody(req);
        const decision = approvalAct[2] === 'approve' ? 'approved' : 'denied';
        const resDec = this.approvals.resolve(id, decision);
        if (!resDec?.ok) return sendJson(res, { ok: false, error: resDec?.error || `Approval "${id}" not found.` }, resDec?.status || 404);
        let rule = null;
        const remember = String(body.remember || 'once').trim().toLowerCase();
        if (decision === 'approved' && (remember === 'session' || remember === 'always')) {
          const capId = resDec.approval?.detail?.capabilityId || resDec.approval?.target || '';
          const devId = resDec.approval?.detail?.remoteDeviceId || resDec.approval?.agentId || '*';
          if (capId) {
            const ttlMs = remember === 'session' ? (Number(body.ttlMs) || 60 * 60 * 1000) : null;
            rule = await this.addApprovalRule({ deviceId: devId, capabilityPattern: capId, ttlMs });
          }
        }
        return sendJson(res, { ok: true, approval: resDec.approval, ...(rule ? { rule } : {}) });
      }
      if (pathname === '/health-check' && method === 'POST') {
        await this.runHealthChecks();
        const services = [...this._services.values()].map((s) => ({
          id: s.id,
          addonId: s.addonId,
          status: s.status,
          lastHealthError: s.lastHealthError || null,
        }));
        return sendJson(res, { ok: true, services });
      }
      if (pathname === '/vault' && method === 'GET') {
        const items = (await this.vault.listMeta()).filter((m) => !isInternalVaultKey(m.key));
        return sendJson(res, { ok: true, items });
      }
      if (pathname === '/vault' && method === 'POST') {
        const body = await readBody(req);
        const key = String(body.key || '').trim();
        if (!key || isInternalVaultKey(key)) return sendJson(res, { ok: false, error: 'Invalid Vault key.' }, 400);
        await this.vault.set(key, String(body.value ?? ''), {
          type: body.type || 'api_key',
          description: body.description || '',
          ...(Array.isArray(body.allowedSinks) ? { allowedSinks: body.allowedSinks } : {}),
        });
        return sendJson(res, { ok: true, key }, 201);
      }
      const vaultDel = /^\/vault\/([^/]+)$/.exec(pathname);
      if (vaultDel && method === 'DELETE') {
        const key = decodeURIComponent(vaultDel[1]);
        if (isInternalVaultKey(key)) return sendJson(res, { ok: false, error: 'Reserved key.' }, 400);
        const deleted = await this.vault.delete(key);
        return sendJson(res, { ok: true, key, deleted });
      }
      if (pathname === '/rotate-key' && method === 'POST') {
        if (!this.controlPlane) {
          return sendJson(res, { ok: false, error: 'This machine is not hosting a local control plane.' }, 400);
        }
        const body = await readBody(req);
        const rotated = await this.controlPlane.rotateIssuerKey(body);
        return sendJson(res, { ok: true, ...rotated });
      }
      if (pathname === '/metrics' && method === 'GET') {
        return sendJson(res, {
          ok: true,
          controlPlane: this.controlPlane ? this.controlPlane.getMetrics() : null,
          addonsLoaded: this._loadedAddons.size,
          servicesExposed: this._services.size,
          capabilitiesRegistered: this._capabilities.size,
          pendingApprovals: this.approvals.listPending().length,
        });
      }
      if (pathname === '/activity' && method === 'GET') {
        const limit = Number(url.searchParams.get('limit') || 50);
        return sendJson(res, { ok: true, activity: this.pipeline.recentActivity(limit) });
      }
      if (pathname === '/shutdown' && method === 'POST') {
        sendJson(res, { ok: true, stopping: true });
        setImmediate(() => {
          this.stop().finally(() => process.exit(0));
        });
        return;
      }

      return sendJson(res, { ok: false, error: `Not found: ${method} ${pathname}` }, 404);
    } catch (err) {
      return sendJson(
        res,
        {
          ok: false,
          ...(err?.code === 'APPROVAL_REQUIRED' ? { status: 'approval_required' } : {}),
          code: err?.code || 'ERROR',
          error: String(err?.message || err),
          ...(err?.approvalId ? { approvalId: err.approvalId } : {}),
          ...(err?.key ? { key: err.key } : {}),
          ...(err?.signature ? { signature: err.signature } : {}),
          ...(err?.validationErrors ? { validationErrors: err.validationErrors } : {}),
          ...(err?.inputSchema ? { inputSchema: err.inputSchema } : {}),
          ...(err?.suggestions ? { suggestions: err.suggestions } : {}),
          ...(err?.deviceId ? { deviceId: err.deviceId } : {}),
          ...(err?.deviceName ? { deviceName: err.deviceName } : {}),
          ...(err?.ownerAction ? { ownerAction: err.ownerAction } : {}),
          ...(err?.nextStep ? { nextStep: err.nextStep } : {}),
        },
        Number(err?.status) || 400,
      );
    }
  }

  async stop() {
    if (this._healthTimer) {
      clearInterval(this._healthTimer);
      this._healthTimer = null;
    }
    for (const addonId of [...this._loadedAddons.keys()]) {
      await this._unloadAddon(addonId);
    }
    if (this._socketServer) {
      await new Promise((resolve) => this._socketServer.close(() => resolve()));
      this._socketServer = null;
    }
    if (process.platform !== 'win32') {
      await unlink(this.paths.socketPath).catch(() => {});
    }
    await unlink(this.paths.pidFile).catch(() => {});
    await this.approvals?.close?.();
    closeWorkspaceDbsInDir(this.paths.approvalsDir);
    await this.net.close();
    if (this.controlPlane) {
      await this.controlPlane.close();
    }
  }
}

/**
 * Zero-token 2-tool stdio MCP bridge (`loop connect mcp-stdio`) connecting any local AI agent
 * (Claude Desktop, Claude Code, Codex, Cursor, OpenCode, Pi) to the Loop Connect Unix socket (`0600`).
 */
export async function runCoreMcpStdio({ dataDir = defaultCoreDir(), autoStart } = {}) {
  const paths = corePaths(dataDir);
  return runLoopConnectMcpStdio({
    paths,
    socketRequest: coreSocketRequest,
    ...(autoStart !== undefined ? { autoStart } : {}),
  });
}
