// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// LoopNet: Generic Peer-to-Peer Stream Layer (`peer://<deviceId>/<serviceId>`).
//
// Exposes ONE protocol-agnostic primitive to Layer 0 & Add-ons:
//   - `expose(serviceId, handler)` / `unexpose(serviceId)`
//   - `dial(targetDeviceId, serviceId, { grant })` -> E2E-encrypted Duplex stream
//   - `httpFetch(targetDeviceId, serviceId, req)` -> HTTP/1.1 over LoopNet stream
//   - `peers()` / `directory()` / `onPeerChange(cb)` / `onDirectoryChange(cb)`
//
// Transport backends (transparently swappable with zero upper-layer changes):
//   1. Phase 1 (built-in pure Node): Direct LAN TCP fast-path + zero-knowledge
//      E2E-encrypted relay tunnel (`EncryptedMux` over `/net/relay`).
//   2. Phase 2 (drop-in native Rust `iroh` sidecar): Automatically activates when
//      the `loop-net` binary (native/loop-net/) is installed — giving direct QUIC +
//      UDP NAT hole-punching + stateless iroh-relay under the exact same API.

import { isLoopbackHostname } from '../policy/hosts.mjs';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { existsSync, statSync } from 'node:fs';
import { chmod, mkdir, readFile, writeFile } from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { Duplex } from 'node:stream';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';
import { atomicWriteFile } from '../base/json-file-store.mjs';
import { EncryptedMux, FrameDecoder, duplexToCarrier } from './crypto-channel.mjs';
import {
  attenuateGrant,
  deriveDeviceId,
  ed25519FromSeed,
  ed25519PublicKeyFromHex,
  ed25519Sign,
  extractEd25519RawPublicKeyHex,
  extractEd25519Seed,
  generateDeviceKeyPair,
  verifyGrant,
} from './grants.mjs';
import { sendHttpOverStream } from './http-over-stream.mjs';
import {
  FRAME_KIND_CONTROL,
  FRAME_KIND_TUNNEL,
  RELAY_UPGRADE_PROTOCOL,
  decodeTunnelPayload,
  encodeControlFrame,
  encodeTunnelFrame,
} from './relay-broker.mjs';

const LOOP_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const RECONNECT_MIN_MS = 1000;
const RECONNECT_MAX_MS = 15_000;
const DIRECT_DIAL_TIMEOUT_MS = 1500;
const GRANT_REFRESH_FALLBACK_MS = 4 * 60 * 1000;
const GRANT_REFRESH_RETRY_BASE_MS = 15_000;
const GRANT_REFRESH_RETRY_MAX_MS = 60_000;
const IROH_ENDPOINT_RE = /^[0-9a-f]{64}$/i;
export const INTERNAL_CP_SERVICE = '_loop.cp';

/** Encodes a self-contained P2P iroh invite ticket (`loop1_...`) that works across any NAT. */
export function encodeInviteTicket({ endpointId, code }) {
  const ep = String(endpointId || '').trim().toLowerCase();
  const cleanCode = String(code || '').trim().toUpperCase();
  if (!IROH_ENDPOINT_RE.test(ep)) throw new Error('Invalid iroh endpointId for invite ticket.');
  if (!cleanCode) throw new Error('Invite code is required for invite ticket.');
  return `loop1_${Buffer.from(JSON.stringify({ v: 1, ep, code: cleanCode }), 'utf8').toString('base64url')}`;
}

/** Returns true if `raw` looks like a `loop1_...` P2P invite ticket. */
export function isInviteTicket(raw) {
  return typeof raw === 'string' && raw.trim().startsWith('loop1_');
}

/** Decodes and validates a `loop1_...` P2P invite ticket into `{ controlPlaneUrl, endpointId, code }`. */
export function decodeInviteTicket(raw) {
  const s = String(raw || '').trim();
  if (!s.startsWith('loop1_')) {
    throw new Error('Invalid invite ticket (expected prefix "loop1_").');
  }
  let parsed;
  try {
    parsed = JSON.parse(Buffer.from(s.slice(6), 'base64url').toString('utf8'));
  } catch {
    throw new Error('Malformed Loop invite ticket.');
  }
  if (!parsed || parsed.v !== 1 || !IROH_ENDPOINT_RE.test(String(parsed.ep || '')) || !parsed.code) {
    throw new Error('Invalid or unsupported Loop invite ticket payload.');
  }
  const ep = String(parsed.ep).toLowerCase();
  const code = String(parsed.code).trim().toUpperCase();
  return {
    controlPlaneUrl: `iroh://${ep}`,
    endpointId: ep,
    code,
  };
}

/**
 * Enforces HTTPS-by-default for remote control planes (matching Agent Mesh's trust-root rule).
 * Loopback `http://` (`127.0.0.1`, `localhost`, `::1`) and Ed25519-pinned `iroh://<endpointId>`
 * are always allowed; remote `http://` is refused unless `{ insecure: true }` (`--insecure`).
 */
export function assertSafeControlPlaneUrl(rawUrl, { insecure = false } = {}) {
  const clean = String(rawUrl || '').trim().replace(/\/+$/, '');
  if (/^iroh:\/\//i.test(clean)) {
    const ep = clean.slice(7).toLowerCase();
    if (!IROH_ENDPOINT_RE.test(ep)) {
      throw new Error(`Invalid iroh:// control plane endpointId "${rawUrl}".`);
    }
    return `iroh://${ep}`;
  }
  let parsed;
  try {
    parsed = new URL(clean);
  } catch {
    throw new Error(`Invalid control plane URL "${rawUrl}".`);
  }
  if (parsed.protocol === 'https:') return clean;
  if (parsed.protocol !== 'http:') {
    throw new Error(`Control plane URL must use https://, iroh://, or http:// on loopback, got "${parsed.protocol}".`);
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const isLoopback = host === 'localhost' || host.endsWith('.localhost') || host === '127.0.0.1' || host === '::1';
  if (!isLoopback && !insecure) {
    throw new Error(
      `Refusing to trust remote plaintext control plane "${clean}". Use https://, or pass --insecure only on a private LAN/Tailscale network.`,
    );
  }
  return clean;
}

export function inviteAddress(raw, { insecure = false } = {}) {
  const url = new URL(raw);
  const validHost = /^[A-Za-z0-9.:[\]-]+$/.test(url.hostname);
  if (!validHost || !['http:', 'https:'].includes(url.protocol)
      || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    throw new Error('The invite URL must be an HTTP or HTTPS origin without credentials, a path, or a query.');
  }
  if (isLoopbackHostname(url.hostname) || ['0.0.0.0', '[::]'].includes(url.hostname)) {
    throw new Error('This address is only usable on the host. Install the native transport with `loop install-binary`, then restart Loop (`loop down && loop up`) to create a cross-NAT ticket. If using an HTTPS proxy, run `loop invite --public-url https://YOUR-HOST`. On a trusted private LAN, bind Loop to its private IP with `loop up --host <IP>` after stopping the host, then run `loop invite --insecure`.');
  }
  if (url.protocol === 'http:' && !insecure) {
    throw new Error('Use `loop invite --public-url https://YOUR-HOST`, or pass `--insecure` when inviting over a trusted private LAN.');
  }
  return url;
}

function isExistingFile(filePath) {
  try {
    return statSync(filePath).isFile();
  } catch {
    return false;
  }
}

/** Discovers the optional Phase 2 Rust `loop-net` (`iroh`) sidecar binary if installed. */
export function findIrohSidecarBinary({
  env = process.env,
  home = os.homedir(),
  platform = process.platform,
  arch = process.arch,
} = {}) {
  const explicit = String(env.LOOP_NET_BIN || '').trim();
  if (explicit && isExistingFile(explicit)) return explicit;

  const ext = platform === 'win32' ? '.exe' : '';
  const plainName = `loop-net${ext}`;
  const taggedName = `loop-net-${platform}-${arch}${ext}`;

  const candidates = [
    path.join(LOOP_ROOT, 'native', 'loop-net', 'target', 'release', plainName),
    path.join(LOOP_ROOT, 'native', 'loop-net', 'target', 'debug', plainName),
    path.join(LOOP_ROOT, 'bin', taggedName),
  ];

  if (home) {
    candidates.push(
      path.join(home, '.loop', 'bin', taggedName),
      path.join(home, '.loop', 'bin', plainName),
      path.join(home, '.local', 'bin', taggedName),
      path.join(home, '.local', 'bin', plainName),
    );
  }

  const pathEnv = String(env.PATH ?? env.Path ?? '');
  if (pathEnv) {
    const pathDelim = platform === 'win32' ? ';' : ':';
    for (const rawDir of pathEnv.split(pathDelim)) {
      const dir = platform === 'win32' ? rawDir.trim().replace(/^"(.*)"$/, '$1') : rawDir.trim();
      if (!dir) continue;
      candidates.push(path.join(dir, taggedName), path.join(dir, plainName));
    }
  }

  for (const p of candidates) {
    if (isExistingFile(p)) return p;
  }
  return null;
}

function safeIrohSocketPath(dataDir, name) {
  const preferred = path.join(dataDir, name);
  if (process.platform === 'win32' || Buffer.byteLength(preferred, 'utf8') <= 95) return preferred;
  const uid = typeof process.getuid === 'function' ? process.getuid() : 'u';
  const digest = createHash('sha256').update(`${dataDir}:${name}`, 'utf8').digest('hex').slice(0, 10);
  return `/tmp/ln-${uid}-${digest}.sock`;
}

const MAX_IROH_OPEN_HEADER_BYTES = 64 * 1024;

/**
 * Wraps a raw Duplex stream after consuming its 1-line Loop open header,
 * prepending any buffered leftover bytes seamlessly so zero payload bytes are lost.
 */
function prependBufferToDuplex(rawStream, leftover) {
  if (!leftover || leftover.length === 0) return rawStream;
  const wrapped = new Duplex({
    allowHalfOpen: true,
    read() {
      rawStream.resume();
    },
    write(chunk, enc, cb) {
      rawStream.write(chunk, enc, cb);
    },
    final(cb) {
      rawStream.end(cb);
    },
    destroy(err, cb) {
      rawStream.destroy(err);
      cb(err);
    },
  });
  wrapped.push(leftover);
  rawStream.on('data', (chunk) => {
    if (!wrapped.push(chunk)) rawStream.pause();
  });
  rawStream.once('end', () => wrapped.push(null));
  rawStream.once('error', (err) => wrapped.destroy(err));
  rawStream.once('close', () => {
    if (!wrapped.destroyed) wrapped.destroy();
  });
  return wrapped;
}

/**
 * Phase 2 Drop-in Transport Adapter for the dumb Rust `iroh` sidecar (`native/loop-net`).
 * `loop-net` handles ONLY raw QUIC dial/accept + NAT hole-punching + stateless relay;
 * Loop's 1-line JSON stream header (`serviceId`, `grant`, `callerDeviceId`) lives 100% here in Node.
 */
class IrohSidecarAdapter extends EventEmitter {
  constructor({ binaryPath, dataDir, keyFile = null, relayUrl = null, onIncomingStream }) {
    super();
    this.binaryPath = binaryPath;
    this.dataDir = dataDir;
    this.keyFile = keyFile;
    this.relayUrl = relayUrl || String(process.env.LOOP_IROH_RELAY_URL || '').trim() || null;
    this.onIncomingStream = onIncomingStream;
    this.controlSocketPath = safeIrohSocketPath(dataDir, 'iroh-ctrl.sock');
    this.endpointId = null;
    this._proc = null;
    this.ready = false;
  }

  async start() {
    await mkdir(this.dataDir, { recursive: true, mode: 0o700 });
    return new Promise((resolve, reject) => {
      let settled = false;
      const args = ['--data-dir', this.dataDir, '--control-sock', this.controlSocketPath];
      if (this.keyFile) args.push('--key-file', this.keyFile);
      if (this.relayUrl) args.push('--relay-url', this.relayUrl);
      const proc = spawn(this.binaryPath, args, {
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      this._proc = proc;
      let stdoutBuf = '';
      let stderrBuf = '';

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          this.stop().catch(() => {});
          reject(new Error(`loop-net iroh sidecar did not report ready within 8s.\n${stderrBuf.slice(-400)}`));
        }
      }, 8000);
      timer.unref?.();

      proc.stdout.on('data', (chunk) => {
        stdoutBuf += chunk.toString('utf8');
        let idx;
        while ((idx = stdoutBuf.indexOf('\n')) !== -1) {
          const line = stdoutBuf.slice(0, idx).trim();
          stdoutBuf = stdoutBuf.slice(idx + 1);
          if (!line) continue;
          try {
            const evt = JSON.parse(line);
            if (evt.event === 'ready' && evt.endpointId && !settled) {
              settled = true;
              clearTimeout(timer);
              this.endpointId = evt.endpointId;
              this.ready = true;
              resolve({ endpointId: this.endpointId });
            } else if (evt.event === 'incoming' && evt.streamSocket && evt.remoteEndpointId) {
              this._attachIncomingBridge(evt);
            }
          } catch {
            // Ignore non-JSON log lines
          }
        }
      });

      proc.stderr.on('data', (chunk) => {
        stderrBuf += chunk.toString('utf8');
      });

      proc.once('exit', (code) => {
        this.ready = false;
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error(`loop-net iroh sidecar exited (${code}): ${stderrBuf.slice(-400)}`));
        }
      });
    });
  }

  _attachIncomingBridge(evt) {
    const sock = net.createConnection({ path: evt.streamSocket, allowHalfOpen: true });
    let headerBuf = Buffer.alloc(0);
    let done = false;

    const timer = setTimeout(() => {
      if (!done) {
        done = true;
        sock.destroy();
      }
    }, 10_000);
    timer.unref?.();

    const onData = (chunk) => {
      if (done) return;
      headerBuf = headerBuf.length ? Buffer.concat([headerBuf, chunk]) : Buffer.from(chunk);
      const nl = headerBuf.indexOf(0x0a); // '\n'
      if (nl === -1) {
        if (headerBuf.length > MAX_IROH_OPEN_HEADER_BYTES) {
          done = true;
          clearTimeout(timer);
          sock.destroy();
        }
        return;
      }
      done = true;
      clearTimeout(timer);
      sock.off('data', onData);
      const line = headerBuf.subarray(0, nl).toString('utf8').trim();
      const leftover = headerBuf.subarray(nl + 1);
      headerBuf = Buffer.alloc(0);

      let header;
      try {
        header = JSON.parse(line);
      } catch {
        sock.destroy();
        return;
      }
      if (!header || typeof header.serviceId !== 'string' || !header.serviceId) {
        sock.destroy();
        return;
      }
      const stream = prependBufferToDuplex(sock, leftover);
      this.onIncomingStream(stream, {
        serviceId: header.serviceId,
        grant: header.grant || null,
        remoteDeviceId: header.callerDeviceId || null,
        remoteEndpointId: evt.remoteEndpointId,
        transport: 'iroh-quic',
      });
    };

    sock.on('data', onData);
    sock.once('error', () => {
      done = true;
      clearTimeout(timer);
      sock.destroy();
    });
  }

  async dial(targetEndpointId, serviceId, { grant = null, callerDeviceId = null, timeoutMs = 10_000 } = {}) {
    if (!this.ready) throw new Error('iroh sidecar is not ready.');
    const bridgeSockPath = safeIrohSocketPath(this.dataDir, `iroh-d-${randomBytes(6).toString('hex')}.sock`);
    const ctrl = net.createConnection(this.controlSocketPath);
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('iroh sidecar dial timed out.')), timeoutMs);
      timer.unref?.();
      ctrl.once('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
      ctrl.once('connect', () => {
        ctrl.write(
          `${JSON.stringify({
            cmd: 'dial',
            endpointId: targetEndpointId,
            bridgeSocket: bridgeSockPath,
          })}\n`,
        );
      });
      let lineBuf = '';
      ctrl.on('data', (chunk) => {
        lineBuf += chunk.toString('utf8');
        const nl = lineBuf.indexOf('\n');
        if (nl === -1) return;
        const resp = JSON.parse(lineBuf.slice(0, nl));
        clearTimeout(timer);
        ctrl.end();
        if (!resp.ok) reject(new Error(resp.error || 'iroh dial failed.'));
        else resolve(resp);
      });
    });
    const stream = net.createConnection({ path: bridgeSockPath, allowHalfOpen: true });
    await new Promise((resolve, reject) => {
      stream.once('connect', resolve);
      stream.once('error', reject);
    });
    // Node Layer 0 writes the 1-line Loop open header directly over the raw QUIC stream!
    stream.write(`${JSON.stringify({ serviceId, grant, callerDeviceId })}\n`);
    return stream;
  }

  async stop() {
    this.ready = false;
    if (this._proc && !this._proc.killed) {
      this._proc.kill('SIGTERM');
      this._proc = null;
    }
  }
}

/**
 * LoopNet — the Layer 0 Machine-to-Machine Network primitive.
 */
export class LoopNet extends EventEmitter {
  constructor({
    dataDir,
    deviceName = os.hostname(),
    enableDirectLan = true,
    directPort = 0,
    preferIroh = true,
    irohRelayUrl = null,
    transportMode = 'auto', // 'auto' | 'relay' | 'iroh'
  } = {}) {
    super();
    this.dataDir = dataDir;
    this.deviceName = deviceName;
    this._enableDirectLan = Boolean(enableDirectLan);
    this._directPort = directPort;
    this._preferIroh = Boolean(preferIroh);
    this._irohRelayUrl = irohRelayUrl;
    this._transportMode = transportMode;

    this._keyFilePath = path.join(dataDir, 'device.key');
    this._identityPath = path.join(dataDir, 'net-identity.json');
    this._pairingPath = path.join(dataDir, 'net-pairing.json');

    this.deviceId = null;
    this.publicKey = null;
    this.rawPublicKeyHex = null; // 64-hex raw Ed25519 pubkey === iroh EndpointId!
    this._privateKey = null;
    this._pairing = null; // { controlPlaneUrl, relayUrl, peerToken, issuerPublicKey, status, standingGrant }
    this._standingGrant = null;
    this._grantRefreshTimer = null;
    this._grantRefreshFailures = 0;

    this._exposed = new Map(); // serviceId -> handler(stream, ctx)
    this._serviceMeta = []; // published service descriptors
    this._peers = new Map(); // deviceId -> PeerInfo
    this._revokedPeers = new Set();
    this._directoryServices = [];

    // Active E2E peer sessions (keyed by remote deviceId)
    this._peerMuxes = new Map(); // remoteDeviceId -> EncryptedMux
    this._relayTunnels = new Map(); // sessionId -> { peerDeviceId, onData, onClose }

    // Direct LAN TCP server + control-plane relay socket
    this._directServer = null;
    this._directAddrs = [];
    this._relaySocket = null;
    this._relayConnected = false;
    this._reconnectTimer = null;
    this._reconnectDelay = RECONNECT_MIN_MS;
    this._closed = false;

    // Optional Phase 2 Rust iroh sidecar
    this._iroh = null;
    this.activeTransport = 'local';
  }

  async init() {
    await mkdir(this.dataDir, { recursive: true, mode: 0o700 });
    // Single unified 32-byte Ed25519 key shared by Node (deviceId + SignedGrant attenuation) AND Rust iroh (EndpointId).
    let kp;
    if (existsSync(this._keyFilePath)) {
      const seed = await readFile(this._keyFilePath);
      kp = ed25519FromSeed(seed);
    } else if (existsSync(this._identityPath)) {
      const id = JSON.parse(await readFile(this._identityPath, 'utf8'));
      const seed = extractEd25519Seed(id.privateKey);
      kp = ed25519FromSeed(seed);
      await writeFile(this._keyFilePath, kp.seed, { mode: 0o600 });
      await chmod(this._keyFilePath, 0o600).catch(() => {});
    } else {
      kp = generateDeviceKeyPair();
      await writeFile(this._keyFilePath, kp.seed, { mode: 0o600 });
      await chmod(this._keyFilePath, 0o600).catch(() => {});
    }
    this.deviceId = kp.deviceId;
    this.publicKey = kp.publicKey;
    this.rawPublicKeyHex = kp.rawPublicKeyHex;
    this._privateKey = kp.privateKey;

    if (existsSync(this._pairingPath)) {
      this._pairing = JSON.parse(await readFile(this._pairingPath, 'utf8'));
      if (this._pairing?.standingGrant) {
        this._setStandingGrant(this._pairing.standingGrant);
      }
    }

    // Start direct LAN E2E listener if enabled (allows instant local-network peer connections).
    if (this._enableDirectLan) {
      await this._startDirectListener();
    }

    // Phase 2 drop-in: activate dumb Rust iroh sidecar sharing the EXACT SAME 32-byte Ed25519 key!
    if (this._transportMode !== 'relay' && this._preferIroh) {
      const irohBin = findIrohSidecarBinary();
      if (irohBin) {
        const sidecar = new IrohSidecarAdapter({
          binaryPath: irohBin,
          dataDir: path.join(this.dataDir, 'iroh'),
          keyFile: this._keyFilePath,
          relayUrl: this._irohRelayUrl,
          onIncomingStream: (stream, meta) => this._dispatchIncomingStream(stream, meta),
        });
        try {
          await sidecar.start();
          if (sidecar.endpointId !== this.rawPublicKeyHex) {
            await sidecar.stop();
            throw new Error(`iroh EndpointId mismatch (${sidecar.endpointId} !== ${this.rawPublicKeyHex}).`);
          }
          this._iroh = sidecar;
          this.activeTransport = 'iroh-quic';
        } catch {
          // Fall back cleanly to Phase 1 E2E relay + direct LAN transport
          this._iroh = null;
        }
      }
    }

    return this;
  }

  _setStandingGrant(token) {
    if (typeof token !== 'string' || !token) return;
    this._standingGrant = token;
    this._grantRefreshFailures = 0;
    if (this._pairing) {
      this._pairing.standingGrant = token;
      atomicWriteFile(this._pairingPath, `${JSON.stringify(this._pairing, null, 2)}\n`, { mode: 0o600 }).catch(() => {});
    }
    this._scheduleStandingGrantRefresh();
  }

  _scheduleStandingGrantRefresh(retryDelayMs = null) {
    if (this._grantRefreshTimer) {
      clearTimeout(this._grantRefreshTimer);
      this._grantRefreshTimer = null;
    }
    if (this._closed || !this._pairing || this._pairing.status !== 'allowed') return;
    if (retryDelayMs === null && !this._standingGrant) return;
    let delayMs;
    if (typeof retryDelayMs === 'number' && Number.isFinite(retryDelayMs) && retryDelayMs >= 0) {
      delayMs = retryDelayMs;
    } else {
      // Parse root exp to schedule background refresh at ~50% remaining TTL (minimum 2s).
      delayMs = GRANT_REFRESH_FALLBACK_MS;
      try {
        const rootEnc = this._standingGrant.split('~')[0].split('.')[0];
        const payload = JSON.parse(Buffer.from(rootEnc, 'base64url').toString('utf8'));
        if (typeof payload.exp === 'number') {
          delayMs = Math.max(2_000, Math.floor((payload.exp - Date.now()) * 0.5));
        }
      } catch {
        // Fallback to 4m (matching 10-min standing grant TTL)
      }
    }
    this._grantRefreshTimer = setTimeout(() => {
      this._grantRefreshTimer = null;
      this.refreshStandingGrant()
        .then(() => {
          this._grantRefreshFailures = 0;
        })
        .catch(() => {
          if (this._closed || !this._pairing || this._pairing.status !== 'allowed') return;
          this._grantRefreshFailures += 1;
          const backoffMs = Math.min(
            GRANT_REFRESH_RETRY_MAX_MS,
            GRANT_REFRESH_RETRY_BASE_MS * (2 ** (this._grantRefreshFailures - 1)),
          );
          this._scheduleStandingGrantRefresh(backoffMs);
        });
    }, delayMs);
    this._grantRefreshTimer.unref?.();
  }

  get irohEndpointId() {
    return this._iroh?.endpointId || null;
  }

  /** Sends an HTTP/1.1 JSON request to the control plane over https/http OR an iroh-quic `_loop.cp` stream. */
  async _cpFetch(reqPath, { method = 'GET', headers = {}, body = null, baseUrl = null, timeoutMs = 15_000 } = {}) {
    const targetBase = String(baseUrl || this._pairing?.controlPlaneUrl || '').trim();
    if (!targetBase) throw new Error('No control plane URL configured.');

    if (targetBase.startsWith('iroh://')) {
      if (!this._iroh?.ready) {
        throw new Error(
          'Cannot connect to an iroh:// invite ticket because the loop-net (iroh) binary is not active on this machine.',
        );
      }
      const ep = targetBase.slice(7);
      const stream = await this._iroh.dial(ep, INTERNAL_CP_SERVICE, {
        callerDeviceId: this.deviceId,
        timeoutMs,
      });
      const res = await sendHttpOverStream(stream, {
        method,
        path: reqPath,
        headers,
        body,
        timeoutMs,
      });
      return {
        ok: res.status >= 200 && res.status < 300,
        status: res.status,
        json: async () => res.json(),
        text: async () => res.text(),
      };
    }

    return fetch(`${targetBase}${reqPath}`, {
      method,
      headers,
      ...(body !== null && body !== undefined
        ? { body: typeof body === 'string' ? body : JSON.stringify(body) }
        : {}),
    });
  }

  async refreshStandingGrant() {
    if (!this._pairing || this._pairing.status !== 'allowed') return null;
    const res = await this._cpFetch('/net/refresh-grant', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${this._pairing.peerToken}`,
      },
      body: '{}',
    });
    const data = await res.json();
    if (!res.ok || !data.ok || !data.standingGrant) {
      throw new Error(data.error || `Failed to refresh standing grant (${res.status}).`);
    }
    this._grantRefreshFailures = 0;
    this._setStandingGrant(data.standingGrant);
    return data.standingGrant;
  }

  async _startDirectListener() {
    this._directServer = net.createServer((socket) => {
      socket.setNoDelay(true);
      const mux = new EncryptedMux({
        role: 'responder',
        localDeviceId: this.deviceId,
        localPublicKey: this.publicKey,
        localPrivateKey: this._privateKey,
        carrier: duplexToCarrier(socket),
      });
      mux.on('stream', (stream, meta) => {
        this._dispatchIncomingStream(stream, { ...meta, transport: 'direct-lan' });
      });
      mux.waitReady()
        .then(({ remoteDeviceId }) => {
          // Ensure peer is allowed if paired with a control plane.
          if (this._pairing && !this._peers.has(remoteDeviceId) && remoteDeviceId !== this.deviceId) {
            mux.close(new Error('Peer is not in allowed directory.'));
            return;
          }
          if (!this._peerMuxes.has(remoteDeviceId)) {
            this._peerMuxes.set(remoteDeviceId, mux);
          }
        })
        .catch(() => mux.close());
      mux.once('close', () => {
        if (mux.remoteDeviceId && this._peerMuxes.get(mux.remoteDeviceId) === mux) {
          this._peerMuxes.delete(mux.remoteDeviceId);
        }
      });
    });

    await new Promise((resolve, reject) => {
      this._directServer.once('error', reject);
      this._directServer.listen(this._directPort, '0.0.0.0', () => {
        this._directServer.off('error', reject);
        resolve();
      });
    });

    const addr = this._directServer.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const addrs = [];
    if (port > 0) {
      addrs.push(`127.0.0.1:${port}`);
      const ifaces = os.networkInterfaces();
      for (const list of Object.values(ifaces)) {
        for (const info of list || []) {
          if (info.family === 'IPv4' && !info.internal && info.address) {
            addrs.push(`${info.address}:${port}`);
          }
        }
      }
    }
    this._directAddrs = [...new Set(addrs)].slice(0, 8);
  }

  get pairing() {
    return this._pairing ? {
      controlPlaneUrl: this._pairing.controlPlaneUrl,
      relayUrl: this._pairing.relayUrl || null,
      status: this._pairing.status,
      issuerPublicKey: this._pairing.issuerPublicKey,
      connected: this._relayConnected,
    } : null;
  }

  get issuerPublicKey() {
    return this._pairing?.issuerPublicKey || null;
  }

  /** All currently trusted control-plane Ed25519 issuer public keys (supports zero-downtime key rotation). */
  get issuerPublicKeys() {
    if (!this._pairing) return [];
    const list = Array.isArray(this._pairing.issuerPublicKeys) ? this._pairing.issuerPublicKeys : [];
    const merged = [...new Set([...list, ...(this._pairing.issuerPublicKey ? [this._pairing.issuerPublicKey] : [])])];
    return merged.filter((k) => typeof k === 'string' && k.trim());
  }

  /** Updates the stored local pairing URL when an in-process control plane binds on a new fallback port. */
  async updateControlPlaneUrl(controlPlaneUrl) {
    if (!this._pairing) return;
    const cleanUrl = assertSafeControlPlaneUrl(controlPlaneUrl, { insecure: true });
    if (this._pairing.controlPlaneUrl === cleanUrl) return;
    this._pairing.controlPlaneUrl = cleanUrl;
    await atomicWriteFile(this._pairingPath, `${JSON.stringify(this._pairing, null, 2)}\n`, { mode: 0o600 });
    await chmod(this._pairingPath, 0o600).catch(() => {});
  }

  /** Enrolls this machine into a Loop Control Plane using an invite code. */
  async join({ controlPlaneUrl, code, deviceName = this.deviceName, insecure = false }) {
    if (!this.deviceId) await this.init();
    const cleanUrl = assertSafeControlPlaneUrl(controlPlaneUrl, { insecure });
    const cleanCode = String(code || '').trim().toUpperCase();
    const challengeMs = Date.now();
    const challenge = `loop-net-join:${this.deviceId}:${cleanCode}:${challengeMs}`;
    const signature = ed25519Sign(this._privateKey, challenge);

    const res = await this._cpFetch('/net/join', {
      baseUrl: cleanUrl,
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: {
        code: cleanCode,
        deviceName,
        publicKey: this.publicKey,
        signature,
        challengeMs,
        directAddrs: this._directAddrs,
        irohEndpointId: this._iroh?.endpointId || null,
      },
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      throw new Error(data.error || `Join failed (${res.status}).`);
    }

    let rawRelayUrl = typeof data.relayUrl === 'string' && data.relayUrl.trim() ? data.relayUrl.trim() : null;
    if (!rawRelayUrl) {
      try {
        const infoRes = await this._cpFetch('/net/info', { baseUrl: cleanUrl, timeoutMs: 5_000 });
        if (infoRes.ok) {
          const info = await infoRes.json();
          if (typeof info?.relayUrl === 'string' && info.relayUrl.trim()) {
            rawRelayUrl = info.relayUrl.trim();
          }
        }
      } catch {
        // Best-effort /net/info discovery when /net/join omits relayUrl
      }
    }
    const resolvedRelayUrl = rawRelayUrl ? assertSafeControlPlaneUrl(rawRelayUrl, { insecure }) : null;

    this._pairing = {
      controlPlaneUrl: cleanUrl,
      ...(resolvedRelayUrl ? { relayUrl: resolvedRelayUrl } : {}),
      ...(insecure ? { insecure: true } : {}),
      peerToken: data.peerToken,
      issuerPublicKey: data.issuerPublicKey,
      issuerPublicKeys: Array.isArray(data.issuerPublicKeys) && data.issuerPublicKeys.length
        ? data.issuerPublicKeys
        : [data.issuerPublicKey],
      issuerFingerprint: data.issuerFingerprint,
      status: data.status,
      deviceName: data.name,
      ...(data.standingGrant ? { standingGrant: data.standingGrant } : {}),
    };
    if (data.standingGrant) {
      this._standingGrant = data.standingGrant;
    }
    await atomicWriteFile(this._pairingPath, `${JSON.stringify(this._pairing, null, 2)}\n`, { mode: 0o600 });
    try {
      await chmod(this._pairingPath, 0o600);
    } catch {
      // Best-effort
    }
    this._scheduleStandingGrantRefresh();

    await this.connectRelay({ insecure });
    return {
      deviceId: this.deviceId,
      name: data.name,
      status: data.status,
      controlPlaneUrl: cleanUrl,
      ...(resolvedRelayUrl ? { relayUrl: resolvedRelayUrl } : {}),
      transport: this.activeTransport,
    };
  }

  async _discoverExternalRelayUrl({ insecure = false, timeoutMs = 5_000 } = {}) {
    if (!this._pairing?.controlPlaneUrl) return null;
    let rawRelayUrl = null;
    try {
      const res = await this._cpFetch('/net/info', { timeoutMs });
      if (res.ok) {
        const info = await res.json();
        if (typeof info?.relayUrl === 'string' && info.relayUrl.trim()) {
          rawRelayUrl = info.relayUrl.trim();
        }
      }
    } catch {
      return null;
    }
    if (!rawRelayUrl) return null;
    return assertSafeControlPlaneUrl(rawRelayUrl, { insecure: Boolean(insecure || this._pairing.insecure) });
  }

  /** Connects the outbound framed relay/control socket to the paired Relay or Control Plane (TCP/TLS or iroh-quic). */
  async connectRelay({ handshakeTimeoutMs = 5_000, insecure = false } = {}) {
    if (!this._pairing || this._closed) return false;
    if (this._relayConnected && this._relaySocket) return true;

    const targetUrl = String(this._pairing.relayUrl || this._pairing.controlPlaneUrl || '');
    try {
      return await this._connectRelayUrl(targetUrl, { handshakeTimeoutMs });
    } catch (err) {
      // If a control-only node rejected /net/relay with 404 and no external relayUrl was cached yet,
      // discover relayUrl from /net/info, validate it, persist it, and connect there.
      if (!this._pairing?.relayUrl && err?.httpStatus === 404 && !this._closed) {
        const discovered = await this._discoverExternalRelayUrl({ insecure, timeoutMs: handshakeTimeoutMs });
        if (discovered && discovered !== targetUrl) {
          this._pairing.relayUrl = discovered;
          await atomicWriteFile(this._pairingPath, `${JSON.stringify(this._pairing, null, 2)}\n`, { mode: 0o600 }).catch(() => {});
          return this._connectRelayUrl(discovered, { handshakeTimeoutMs });
        }
      }
      throw err;
    }
  }

  async _connectRelayUrl(targetBaseUrl, { handshakeTimeoutMs = 5_000 } = {}) {
    const cpUrl = String(targetBaseUrl || '');
    const isIrohCp = cpUrl.startsWith('iroh://');
    let preConnectedSocket = null;
    let hostHeader = 'iroh.loop';

    if (isIrohCp) {
      if (!this._iroh?.ready) {
        throw new Error('Cannot connect to iroh:// control plane: loop-net (iroh) is not active.');
      }
      preConnectedSocket = await this._iroh.dial(cpUrl.slice(7), INTERNAL_CP_SERVICE, {
        callerDeviceId: this.deviceId,
        timeoutMs: handshakeTimeoutMs,
      });
    } else {
      const url = new URL('/net/relay', cpUrl);
      hostHeader = url.host;
    }

    return new Promise((resolve, reject) => {
      let settled = false;
      let socket;
      if (preConnectedSocket) {
        socket = preConnectedSocket;
      } else {
        const url = new URL('/net/relay', cpUrl);
        const isTls = url.protocol === 'https:';
        const port = Number(url.port) || (isTls ? 443 : 80);
        socket = isTls
          ? tls.connect({
            host: url.hostname,
            port,
            ...(net.isIP(url.hostname) ? {} : { servername: url.hostname }),
          })
          : net.connect({ host: url.hostname, port });
        socket.setNoDelay(true);
      }

      let handshakeTimer = null;
      const finish = (ok, val) => {
        if (settled) return;
        settled = true;
        if (handshakeTimer) {
          clearTimeout(handshakeTimer);
          handshakeTimer = null;
        }
        if (ok) resolve(val);
        else reject(val);
      };

      if (handshakeTimeoutMs > 0) {
        handshakeTimer = setTimeout(() => {
          const err = Object.assign(
            new Error(`Relay handshake timed out after ${handshakeTimeoutMs}ms (${hostHeader}).`),
            { code: 'RELAY_HANDSHAKE_TIMEOUT' },
          );
          socket.destroy();
          finish(false, err);
        }, handshakeTimeoutMs);
        handshakeTimer.unref?.();
      }

      let headerBuf = Buffer.alloc(0);
      let upgraded = false;
      let decoder = null;

      const onInitialData = (chunk) => {
        if (upgraded) {
          decoder.push(chunk);
          return;
        }
        headerBuf = headerBuf.length ? Buffer.concat([headerBuf, chunk]) : Buffer.from(chunk);
        const marker = headerBuf.indexOf('\r\n\r\n');
        if (marker === -1) return;
        const headText = headerBuf.subarray(0, marker).toString('utf8');
        const rest = headerBuf.subarray(marker + 4);
        headerBuf = Buffer.alloc(0);

        if (!headText.startsWith('HTTP/1.1 101 ')) {
          const statusLine = headText.split('\r\n')[0];
          const statusMatch = /^HTTP\/\d+\.\d+\s+(\d{3})/.exec(statusLine);
          const err = Object.assign(
            new Error(`Relay upgrade refused: ${statusLine}`),
            statusMatch ? { httpStatus: Number(statusMatch[1]) } : {},
          );
          socket.destroy();
          finish(false, err);
          return;
        }

        upgraded = true;
        this._relaySocket = socket;
        this._relayConnected = true;
        this._reconnectDelay = RECONNECT_MIN_MS;
        if (!this._iroh) this.activeTransport = 'e2e-relay';

        decoder = new FrameDecoder(
          (frame) => this._onRelayFrame(frame),
          () => socket.destroy(),
        );
        if (rest.length > 0) decoder.push(rest);

        finish(true, true);

        // Re-publish current services once connected.
        if (this._serviceMeta.length > 0 && this._pairing?.status === 'allowed') {
          this.publishServices(this._serviceMeta).catch(() => {});
        }
      };

      const sendUpgrade = () => {
        socket.write(
          `GET /net/relay HTTP/1.1\r\nHost: ${hostHeader}\r\nConnection: Upgrade\r\nUpgrade: ${RELAY_UPGRADE_PROTOCOL}\r\nAuthorization: Bearer ${this._pairing.peerToken}\r\n\r\n`,
        );
      };

      socket.on('data', onInitialData);
      if (preConnectedSocket) {
        sendUpgrade();
      } else {
        socket.once('connect', sendUpgrade);
      }

      socket.once('error', (err) => {
        finish(false, err);
      });

      socket.once('close', () => {
        finish(false, new Error('Relay socket closed before upgrade completed.'));
        const wasConnected = this._relayConnected;
        if (this._relaySocket === socket) {
          this._relaySocket = null;
          this._relayConnected = false;
        }
        // Fail any active relay tunnels cleanly.
        for (const [, tunnel] of this._relayTunnels) {
          tunnel.onClose?.(new Error('Relay connection dropped.'));
        }
        this._relayTunnels.clear();
        if (wasConnected && !this._closed && this._pairing?.status !== 'revoked') {
          this._scheduleReconnect();
        }
      });
    });
  }

  _scheduleReconnect() {
    if (this._reconnectTimer || this._closed || !this._pairing) return;
    const delay = this._reconnectDelay;
    this._reconnectDelay = Math.min(RECONNECT_MAX_MS, Math.round(delay * 1.8));
    this._reconnectTimer = setTimeout(() => {
      this._reconnectTimer = null;
      this.connectRelay().catch(() => this._scheduleReconnect());
    }, delay);
    this._reconnectTimer.unref?.();
  }

  _onRelayFrame(frame) {
    if (!frame || frame.length < 1) return;
    const kind = frame.readUInt8(0);
    const body = frame.subarray(1);

    if (kind === FRAME_KIND_CONTROL) {
      let msg;
      try {
        msg = JSON.parse(body.toString('utf8'));
      } catch {
        return;
      }
      if (msg.type === 'ping') {
        this._relaySocket?.write(encodeControlFrame({ type: 'pong', ts: Date.now() }));
        return;
      }
      if (msg.type === 'keys_rotated') {
        if (this._pairing) {
          if (msg.issuerPublicKey) this._pairing.issuerPublicKey = msg.issuerPublicKey;
          if (Array.isArray(msg.issuerPublicKeys) && msg.issuerPublicKeys.length) {
            this._pairing.issuerPublicKeys = msg.issuerPublicKeys;
          }
          if (msg.issuerFingerprint) this._pairing.issuerFingerprint = msg.issuerFingerprint;
        }
        if (msg.standingGrant) this._setStandingGrant(msg.standingGrant);
        else if (this._pairing) {
          atomicWriteFile(this._pairingPath, `${JSON.stringify(this._pairing, null, 2)}\n`, { mode: 0o600 }).catch(() => {});
        }
        this.emit('keysRotated', { issuerPublicKeys: this.issuerPublicKeys });
        return;
      }
      if (msg.type === 'grant_update') {
        if (msg.status && this._pairing) this._pairing.status = msg.status;
        if (msg.standingGrant) this._setStandingGrant(msg.standingGrant);
        return;
      }
      if (msg.type === 'welcome' || msg.type === 'directory_update') {
        const prevStatus = this._pairing?.status;
        if (msg.status && this._pairing) {
          this._pairing.status = msg.status;
        } else if (msg.event === 'peer_allowed' && msg.deviceId === this.deviceId && this._pairing) {
          this._pairing.status = 'allowed';
        }
        if (Array.isArray(msg.issuerPublicKeys) && msg.issuerPublicKeys.length && this._pairing) {
          this._pairing.issuerPublicKeys = msg.issuerPublicKeys;
        }
        if (msg.issuerPublicKey && this._pairing) {
          this._pairing.issuerPublicKey = msg.issuerPublicKey;
        }
        if (msg.standingGrant) {
          this._setStandingGrant(msg.standingGrant);
        }
        if (msg.event === 'peer_revoked' && msg.deviceId) {
          this._revokedPeers.add(msg.deviceId);
        } else if (msg.event === 'peer_allowed' && msg.deviceId) {
          this._revokedPeers.delete(msg.deviceId);
        }
        if (prevStatus !== 'allowed' && this._pairing?.status === 'allowed' && this._serviceMeta.length > 0) {
          this.publishServices(this._serviceMeta).catch(() => {});
        }
        this._applyDirectorySnapshot(msg.peers || [], msg.services || [], msg.event || msg.type);
        return;
      }
      if (msg.type === 'revoked') {
        if (this._pairing) this._pairing.status = 'revoked';
        this._standingGrant = null;
        this.emit('peerChange', { event: 'revoked', deviceId: this.deviceId, reason: msg.reason });
        this._relaySocket?.destroy();
        return;
      }
      if (msg.type === 'tunnel_open' && msg.sessionId && msg.fromDeviceId) {
        this._acceptRelayTunnel(msg.sessionId, msg.fromDeviceId, msg.fromPublicKey);
        return;
      }
      if ((msg.type === 'tunnel_close' || msg.type === 'tunnel_error') && msg.sessionId) {
        const tunnel = this._relayTunnels.get(msg.sessionId);
        if (tunnel) {
          this._relayTunnels.delete(msg.sessionId);
          tunnel.onClose?.(new Error(msg.error || msg.reason || 'Remote peer closed tunnel.'));
        }
      }
      return;
    }

    if (kind === FRAME_KIND_TUNNEL) {
      const parsed = decodeTunnelPayload(body);
      if (!parsed) return;
      const tunnel = this._relayTunnels.get(parsed.sessionId);
      if (tunnel && tunnel.peerDeviceId === parsed.peerDeviceId) {
        tunnel.onData?.(parsed.data);
      }
    }
  }

  _applyDirectorySnapshot(peersList, servicesList, event) {
    this._peers.clear();
    for (const p of peersList) {
      this._peers.set(p.deviceId, p);
    }
    this._directoryServices = servicesList;

    // Immediately drop E2E muxes to any peer that was revoked / removed from allowed directory!
    for (const [remoteId, mux] of this._peerMuxes) {
      if (!this._peers.has(remoteId)) {
        mux.close(new Error('Peer removed from allowed Loop directory.'));
        this._peerMuxes.delete(remoteId);
      }
    }

    this.emit('peerChange', { event, peers: peersList });
    this.emit('directoryChange', { event, peers: peersList, services: servicesList });
  }

  _createRelayCarrier(sessionId, peerDeviceId) {
    const entry = { peerDeviceId, onData: null, onClose: null };
    this._relayTunnels.set(sessionId, entry);
    return {
      send: (buf) => {
        if (!this._relaySocket || !this._relayConnected) {
          throw new Error('Not connected to Loop relay.');
        }
        this._relaySocket.write(encodeTunnelFrame(sessionId, peerDeviceId, buf));
      },
      close: () => {
        if (this._relayTunnels.delete(sessionId)) {
          try {
            this._relaySocket?.write(encodeControlFrame({ type: 'tunnel_close', sessionId, toDeviceId: peerDeviceId }));
          } catch {
            // Ignore
          }
        }
      },
      onData: (fn) => {
        entry.onData = fn;
      },
      onClose: (fn) => {
        entry.onClose = fn;
      },
    };
  }

  _acceptRelayTunnel(sessionId, fromDeviceId, fromPublicKey) {
    const carrier = this._createRelayCarrier(sessionId, fromDeviceId);
    const mux = new EncryptedMux({
      role: 'responder',
      localDeviceId: this.deviceId,
      localPublicKey: this.publicKey,
      localPrivateKey: this._privateKey,
      expectedRemoteDeviceId: fromDeviceId,
      expectedRemotePublicKey: fromPublicKey || this._peers.get(fromDeviceId)?.publicKey || null,
      carrier,
    });
    mux.on('stream', (stream, meta) => {
      this._dispatchIncomingStream(stream, { ...meta, transport: 'e2e-relay' });
    });
    mux.waitReady()
      .then(() => {
        if (!this._peerMuxes.has(fromDeviceId)) {
          this._peerMuxes.set(fromDeviceId, mux);
        }
      })
      .catch(() => mux.close());
    mux.once('close', () => {
      if (this._peerMuxes.get(fromDeviceId) === mux) {
        this._peerMuxes.delete(fromDeviceId);
      }
    });
  }

  async _getOrConnectPeerMux(targetDeviceId) {
    const existing = this._peerMuxes.get(targetDeviceId);
    if (existing && !existing.closed) {
      await existing.waitReady();
      return existing;
    }
    const peer = this._peers.get(targetDeviceId);
    if (!peer) {
      throw new Error(`Peer "${targetDeviceId}" is not in your allowed Loop directory.`);
    }

    // Fast path: try direct LAN TCP + E2E encryption first if peer advertised directAddrs.
    if (this._transportMode !== 'relay' && Array.isArray(peer.directAddrs) && peer.directAddrs.length > 0) {
      for (const addr of peer.directAddrs) {
        const [host, portStr] = addr.split(':');
        const port = Number.parseInt(portStr, 10);
        if (!host || !port) continue;
        try {
          const sock = await new Promise((resolve, reject) => {
            const s = net.connect({ host, port });
            s.setNoDelay(true);
            const timer = setTimeout(() => {
              s.destroy();
              reject(new Error('Direct LAN dial timed out.'));
            }, DIRECT_DIAL_TIMEOUT_MS);
            timer.unref?.();
            s.once('connect', () => {
              clearTimeout(timer);
              resolve(s);
            });
            s.once('error', (err) => {
              clearTimeout(timer);
              reject(err);
            });
          });
          const mux = new EncryptedMux({
            role: 'initiator',
            localDeviceId: this.deviceId,
            localPublicKey: this.publicKey,
            localPrivateKey: this._privateKey,
            expectedRemoteDeviceId: targetDeviceId,
            expectedRemotePublicKey: peer.publicKey,
            carrier: duplexToCarrier(sock),
          });
          mux.on('stream', (stream, meta) => {
            this._dispatchIncomingStream(stream, { ...meta, transport: 'direct-lan' });
          });
          await mux.waitReady();
          this._peerMuxes.set(targetDeviceId, mux);
          mux.once('close', () => {
            if (this._peerMuxes.get(targetDeviceId) === mux) this._peerMuxes.delete(targetDeviceId);
          });
          return mux;
        } catch {
          // Direct LAN unreachable; continue trying next address / relay fallback
        }
      }
    }

    // Relay fallback: zero-knowledge E2E-encrypted tunnel through the stateless relay!
    if (!this._relayConnected || !this._relaySocket) {
      await this.connectRelay();
    }
    const sessionId = `tun_${randomBytes(10).toString('hex')}`;
    const carrier = this._createRelayCarrier(sessionId, targetDeviceId);
    this._relaySocket.write(encodeControlFrame({ type: 'tunnel_open', sessionId, toDeviceId: targetDeviceId }));

    const mux = new EncryptedMux({
      role: 'initiator',
      localDeviceId: this.deviceId,
      localPublicKey: this.publicKey,
      localPrivateKey: this._privateKey,
      expectedRemoteDeviceId: targetDeviceId,
      expectedRemotePublicKey: peer.publicKey,
      carrier,
    });
    mux.on('stream', (stream, meta) => {
      this._dispatchIncomingStream(stream, { ...meta, transport: 'e2e-relay' });
    });
    await mux.waitReady();
    this._peerMuxes.set(targetDeviceId, mux);
    mux.once('close', () => {
      if (this._peerMuxes.get(targetDeviceId) === mux) this._peerMuxes.delete(targetDeviceId);
    });
    return mux;
  }

  _dispatchIncomingStream(stream, meta) {
    const serviceId = meta?.serviceId;
    const handler = this._exposed.get(serviceId);
    if (!handler) {
      stream.destroy(new Error(`Service "${serviceId}" is not exposed on this machine.`));
      return;
    }

    // Unified Ed25519 identity: for iroh-quic, remoteEndpointId IS the peer's raw 32-byte Ed25519 public key!
    // No directory lookup table required for cryptographic channel binding.
    let remoteDeviceId = meta.remoteDeviceId || null;
    let remotePublicKey = meta.remotePublicKey || null;
    if (meta.transport === 'iroh-quic') {
      if (!meta.remoteEndpointId) {
        stream.destroy(new Error('Missing authenticated iroh remoteEndpointId.'));
        return;
      }
      try {
        remotePublicKey = ed25519PublicKeyFromHex(meta.remoteEndpointId);
        const derivedId = deriveDeviceId(remotePublicKey);
        if (remoteDeviceId && remoteDeviceId !== derivedId) {
          stream.destroy(new Error('iroh peer deviceId mismatch.'));
          return;
        }
        remoteDeviceId = derivedId;
      } catch (err) {
        stream.destroy(new Error(`Invalid iroh peer key: ${err.message}`));
        return;
      }
    }

    // Reject immediately if peer was revoked (or removed from allowed directory).
    if (remoteDeviceId && this._revokedPeers.has(remoteDeviceId)) {
      stream.destroy(new Error(`Peer "${remoteDeviceId}" has been revoked.`));
      return;
    }

    // Bootstrap / control-plane tunnel (`_loop.cp`) over iroh-quic: the Control Plane enforces
    // its own Ed25519 challenge-signature + single-use invite code (`/net/join`) and Bearer
    // `peerToken` (`/net/relay`, `/net/services`, `/net/grant`), so it does not require a prior
    // SignedGrant before the peer has joined.
    if (serviceId === INTERNAL_CP_SERVICE && meta.transport === 'iroh-quic') {
      handler(stream, {
        serviceId,
        remoteDeviceId,
        remotePublicKey,
        transport: 'iroh-quic',
        grant: null,
        meta: meta.meta || {},
      });
      return;
    }

    if (this._pairing && this._peers.size > 0 && remoteDeviceId && !this._peers.has(remoteDeviceId)) {
      stream.destroy(new Error(`Peer "${remoteDeviceId}" is not in allowed directory.`));
      return;
    }

    // Fail closed: every inbound remote stream MUST carry a valid SignedGrant verified offline against trusted issuer keyset!
    let verifiedGrant = null;
    const trustedIssuerKeys = this.issuerPublicKeys;
    if (trustedIssuerKeys.length > 0) {
      try {
        verifiedGrant = verifyGrant(meta.grant, {
          issuerPublicKeys: trustedIssuerKeys,
          expectedTargetDeviceId: this.deviceId,
          expectedCallerDeviceId: remoteDeviceId,
          expectedCallerPublicKey: remotePublicKey,
          serviceId,
        });
      } catch (err) {
        stream.destroy(new Error(`Unauthorized stream to "${serviceId}": ${err.message}`));
        return;
      }
    }

    handler(stream, {
      serviceId,
      remoteDeviceId,
      remotePublicKey,
      transport: meta.transport || 'e2e-relay',
      grant: verifiedGrant,
      meta: meta.meta || {},
    });
  }

  /** Publishes a stream handler for `serviceId` on this machine. */
  expose(serviceId, handler) {
    if (!serviceId || typeof handler !== 'function') {
      throw new Error('LoopNet.expose(serviceId, handler) requires a serviceId and handler function.');
    }
    this._exposed.set(serviceId, handler);
  }

  unexpose(serviceId) {
    this._exposed.delete(serviceId);
  }

  exposedServices() {
    return [...this._exposed.keys()];
  }

  /** Pushes this machine's live service catalog to the control plane directory. */
  async publishServices(serviceMetaList = []) {
    this._serviceMeta = serviceMetaList;
    if (!this._pairing || this._pairing.status !== 'allowed') return;
    const res = await this._cpFetch('/net/services', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${this._pairing.peerToken}`,
      },
      body: {
        services: serviceMetaList,
        directAddrs: this._directAddrs,
        irohEndpointId: this._iroh?.endpointId || null,
      },
    });
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      throw new Error(`Failed to publish services (${res.status}): ${text.slice(0, 200)}`);
    }
  }

  /** Requests a short-lived Ed25519 SignedGrant from the control plane for a peer call. */
  async requestGrant({ targetDeviceId, serviceId, capability = '*', scope = '*', caller = null }) {
    if (!this._pairing) throw new Error('This computer is not paired with a Loop control plane.');
    const res = await this._cpFetch('/net/grant', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${this._pairing.peerToken}`,
      },
      body: { targetDeviceId, serviceId, capability, scope, caller },
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      throw new Error(data.error || `Grant request refused (${res.status}).`);
    }
    return data.grant;
  }

  /**
   * Produces a task-scoped per-call grant completely OFFLINE by attenuating this machine's
   * standing Membership Grant (`<1ms`, zero control-plane round-trips on the data path!).
   */
  mintLocalCallGrant({ targetDeviceId, serviceId, capability = '*', scope = '*', maxTtlMs = 60_000 }) {
    if (!this._standingGrant) {
      throw new Error('No standing membership grant available (peer may be pending or revoked).');
    }
    return attenuateGrant(this._standingGrant, this._privateKey, {
      targetDeviceId,
      serviceId,
      capability,
      ...(scope && scope !== '*' ? { scope } : {}),
      maxTtlMs,
    });
  }

  /** Opens an E2E-encrypted, grant-authenticated Duplex stream to `peer://<targetDeviceId>/<serviceId>`. */
  async dial(targetDeviceId, serviceId, { grant = null, capability = '*', scope = '*', caller = null, timeoutMs = 15_000 } = {}) {
    if (this._pairing?.status === 'revoked') {
      throw new Error('This machine has been revoked from the Loop.');
    }
    // Zero control-plane round-trips on the hot path: attenuate standing grant offline!
    let activeGrant = grant;
    if (!activeGrant) {
      if (this._standingGrant) {
        activeGrant = this.mintLocalCallGrant({ targetDeviceId, serviceId, capability, scope });
      } else {
        activeGrant = await this.requestGrant({ targetDeviceId, serviceId, capability, scope, caller });
      }
    }
    const peer = this._peers.get(targetDeviceId);
    const targetIrohId = peer?.irohEndpointId || (peer?.publicKey ? extractEd25519RawPublicKeyHex(peer.publicKey) : null);

    // Phase 2 drop-in path: dial direct QUIC + hole-punch via unified Ed25519 iroh EndpointId!
    if (this._iroh?.ready && targetIrohId && this._transportMode !== 'relay') {
      try {
        return await this._iroh.dial(targetIrohId, serviceId, {
          grant: activeGrant,
          callerDeviceId: this.deviceId,
          timeoutMs,
        });
      } catch {
        // Fall through cleanly to E2E direct-LAN / relay mux
      }
    }

    const mux = await this._getOrConnectPeerMux(targetDeviceId);
    return mux.openStream(serviceId, { grant: activeGrant, timeoutMs });
  }

  /** Convenience helper: sends an HTTP/1.1 request over a `LoopNet` peer stream. */
  async httpFetch(targetDeviceId, serviceId, reqOpts = {}) {
    const { grant = null, capability = '*', scope = '*', caller = null, timeoutMs = 30_000, ...httpOpts } = reqOpts;
    const stream = await this.dial(targetDeviceId, serviceId, { grant, capability, scope, caller, timeoutMs });
    return sendHttpOverStream(stream, { ...httpOpts, timeoutMs });
  }

  peers() {
    return [...this._peers.values()];
  }

  directory() {
    return {
      peers: this.peers(),
      services: [...this._directoryServices],
    };
  }

  onPeerChange(cb) {
    this.on('peerChange', cb);
    return () => this.off('peerChange', cb);
  }

  onDirectoryChange(cb) {
    this.on('directoryChange', cb);
    return () => this.off('directoryChange', cb);
  }

  async close() {
    this._closed = true;
    if (this._grantRefreshTimer) {
      clearTimeout(this._grantRefreshTimer);
      this._grantRefreshTimer = null;
    }
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
    for (const [, mux] of this._peerMuxes) {
      mux.close();
    }
    this._peerMuxes.clear();
    if (this._relaySocket) {
      this._relaySocket.destroy();
      this._relaySocket = null;
    }
    this._relayConnected = false;
    if (this._directServer) {
      await new Promise((resolve) => this._directServer.close(() => resolve()));
      this._directServer = null;
    }
    if (this._iroh) {
      await this._iroh.stop();
      this._iroh = null;
    }
  }
}
