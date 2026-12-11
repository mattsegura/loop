// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// SHA-256-verified prebuilt `loop-net` (`iroh` QUIC sidecar) binary installer
// and non-destructive `loop connect doctor` health & readiness diagnostics.

import { spawnSync } from 'node:child_process';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { chmod, mkdir, rename, stat, unlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { findIrohSidecarBinary } from './loop-net.mjs';
import { corePaths, coreSocketRequest, defaultCoreDir } from './runtime.mjs';

const CHECKSUMS_FILENAME = 'loop-net-SHA256SUMS.txt';
const MAX_CHECKSUMS_BYTES = 1024 * 1024; // 1 MiB
const MAX_BINARY_BYTES = 100 * 1024 * 1024; // 100 MiB
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const MIN_NODE_MAJOR = 22;
const MIN_NODE_MINOR = 13;

const ARTIFACT_BY_TARGET = Object.freeze({
  'darwin:arm64': 'loop-net-darwin-arm64',
  'darwin:x64': 'loop-net-darwin-x64',
  'linux:x64': 'loop-net-linux-x64',
  'linux:arm64': 'loop-net-linux-arm64',
  'win32:x64': 'loop-net-win32-x64.exe',
});

/**
 * Maps a Node `platform`/`arch` pair to the matching prebuilt `loop-net` release artifact name,
 * or `null` when no prebuilt binary exists for that target.
 */
export function loopNetArtifactName({ platform = process.platform, arch = process.arch } = {}) {
  const key = `${String(platform || '').trim()}:${String(arch || '').trim()}`;
  return Object.prototype.hasOwnProperty.call(ARTIFACT_BY_TARGET, key) ? ARTIFACT_BY_TARGET[key] : null;
}

/**
 * Parses standard `sha256sum` lines (`<64-hex>  <filename>` or `<64-hex> *<filename>`),
 * ignoring blank and `#` comment lines. Returns `Map<filename, lowercaseHex>`.
 */
export function parseSha256Sums(text) {
  const sums = new Map();
  if (typeof text !== 'string') return sums;
  const cleaned = text.replace(/^\uFEFF/, '');
  for (const rawLine of cleaned.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = /^([0-9a-fA-F]{64})[ \t]+\*?(.+)$/.exec(line);
    if (!match) continue;
    const hash = match[1].toLowerCase();
    const filename = match[2].trim();
    if (!filename) continue;
    sums.set(filename, hash);
  }
  return sums;
}

/**
 * Computes SHA-256 of `buf` and compares it in constant time (`timingSafeEqual`)
 * against a normalized 64-char hex `expectedHex`. Returns `true` only on exact match.
 */
export function verifyBufferSha256(buf, expectedHex) {
  if (typeof expectedHex !== 'string') return false;
  const normalized = expectedHex.trim().toLowerCase();
  if (!SHA256_HEX_RE.test(normalized)) return false;

  let bytes;
  if (Buffer.isBuffer(buf)) {
    bytes = buf;
  } else if (ArrayBuffer.isView(buf)) {
    bytes = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
  } else if (buf instanceof ArrayBuffer) {
    bytes = Buffer.from(buf);
  } else {
    return false;
  }

  const actualHex = createHash('sha256').update(bytes).digest('hex');
  const actualBuf = Buffer.from(actualHex, 'utf8');
  const expectedBuf = Buffer.from(normalized, 'utf8');
  if (actualBuf.length !== expectedBuf.length) return false;
  return timingSafeEqual(actualBuf, expectedBuf);
}

function assertSafeDownloadUrl(rawUrl, label = 'download URL') {
  const clean = String(rawUrl || '').trim();
  let parsed;
  try {
    parsed = new URL(clean);
  } catch {
    throw Object.assign(new Error(`Invalid ${label} "${rawUrl}".`), { code: 'INVALID_BASE_URL' });
  }
  if (parsed.protocol === 'https:') {
    return clean.replace(/\/+$/, '');
  }
  if (parsed.protocol === 'http:') {
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    const isLoopback = host === '127.0.0.1' || host === 'localhost' || host.endsWith('.localhost') || host === '::1';
    if (isLoopback) {
      return clean.replace(/\/+$/, '');
    }
  }
  throw Object.assign(
    new Error(`Refusing insecure ${label} "${rawUrl}". Only https:// (or loopback http://127.0.0.1 / localhost) is allowed.`),
    { code: 'INSECURE_BASE_URL' },
  );
}

function resolveDownloadBaseUrl({ baseUrl, release, repo }) {
  if (baseUrl !== null && baseUrl !== undefined && String(baseUrl).trim() !== '') {
    return assertSafeDownloadUrl(baseUrl, 'download base URL');
  }
  const cleanRepo = String(repo || 'mattsegura/loop').trim().replace(/^\/+|\/+$/g, '');
  if (!REPO_RE.test(cleanRepo)) {
    throw Object.assign(new Error(`Invalid GitHub repository "${repo}".`), { code: 'INVALID_REPO' });
  }
  const cleanRelease = String(release || 'latest').trim();
  if (!cleanRelease || cleanRelease === 'latest') {
    return `https://github.com/${cleanRepo}/releases/latest/download`;
  }
  return `https://github.com/${cleanRepo}/releases/download/${encodeURIComponent(cleanRelease)}`;
}

async function readResponseBytes(res, maxBytes, label) {
  const contentLengthRaw = res.headers?.get?.('content-length');
  if (contentLengthRaw !== null && contentLengthRaw !== undefined && contentLengthRaw !== '') {
    const declared = Number(contentLengthRaw);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await res.body?.cancel?.().catch(() => {});
      throw Object.assign(
        new Error(`${label} exceeds maximum allowed size (${declared} > ${maxBytes} bytes).`),
        { code: 'BINARY_TOO_LARGE' },
      );
    }
  }

  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const chunk = Buffer.isBuffer(value) ? value : Buffer.from(value);
        total += chunk.length;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw Object.assign(
            new Error(`${label} exceeds maximum allowed size (${maxBytes} bytes).`),
            { code: 'BINARY_TOO_LARGE' },
          );
        }
        chunks.push(chunk);
      }
    } finally {
      reader.releaseLock?.();
    }
    return Buffer.concat(chunks, total);
  }

  const arr = await res.arrayBuffer();
  const buf = Buffer.from(arr);
  if (buf.length > maxBytes) {
    throw Object.assign(
      new Error(`${label} exceeds maximum allowed size (${buf.length} > ${maxBytes} bytes).`),
      { code: 'BINARY_TOO_LARGE' },
    );
  }
  return buf;
}

/**
 * Downloads, SHA-256-verifies, and atomically installs the prebuilt `loop-net` (`iroh`) sidecar binary.
 * Fail-closed: refuses to write anything to `destDir` if the checksum manifest is missing the artifact
 * or if the downloaded binary fails constant-time SHA-256 verification.
 */
export async function installLoopNetBinary({
  release = 'latest',
  repo = 'mattsegura/loop',
  baseUrl = null,
  destDir = null,
  home = os.homedir(),
  platform = process.platform,
  arch = process.arch,
  fetchImpl = globalThis.fetch,
  timeoutMs = 60_000,
} = {}) {
  const artifact = loopNetArtifactName({ platform, arch });
  if (!artifact) {
    throw Object.assign(
      new Error(`No prebuilt loop-net binary is available for ${platform}/${arch}. Build native/loop-net locally with Cargo.`),
      { code: 'UNSUPPORTED_PLATFORM' },
    );
  }
  if (typeof fetchImpl !== 'function') {
    throw new Error('No fetch implementation available to download loop-net binary.');
  }

  const targetDir = destDir ? path.resolve(destDir) : path.join(home, '.loop', 'bin');
  const resolvedBase = resolveDownloadBaseUrl({ baseUrl, release, repo });
  const deadline = Date.now() + Math.max(1000, Number(timeoutMs) || 60_000);
  const remainingMs = () => Math.max(1, deadline - Date.now());

  // 1. Fetch and parse loop-net-SHA256SUMS.txt (fail-closed if artifact entry is absent).
  const checksumsUrl = `${resolvedBase}/${CHECKSUMS_FILENAME}`;
  const sumsRes = await fetchImpl(checksumsUrl, {
    redirect: 'follow',
    signal: AbortSignal.timeout(remainingMs()),
  });
  if (sumsRes.url) {
    assertSafeDownloadUrl(sumsRes.url, 'checksums redirect URL');
  }
  if (!sumsRes.ok) {
    throw Object.assign(
      new Error(`Failed to fetch ${CHECKSUMS_FILENAME} from ${checksumsUrl} (HTTP ${sumsRes.status}).`),
      { code: 'CHECKSUM_DOWNLOAD_FAILED', status: sumsRes.status },
    );
  }
  const sumsText = typeof sumsRes.body?.getReader === 'function' || typeof sumsRes.arrayBuffer === 'function'
    ? (await readResponseBytes(sumsRes, MAX_CHECKSUMS_BYTES, CHECKSUMS_FILENAME)).toString('utf8')
    : await sumsRes.text();
  if (Buffer.byteLength(sumsText, 'utf8') > MAX_CHECKSUMS_BYTES) {
    throw Object.assign(
      new Error(`${CHECKSUMS_FILENAME} exceeds maximum allowed size (${MAX_CHECKSUMS_BYTES} bytes).`),
      { code: 'BINARY_TOO_LARGE' },
    );
  }
  const sums = parseSha256Sums(sumsText);
  const expectedHash = sums.get(artifact) || sums.get(`./${artifact}`);
  if (!expectedHash) {
    throw Object.assign(
      new Error(`No SHA-256 entry found for "${artifact}" in ${CHECKSUMS_FILENAME}. Refusing to install unverified binary.`),
      { code: 'CHECKSUM_MISSING' },
    );
  }

  // 2. Fetch binary payload and enforce empty / >100MB guards before verifying SHA-256.
  const binaryUrl = `${resolvedBase}/${artifact}`;
  const binRes = await fetchImpl(binaryUrl, {
    redirect: 'follow',
    signal: AbortSignal.timeout(remainingMs()),
  });
  if (binRes.url) {
    assertSafeDownloadUrl(binRes.url, 'binary redirect URL');
  }
  if (!binRes.ok) {
    throw Object.assign(
      new Error(`Failed to fetch ${artifact} from ${binaryUrl} (HTTP ${binRes.status}).`),
      { code: 'DOWNLOAD_FAILED', status: binRes.status },
    );
  }

  const buf = await readResponseBytes(binRes, MAX_BINARY_BYTES, artifact);
  if (buf.length === 0) {
    throw Object.assign(
      new Error(`Downloaded binary "${artifact}" is empty (0 bytes).`),
      { code: 'EMPTY_BINARY' },
    );
  }

  // 3. Fail-closed verification: write NOTHING to targetDir on mismatch.
  if (!verifyBufferSha256(buf, expectedHash)) {
    const actualHash = createHash('sha256').update(buf).digest('hex');
    throw Object.assign(
      new Error(`SHA-256 checksum mismatch for "${artifact}" (expected ${expectedHash}, got ${actualHash}). Refusing to write binary.`),
      { code: 'CHECKSUM_MISMATCH', expected: expectedHash, actual: actualHash },
    );
  }

  // 4. Atomic install into targetDir with 0755 permissions on non-Windows.
  await mkdir(targetDir, { recursive: true, mode: 0o755 });
  const finalPath = path.join(targetDir, artifact);
  const tmpPath = path.join(targetDir, `.${artifact}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`);
  try {
    await writeFile(tmpPath, buf, {
      flag: 'wx',
      ...(platform === 'win32' ? {} : { mode: 0o755 }),
    });
    if (platform !== 'win32') {
      await chmod(tmpPath, 0o755);
    }
    await rename(tmpPath, finalPath);
  } catch (err) {
    await unlink(tmpPath).catch(() => {});
    throw err;
  }

  return {
    ok: true,
    path: finalPath,
    artifact,
    sha256: expectedHash,
    bytes: buf.length,
    verified: true,
  };
}

function parseNodeVersion(versionStr) {
  const match = /^v?(\d+)\.(\d+)\.(\d+)/.exec(String(versionStr || '').trim());
  if (!match) return { major: 0, minor: 0, patch: 0 };
  return {
    major: Number.parseInt(match[1], 10),
    minor: Number.parseInt(match[2], 10),
    patch: Number.parseInt(match[3], 10),
  };
}

function hasNodePermissionSupport() {
  if (typeof process.permission?.has === 'function') return true;
  if (process.allowedNodeEnvironmentFlags?.has('--permission')) return true;
  try {
    const res = spawnSync(process.execPath, ['--permission', '-e', ''], {
      stdio: 'ignore',
      timeout: 2000,
    });
    return res.status === 0;
  } catch {
    return false;
  }
}

async function isRegularFile(filePath) {
  try {
    return (await stat(filePath)).isFile();
  } catch {
    return false;
  }
}

function makeCheck({ id, label, status, detail, fix }) {
  return {
    id,
    label,
    status,
    detail,
    ...(fix ? { fix } : {}),
  };
}

/**
 * Runs non-destructive health & readiness diagnostics for Loop Connect.
 * Returns `{ ok, checks, summary }` where `ok` is `true` iff no check has `status === 'fail'`.
 */
export async function diagnoseLoopConnect({
  connectDir,
  env = process.env,
  home = os.homedir(),
  platform = process.platform,
  arch = process.arch,
  fetchImpl = globalThis.fetch,
} = {}) {
  const resolvedDir = connectDir || defaultCoreDir({ home, env });
  const paths = corePaths(resolvedDir);
  const checks = [];

  // 1. node_runtime: Node >= 22.13 and --permission flag support.
  const nodeVer = process.versions.node;
  const parsedVer = parseNodeVersion(nodeVer);
  const meetsMinNode = parsedVer.major > MIN_NODE_MAJOR
    || (parsedVer.major === MIN_NODE_MAJOR && parsedVer.minor >= MIN_NODE_MINOR);
  if (!meetsMinNode) {
    checks.push(makeCheck({
      id: 'node_runtime',
      label: 'Node.js runtime',
      status: 'fail',
      detail: `Node.js v${nodeVer} is older than required >=${MIN_NODE_MAJOR}.${MIN_NODE_MINOR}.0.`,
      fix: `Upgrade Node.js to >=${MIN_NODE_MAJOR}.${MIN_NODE_MINOR}.0.`,
    }));
  } else {
    checks.push(makeCheck({
      id: 'node_runtime',
      label: 'Node.js runtime',
      status: 'pass',
      detail: `Node.js v${nodeVer} (>=${MIN_NODE_MAJOR}.${MIN_NODE_MINOR}.0).`,
    }));
  }

  // 2. iroh_binary: native QUIC sidecar binary for direct cross-NAT P2P tickets.
  const irohBin = findIrohSidecarBinary({ env, home, platform, arch });
  if (irohBin) {
    checks.push(makeCheck({
      id: 'iroh_binary',
      label: 'iroh QUIC sidecar binary',
      status: 'pass',
      detail: `Found at ${irohBin}.`,
    }));
  } else {
    checks.push(makeCheck({
      id: 'iroh_binary',
      label: 'iroh QUIC sidecar binary',
      status: 'warn',
      detail: 'Not installed (Loop falls back to pure-Node E2E-encrypted relay + direct LAN transport).',
      fix: 'Run "loop install-binary" or build native/loop-net with Cargo.',
    }));
  }

  // 3. device_identity: <connectDir>/device.key existence and 0600 permissions on POSIX.
  const keyPath = path.join(paths.root, 'device.key');
  try {
    const keyStat = await stat(keyPath);
    if (!keyStat.isFile()) {
      checks.push(makeCheck({
        id: 'device_identity',
        label: 'Device identity key',
        status: 'fail',
        detail: `${keyPath} exists but is not a regular file.`,
        fix: `Replace ${keyPath} with a valid 0600 device key or run "loop up" in a clean directory.`,
      }));
    } else if (platform !== 'win32') {
      const mode = keyStat.mode & 0o777;
      const modeOctal = `0${mode.toString(8).padStart(3, '0')}`;
      if ((mode & ~0o600) !== 0) {
        checks.push(makeCheck({
          id: 'device_identity',
          label: 'Device identity key',
          status: 'fail',
          detail: `${keyPath} has permissions ${modeOctal} (wider than 0600).`,
          fix: `chmod 600 ${keyPath}`,
        }));
      } else {
        checks.push(makeCheck({
          id: 'device_identity',
          label: 'Device identity key',
          status: 'pass',
          detail: `${keyPath} (mode ${modeOctal}).`,
        }));
      }
    } else {
      checks.push(makeCheck({
        id: 'device_identity',
        label: 'Device identity key',
        status: 'pass',
        detail: `${keyPath} present.`,
      }));
    }
  } catch (err) {
    if (err?.code === 'ENOENT') {
      checks.push(makeCheck({
        id: 'device_identity',
        label: 'Device identity key',
        status: 'warn',
        detail: `Not yet initialized (${keyPath}).`,
        fix: 'Run "loop up".',
      }));
    } else {
      checks.push(makeCheck({
        id: 'device_identity',
        label: 'Device identity key',
        status: 'fail',
        detail: `Unable to inspect ${keyPath}: ${err?.message || err}`,
        fix: `chmod 600 ${keyPath}`,
      }));
    }
  }

  // 4. daemon: probe local Unix socket /status.
  let daemonStatus = null;
  try {
    daemonStatus = await coreSocketRequest(paths.socketPath, 'GET', '/status', null, { timeoutMs: 2000 });
    const addons = Array.isArray(daemonStatus?.addons) ? daemonStatus.addons : [];
    const peers = Array.isArray(daemonStatus?.peers) ? daemonStatus.peers : [];
    const onlinePeers = peers.filter((p) => p?.online).length;
    const addonsText = addons.length ? `${addons.length} (${addons.map((a) => a.id).join(', ')})` : '0';
    checks.push(makeCheck({
      id: 'daemon',
      label: 'Loop daemon',
      status: 'pass',
      detail: `Running (deviceId=${daemonStatus?.deviceId || 'unknown'}, transport=${daemonStatus?.transport || 'unknown'}, adapters=${addonsText}, peers=${peers.length} [${onlinePeers} online], vaultDir=${paths.vaultDir}).`,
    }));
  } catch {
    checks.push(makeCheck({
      id: 'daemon',
      label: 'Loop daemon',
      status: 'warn',
      detail: `Daemon is stopped (${paths.socketPath}).`,
      fix: 'Run "loop up".',
    }));
  }

  // 5. control_plane: if paired to a controlPlaneUrl, probe /net/healthz (timeout 2500ms).
  const controlPlaneUrl = String(daemonStatus?.pairing?.controlPlaneUrl || '').trim();
  if (controlPlaneUrl) {
    if (controlPlaneUrl.startsWith('iroh://')) {
      if (daemonStatus?.pairing?.connected) {
        checks.push(makeCheck({
          id: 'control_plane',
          label: 'Control plane',
          status: 'pass',
          detail: `Connected via iroh QUIC P2P (${controlPlaneUrl}).`,
        }));
      } else {
        checks.push(makeCheck({
          id: 'control_plane',
          label: 'Control plane',
          status: 'warn',
          detail: `Control plane ${controlPlaneUrl} is currently offline (offline-attenuated standing grants keep working).`,
        }));
      }
    } else {
      const healthUrl = `${controlPlaneUrl.replace(/\/+$/, '')}/net/healthz`;
      try {
        const res = await fetchImpl(healthUrl, { signal: AbortSignal.timeout(2500) });
        await res.body?.cancel?.().catch(() => {});
        if (res.ok) {
          checks.push(makeCheck({
            id: 'control_plane',
            label: 'Control plane',
            status: 'pass',
            detail: `Reachable at ${healthUrl} (HTTP ${res.status}).`,
          }));
        } else {
          checks.push(makeCheck({
            id: 'control_plane',
            label: 'Control plane',
            status: 'warn',
            detail: `Unhealthy response from ${healthUrl} (HTTP ${res.status}); offline-attenuated standing grants keep working.`,
          }));
        }
      } catch (err) {
        checks.push(makeCheck({
          id: 'control_plane',
          label: 'Control plane',
          status: 'warn',
          detail: `Offline or unreachable at ${healthUrl} (${err?.message || 'connection failed'}); offline-attenuated standing grants keep working.`,
        }));
      }
    }
  }

  // 6. bundled_skill: check ~/.agents/skills/loop-connect/SKILL.md.
  const skillPath = path.join(home, '.agents', 'skills', 'loop-connect', 'SKILL.md');
  if (await isRegularFile(skillPath)) {
    checks.push(makeCheck({
      id: 'bundled_skill',
      label: 'Bundled agent skill',
      status: 'pass',
      detail: `Installed at ${skillPath}.`,
    }));
  } else {
    checks.push(makeCheck({
      id: 'bundled_skill',
      label: 'Bundled agent skill',
      status: 'warn',
      detail: `Not found at ${skillPath}.`,
      fix: 'Run "loop link".',
    }));
  }

  const pass = checks.filter((c) => c.status === 'pass').length;
  const warn = checks.filter((c) => c.status === 'warn').length;
  const fail = checks.filter((c) => c.status === 'fail').length;

  return {
    ok: fail === 0,
    checks,
    summary: {
      pass,
      warn,
      fail,
      total: checks.length,
    },
  };
}
