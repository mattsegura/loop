#!/usr/bin/env node
// SessionStart hook and standalone agent-file refresher for Claude Code, Codex, Antigravity, Gemini CLI, and Muse.
//
// Commands:
//   loop-hook.mjs session-start [--client <id>]   instant SessionStart context (0 ms network wait)
//   loop-hook.mjs background-refresh              detached, throttled update for standalone installs
//   loop-hook.mjs check [--json]                  check whether standalone agent files changed
//   loop-hook.mjs update [--json]                 explicitly refresh standalone agent files locally
//
// Design invariants:
// - Zero external dependencies (Node built-ins only) and zero network calls on the SessionStart
//   critical path. Any failure exits 0 with valid or empty output so a hook never blocks an agent.
// - Local Loop installs (no sibling release.json) stay 100% offline.
// - Standalone Hosted Loop installs (~/.loop/agent-files/) spawn a detached, 15m-throttled
//   background refresh after emitting SessionStart:
//   - Prompt data (`SKILL.md` and `session-start.json`) auto-refreshes with SHA-256 + schema checks.
//   - Executable code (`loop-hook.mjs`) auto-refreshes in the background ONLY with a valid Ed25519
//     signature against a trusted public key, plus `node --check`, smoke test, and `.prev` backup.

import { spawn, spawnSync } from 'node:child_process';
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { existsSync, readFileSync, realpathSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { chmod, copyFile, mkdir, readFile, rename, stat, unlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const SHA256_RE = /^[0-9a-f]{64}$/i;
const CLIENT_KEY_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/i;
const DEFAULT_CHECK_INTERVAL_MS = 15 * 60 * 1000;
const LOCK_STALE_MS = 2 * 60 * 1000;
const FETCH_TIMEOUT_MS = 5_000;
const MAX_MANIFEST_BYTES = 64 * 1024;
const MAX_SKILL_BYTES = 256 * 1024;
const MAX_SESSION_START_BYTES = 32 * 1024;
const MAX_HOOK_BYTES = 256 * 1024;

// Pinned Ed25519 public keys (SPKI PEM) for signed background updates of loop-hook.mjs.
// Operators can also supply LOOP_RELEASE_PUBLIC_KEY (PEM) or LOOP_RELEASE_PUBLIC_KEY_FILE.
export const TRUSTED_RELEASE_PUBLIC_KEYS = Object.freeze([
  // keyId: 1050082e9681a1fa
  '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAB6qdtQ+8qFkwprKWD9Po5b6LOTNBSBZ7XEkK9V6douM=\n-----END PUBLIC KEY-----\n',
]);

// The order every startup channel gives: built-ins for local work, Loop for external services and shared notes.
export const ORDER_RULE =
  'Use built-in tools for local code, files, and terminal work; check `loop__search` first for external services, connected accounts, or shared skills/notes, and use `loop__save` (not local files) for cross-agent notes, reusable workflows, Vault secrets, and bot/profile access.';

// How to connect this agent to Loop when its Loop tools are missing from a session.
export const CONNECT_HELP = Object.freeze({
  antigravity: 'run /mcp, pick loop, then Authenticate',
  'claude-code': 'run /mcp, pick loop, then Authenticate',
  codex: 'run `codex mcp login loop`',
  gemini: 'run `/mcp` in Gemini CLI and sign in to loop',
  muse: 'run `muse mcp login loop`',
  'prime-agent': 'run `/login` inside Prime Agent',
});

export const DEFAULT_SESSION_START_DATA = Object.freeze({
  schemaVersion: 1,
  orderRule: ORDER_RULE,
  connectHelp: CONNECT_HELP,
  defaultConnectHelp: "sign in to Loop from this app's own connection settings",
  lines: Object.freeze([
    "Loop is connected for this user's external accounts, tools, hubs (Composio, treg), Vault keys, Profiles, Skills, and shared notes.",
    '{{ORDER_RULE}}',
    'Follow the `loop` skill for tool search, sign-in links, Vault capture, and approvals; trust each server\'s own `tools/list` and `loop__search({ type: "connections" })`, and keep `loop`, `loop-dev`, and local previews separate.',
    'Only if `loop__search` is unavailable in this session, tell the user in one line to {{CONNECT_HELP}}.',
  ]),
});

function hasForbiddenControlChars(str) {
  return /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(str);
}

export function validateSessionStartData(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (raw.schemaVersion !== 1) return null;
  if (
    typeof raw.orderRule !== 'string' ||
    !raw.orderRule.trim() ||
    raw.orderRule.length > 1500 ||
    hasForbiddenControlChars(raw.orderRule)
  ) {
    return null;
  }
  if (
    typeof raw.defaultConnectHelp !== 'string' ||
    !raw.defaultConnectHelp.trim() ||
    raw.defaultConnectHelp.length > 300 ||
    hasForbiddenControlChars(raw.defaultConnectHelp)
  ) {
    return null;
  }
  if (!raw.connectHelp || typeof raw.connectHelp !== 'object' || Array.isArray(raw.connectHelp)) {
    return null;
  }
  const entries = Object.entries(raw.connectHelp);
  if (entries.length > 50) return null;
  const connectHelp = {};
  for (const [k, v] of entries) {
    if (!CLIENT_KEY_RE.test(k)) return null;
    if (typeof v !== 'string' || !v.trim() || v.length > 300 || hasForbiddenControlChars(v)) return null;
    connectHelp[k] = v;
  }
  if (!Array.isArray(raw.lines) || raw.lines.length === 0 || raw.lines.length > 32) return null;
  const lines = [];
  let totalChars = 0;
  for (const line of raw.lines) {
    if (typeof line !== 'string' || !line.trim() || line.length > 1500 || hasForbiddenControlChars(line)) {
      return null;
    }
    totalChars += line.length;
    if (totalChars > 8192) return null;
    lines.push(line);
  }
  return {
    schemaVersion: 1,
    orderRule: raw.orderRule,
    connectHelp,
    defaultConnectHelp: raw.defaultConnectHelp,
    lines,
  };
}

export function loadSessionStartData(dir = path.dirname(fileURLToPath(import.meta.url))) {
  try {
    const filePath = path.join(dir, 'session-start.json');
    const st = statSync(filePath);
    if (!st.isFile() || st.size <= 0 || st.size > MAX_SESSION_START_BYTES) {
      return DEFAULT_SESSION_START_DATA;
    }
    const parsed = JSON.parse(readFileSync(filePath, 'utf8'));
    return validateSessionStartData(parsed) || DEFAULT_SESSION_START_DATA;
  } catch {
    return DEFAULT_SESSION_START_DATA;
  }
}

export function sessionStartContext({ client = '', data = null, dir = null } = {}) {
  const effective = validateSessionStartData(data) || (dir ? loadSessionStartData(dir) : loadSessionStartData());
  const clientKey = String(client || '');
  const connectHelp =
    (Object.hasOwn(effective.connectHelp, clientKey) ? effective.connectHelp[clientKey] : '') ||
    effective.defaultConnectHelp;
  return effective.lines
    .map((line) => line.replaceAll('{{ORDER_RULE}}', effective.orderRule).replaceAll('{{CONNECT_HELP}}', connectHelp))
    .join(' ');
}

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function normalizeSha256(raw) {
  const clean = String(raw || '').trim().toLowerCase();
  return SHA256_RE.test(clean) ? clean : '';
}

function isLoopbackHost(hostname) {
  const host = String(hostname || '').toLowerCase();
  return host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]';
}

export function validateSafeOrigin(raw) {
  let parsed;
  try {
    parsed = new URL(String(raw || '').trim());
  } catch {
    throw new Error('Invalid Loop origin URL.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Loop origin URL must not contain credentials.');
  }
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname))) {
    throw new Error('Loop origin URL must use https://.');
  }
  return parsed.origin;
}

function validateSameOriginUrl(rawUrl, baseOrigin) {
  const parsed = new URL(String(rawUrl || ''), baseOrigin);
  if (parsed.username || parsed.password) {
    throw new Error('Agent file URL must not contain credentials.');
  }
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname))) {
    throw new Error('Agent file URL must use https://.');
  }
  if (parsed.origin !== baseOrigin) {
    throw new Error(`Agent file URL origin "${parsed.origin}" does not match "${baseOrigin}".`);
  }
  return parsed.href;
}

function canonicalAgentFilesPayload({ release = '', skillSha256 = '', sessionStartSha256 = '', hookSha256 = '' } = {}) {
  return [
    'loop-agent-files-v1',
    `release=${String(release || '').trim()}`,
    `skill=${normalizeSha256(skillSha256)}`,
    `sessionStart=${normalizeSha256(sessionStartSha256)}`,
    `hook=${normalizeSha256(hookSha256)}`,
    '',
  ].join('\n');
}

function keyIdOfPublicKey(pubKey) {
  const der = pubKey.export({ type: 'spki', format: 'der' });
  return createHash('sha256').update(der).digest('hex').slice(0, 16);
}

function readTrustedPublicKeys(env = process.env, extraKeys = null) {
  const keys = [...TRUSTED_RELEASE_PUBLIC_KEYS];
  if (Array.isArray(extraKeys)) {
    for (const k of extraKeys) {
      if (typeof k === 'string' && k.trim()) keys.push(k.trim());
    }
  } else if (typeof extraKeys === 'string' && extraKeys.trim()) {
    keys.push(extraKeys.trim());
  }
  const inline = typeof env?.LOOP_RELEASE_PUBLIC_KEY === 'string' ? env.LOOP_RELEASE_PUBLIC_KEY.trim() : '';
  if (inline) keys.push(inline.replace(/\\n/g, '\n'));
  const keyFile = typeof env?.LOOP_RELEASE_PUBLIC_KEY_FILE === 'string' ? env.LOOP_RELEASE_PUBLIC_KEY_FILE.trim() : '';
  if (keyFile) {
    try {
      const pem = readFileSync(keyFile, 'utf8').trim();
      if (pem) keys.push(pem);
    } catch {
      // Ignore unreadable override key file.
    }
  }
  return keys;
}

export function verifyEd25519ManifestSignature(manifest, publicKeyPems = []) {
  const sigObj = manifest?.agentFilesSignature;
  if (!sigObj || typeof sigObj !== 'object') {
    return { ok: false, reason: 'missing_signature' };
  }
  if (sigObj.alg !== 'ed25519' || typeof sigObj.sig !== 'string' || !sigObj.sig.trim()) {
    return { ok: false, reason: 'unsupported_signature' };
  }
  const keys = (Array.isArray(publicKeyPems) ? publicKeyPems : [publicKeyPems]).filter(
    (k) => typeof k === 'string' && k.trim(),
  );
  if (keys.length === 0) {
    return { ok: false, reason: 'no_trusted_public_keys' };
  }
  const sigBuf = Buffer.from(sigObj.sig.trim(), 'base64');
  if (sigBuf.length !== 64) {
    return { ok: false, reason: 'invalid_signature_length' };
  }
  const payload = Buffer.from(
    canonicalAgentFilesPayload({
      release: manifest?.release || manifest?.version || '',
      skillSha256: manifest?.agentFiles?.skill?.sha256 || '',
      sessionStartSha256: manifest?.agentFiles?.sessionStart?.sha256 || '',
      hookSha256: manifest?.agentFiles?.hook?.sha256 || '',
    }),
    'utf8',
  );
  const requestedKeyId = typeof sigObj.keyId === 'string' ? sigObj.keyId.trim().toLowerCase() : '';
  for (const pem of keys) {
    try {
      const pub = createPublicKey(pem);
      if (pub.asymmetricKeyType !== 'ed25519') continue;
      const kid = keyIdOfPublicKey(pub);
      if (requestedKeyId && kid !== requestedKeyId) continue;
      if (cryptoVerify(null, payload, pub, sigBuf)) {
        return { ok: true, keyId: kid };
      }
    } catch {
      // Keep checking remaining keys.
    }
  }
  return { ok: false, reason: 'signature_verification_failed' };
}

async function readBoundedResponse(res, maxBytes, label) {
  const contentLen = Number(res.headers?.get?.('content-length') || 0);
  if (Number.isFinite(contentLen) && contentLen > maxBytes) {
    throw new Error(`${label} exceeds size limit (${maxBytes} bytes).`);
  }
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.byteLength > maxBytes) {
    throw new Error(`${label} exceeds size limit (${maxBytes} bytes).`);
  }
  return buf;
}

async function fetchVerifiedBuffer({ url, baseOrigin, expectedSha, maxBytes, label, fetchImpl, timeoutMs }) {
  const expected = normalizeSha256(expectedSha);
  if (!expected) {
    throw new Error(`${label} is missing a valid SHA-256 digest.`);
  }
  const validatedUrl = validateSameOriginUrl(url, baseOrigin);
  const res = await fetchImpl(validatedUrl, {
    redirect: 'error',
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) {
    throw new Error(`Could not download ${label} (HTTP ${res.status}).`);
  }
  const buf = await readBoundedResponse(res, maxBytes, label);
  const actual = sha256Hex(buf);
  if (actual !== expected) {
    throw new Error(`SHA-256 mismatch for ${label}: expected ${expected}, got ${actual}.`);
  }
  return { buf, sha256: actual };
}

function isValidLoopSkillMarkdown(text) {
  if (typeof text !== 'string' || !text.trim() || hasForbiddenControlChars(text)) return false;
  return /^\uFEFF?---[ \t]*\r?\n[\s\S]*?\bname:\s*["']?loop["']?[\s\S]*?\r?\n---(?:\r?\n|$)/m.test(text);
}

export function smokeTestHookFile(filePath, nodeExec = process.execPath) {
  const syntax = spawnSync(nodeExec, ['--check', filePath], {
    encoding: 'utf8',
    timeout: 5_000,
    env: { ...process.env, LOOP_NO_AUTO_UPDATE: '1' },
  });
  if (syntax.status !== 0) {
    return { ok: false, reason: 'syntax_check_failed', detail: (syntax.stderr || syntax.stdout || '').trim() };
  }
  const run = spawnSync(nodeExec, [filePath, 'session-start', '--client', 'claude-code'], {
    encoding: 'utf8',
    timeout: 5_000,
    env: { ...process.env, LOOP_NO_AUTO_UPDATE: '1' },
  });
  if (run.status !== 0) {
    return { ok: false, reason: 'smoke_run_failed', detail: (run.stderr || run.stdout || '').trim() };
  }
  try {
    const parsed = JSON.parse(String(run.stdout || '').trim());
    if (
      parsed?.hookSpecificOutput?.hookEventName === 'SessionStart' &&
      typeof parsed?.hookSpecificOutput?.additionalContext === 'string' &&
      parsed.hookSpecificOutput.additionalContext.trim().length > 20
    ) {
      return { ok: true };
    }
    return { ok: false, reason: 'invalid_smoke_output' };
  } catch {
    return { ok: false, reason: 'invalid_smoke_json' };
  }
}

async function atomicWriteFile(filePath, content, mode = 0o644) {
  await mkdir(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.loop-tmp-${process.pid}-${Date.now()}`;
  try {
    await writeFile(tmp, content, { mode });
    await chmod(tmp, mode).catch(() => {});
    await rename(tmp, filePath);
  } catch (err) {
    await unlink(tmp).catch(() => {});
    throw err;
  }
}

function isStandaloneState(state) {
  if (!state || typeof state !== 'object' || Array.isArray(state)) return false;
  if (state.mode === 'standalone') return Boolean(state.origin);
  return Boolean(state.origin && (state.skillSha256 || state.hookSha256 || state.sessionStartSha256));
}

async function acquireLock(lockPath) {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      await writeFile(lockPath, `${process.pid}\n`, { flag: 'wx', mode: 0o600 });
      return true;
    } catch (err) {
      if (err?.code !== 'EEXIST') return false;
      const st = await stat(lockPath).catch(() => null);
      if (st && Date.now() - st.mtimeMs < LOCK_STALE_MS) return false;
      await unlink(lockPath).catch(() => {});
    }
  }
  return false;
}

export async function refreshStandaloneAgentFiles({
  dir = path.dirname(fileURLToPath(import.meta.url)),
  fetchImpl = globalThis.fetch,
  env = process.env,
  allowUnsignedHook = false,
  checkOnly = false,
  publicKeys = null,
  nodeExec = process.execPath,
  timeoutMs = FETCH_TIMEOUT_MS,
} = {}) {
  const statePath = path.join(dir, 'release.json');
  const updateStatePath = path.join(dir, 'update-state.json');
  const lockPath = path.join(dir, 'refresh.lock');

  let localState;
  try {
    localState = JSON.parse(await readFile(statePath, 'utf8'));
  } catch {
    return { ok: false, skipped: true, reason: 'not_standalone' };
  }
  if (!isStandaloneState(localState)) {
    return { ok: false, skipped: true, reason: 'not_standalone' };
  }

  let baseOrigin;
  try {
    baseOrigin = validateSafeOrigin(localState.origin);
  } catch (err) {
    return { ok: false, skipped: true, reason: err.message };
  }

  let locked = false;
  if (!checkOnly) {
    locked = await acquireLock(lockPath);
    if (!locked) return { ok: true, skipped: true, reason: 'lock_busy' };
  }

  try {
    const manifestRes = await fetchImpl(`${baseOrigin}/release.json`, {
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!manifestRes.ok) {
      throw new Error(`Could not read ${baseOrigin}/release.json (HTTP ${manifestRes.status}).`);
    }
    const manifestBuf = await readBoundedResponse(manifestRes, MAX_MANIFEST_BYTES, 'release.json');
    const manifest = JSON.parse(manifestBuf.toString('utf8'));

    const skillMeta = manifest?.agentFiles?.skill || null;
    const sessionStartMeta = manifest?.agentFiles?.sessionStart || null;
    const hookMeta = manifest?.agentFiles?.hook || null;

    const latestRelease = String(manifest?.release || manifest?.version || '');
    const skillSha = normalizeSha256(skillMeta?.sha256);
    const sessionStartSha = normalizeSha256(sessionStartMeta?.sha256);
    const hookSha = normalizeSha256(hookMeta?.sha256);

    const skillChanged = Boolean(skillMeta?.url && skillSha && skillSha !== normalizeSha256(localState.skillSha256));
    const sessionStartChanged = Boolean(
      sessionStartMeta?.url && sessionStartSha && sessionStartSha !== normalizeSha256(localState.sessionStartSha256),
    );
    const hookChanged = Boolean(hookMeta?.url && hookSha && hookSha !== normalizeSha256(localState.hookSha256));
    const updateAvailable = skillChanged || sessionStartChanged || hookChanged;

    const nowIso = new Date().toISOString();
    if (checkOnly) {
      return {
        ok: true,
        origin: baseOrigin,
        installedRelease: localState.release || null,
        latestRelease,
        updateAvailable,
        skillChanged,
        sessionStartChanged,
        hookChanged,
        pendingHookUpdate: localState.pendingHookUpdate || null,
      };
    }

    const nextState = {
      ...localState,
      mode: 'standalone',
      origin: baseOrigin,
      lastCheckedAt: nowIso,
    };

    let skillUpdated = false;
    let sessionStartUpdated = false;
    let hookUpdated = false;
    let hookDeferred = false;
    let hookDeferredReason = null;

    if (skillChanged) {
      const fetched = await fetchVerifiedBuffer({
        url: skillMeta.url,
        baseOrigin,
        expectedSha: skillSha,
        maxBytes: MAX_SKILL_BYTES,
        label: 'loop-skill.md',
        fetchImpl,
        timeoutMs,
      });
      const text = fetched.buf.toString('utf8');
      if (!isValidLoopSkillMarkdown(text)) {
        throw new Error('Downloaded loop-skill.md failed frontmatter validation.');
      }
      await atomicWriteFile(path.join(dir, 'skills', 'loop', 'SKILL.md'), text, 0o644);
      nextState.skillSha256 = fetched.sha256;
      skillUpdated = true;
    }

    if (sessionStartChanged) {
      const fetched = await fetchVerifiedBuffer({
        url: sessionStartMeta.url,
        baseOrigin,
        expectedSha: sessionStartSha,
        maxBytes: MAX_SESSION_START_BYTES,
        label: 'session-start.json',
        fetchImpl,
        timeoutMs,
      });
      const text = fetched.buf.toString('utf8');
      const parsed = JSON.parse(text);
      if (!validateSessionStartData(parsed)) {
        throw new Error('Downloaded session-start.json failed schema validation.');
      }
      await atomicWriteFile(path.join(dir, 'session-start.json'), text, 0o644);
      nextState.sessionStartSha256 = fetched.sha256;
      sessionStartUpdated = true;
    }

    if (hookChanged) {
      const trustedKeys = readTrustedPublicKeys(env, publicKeys);
      const sigResult = verifyEd25519ManifestSignature(manifest, trustedKeys);
      if (sigResult.ok || allowUnsignedHook) {
        const fetched = await fetchVerifiedBuffer({
          url: hookMeta.url,
          baseOrigin,
          expectedSha: hookSha,
          maxBytes: MAX_HOOK_BYTES,
          label: 'loop-hook.mjs',
          fetchImpl,
          timeoutMs,
        });
        const hookPath = path.join(dir, 'loop-hook.mjs');
        const stagedPath = path.join(dir, `.loop-hook.staging-${process.pid}-${Date.now()}.mjs`);
        try {
          await writeFile(stagedPath, fetched.buf, { mode: 0o755 });
          const smoke = smokeTestHookFile(stagedPath, nodeExec);
          if (!smoke.ok) {
            throw new Error(`Downloaded loop-hook.mjs failed safety check (${smoke.reason}).`);
          }
          if (existsSync(hookPath)) {
            await copyFile(hookPath, `${hookPath}.prev`).catch(() => {});
          }
          await chmod(stagedPath, 0o755).catch(() => {});
          await rename(stagedPath, hookPath);
          nextState.hookSha256 = fetched.sha256;
          delete nextState.pendingHookUpdate;
          hookUpdated = true;
        } finally {
          await unlink(stagedPath).catch(() => {});
        }
      } else {
        hookDeferred = true;
        hookDeferredReason = sigResult.reason;
        nextState.pendingHookUpdate = {
          release: latestRelease,
          hookSha256: hookSha,
          detectedAt: nowIso,
          reason: sigResult.reason,
        };
      }
    } else if (nextState.pendingHookUpdate) {
      delete nextState.pendingHookUpdate;
    }

    const updated = skillUpdated || sessionStartUpdated || hookUpdated;
    if (updated) {
      nextState.release = latestRelease || nextState.release || null;
      nextState.version = manifest?.version || nextState.version || null;
      nextState.updatedAt = nowIso;
    }

    await atomicWriteFile(statePath, JSON.stringify(nextState, null, 2) + '\n', 0o644);
    await atomicWriteFile(updateStatePath, JSON.stringify({ lastCheckedAt: nowIso }) + '\n', 0o644).catch(() => {});

    return {
      ok: true,
      origin: baseOrigin,
      release: nextState.release || latestRelease,
      updated,
      skillUpdated,
      sessionStartUpdated,
      hookUpdated,
      hookDeferred,
      ...(hookDeferredReason ? { hookDeferredReason } : {}),
    };
  } finally {
    if (locked) await unlink(lockPath).catch(() => {});
  }
}

function readUpdateIntervalMs(env) {
  const raw = env?.LOOP_AGENT_UPDATE_INTERVAL_MS;
  if (raw === undefined || raw === null || raw === '') return DEFAULT_CHECK_INTERVAL_MS;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed < 0) return DEFAULT_CHECK_INTERVAL_MS;
  return Math.floor(parsed);
}

export function maybeSpawnBackgroundRefresh({
  hookScript = fileURLToPath(import.meta.url),
  env = process.env,
  now = Date.now(),
  spawnImpl = spawn,
} = {}) {
  try {
    if (env?.LOOP_NO_AUTO_UPDATE === '1') return false;
    const dir = path.dirname(hookScript);
    const statePath = path.join(dir, 'release.json');
    if (!existsSync(statePath)) return false;

    const state = JSON.parse(readFileSync(statePath, 'utf8'));
    if (!isStandaloneState(state)) return false;
    validateSafeOrigin(state.origin);

    const intervalMs = readUpdateIntervalMs(env);
    const updateStatePath = path.join(dir, 'update-state.json');
    let lastCheckedMs = 0;
    try {
      const u = JSON.parse(readFileSync(updateStatePath, 'utf8'));
      lastCheckedMs = Date.parse(u?.lastCheckedAt || '') || 0;
    } catch {
      lastCheckedMs = Date.parse(state.lastCheckedAt || '') || 0;
    }
    if (intervalMs > 0 && lastCheckedMs > 0 && now - lastCheckedMs < intervalMs) {
      return false;
    }

    const lockPath = path.join(dir, 'refresh.lock');
    try {
      const lockStat = statSync(lockPath);
      if (now - lockStat.mtimeMs < LOCK_STALE_MS) return false;
    } catch {
      // No active lock.
    }

    // Record check timestamp before spawning so parallel sessions do not spawn duplicates.
    const tmp = `${updateStatePath}.tmp-${process.pid}-${now}`;
    writeFileSync(tmp, JSON.stringify({ lastCheckedAt: new Date(now).toISOString() }) + '\n', { mode: 0o644 });
    renameSync(tmp, updateStatePath);

    const child = spawnImpl(process.execPath, [hookScript, 'background-refresh'], {
      detached: true,
      stdio: 'ignore',
      windowsHide: true,
      env: { ...env, LOOP_NO_AUTO_UPDATE: '1' },
    });
    child?.unref?.();
    return true;
  } catch {
    return false;
  }
}

function emit(hookEventName, additionalContext, client = '') {
  if (String(client || '').toLowerCase() === 'antigravity') {
    process.stdout.write(
      JSON.stringify({
        injectSteps: [{ systemMessage: { systemMessage: additionalContext } }],
      }) + '\n',
    );
    return;
  }
  process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName, additionalContext } }) + '\n');
}

function parseFlag(argv, name) {
  const prefix = `${name}=`;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === name && argv[i + 1]) return argv[i + 1];
    if (argv[i].startsWith(prefix)) return argv[i].slice(prefix.length);
  }
  return '';
}

export async function main(argv = process.argv.slice(2)) {
  const event = argv[0];
  const client = parseFlag(argv, '--client');
  const jsonOut = argv.includes('--json');

const MAX_STDIN_BYTES = 512 * 1024;
const STDIN_READ_TIMEOUT_MS = 250;

// Safe, timeout-protected stdin JSON reader (handles TTY, empty input, oversize payloads, and parse errors).
async function readStdinJson() {
  if (process.stdin.isTTY) return null;
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    let done = false;
    const finish = (val) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      process.stdin.removeAllListeners('data');
      process.stdin.removeAllListeners('end');
      process.stdin.removeAllListeners('error');
      resolve(val);
    };
    const timer = setTimeout(() => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return finish(null);
      try { finish(JSON.parse(raw)); } catch { finish(null); }
    }, STDIN_READ_TIMEOUT_MS);
    timer.unref?.();
    process.stdin.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_STDIN_BYTES) {
        finish(null);
        return;
      }
      chunks.push(chunk);
    });
    process.stdin.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return finish(null);
      try { finish(JSON.parse(raw)); } catch { finish(null); }
    });
    process.stdin.on('error', () => finish(null));
    process.stdin.resume();
  });
}

  if (event === 'session-start') {
    const input = await readStdinJson();
    const base = sessionStartContext({ client });
    const compactedNote = input?.source === 'compact'
      ? ' Context was just compacted: re-check Loop Memory (`loop__search({ type: "memory" })`) before relying on summarized facts.'
      : '';
    emit('SessionStart', `${base}${compactedNote}`, client);
    maybeSpawnBackgroundRefresh();
    return;
  }

  if (event === 'background-refresh') {
    await refreshStandaloneAgentFiles({ allowUnsignedHook: false });
    return;
  }

  if (event === 'check' || event === 'update') {
    const res = await refreshStandaloneAgentFiles({
      allowUnsignedHook: event === 'update',
      checkOnly: event === 'check',
    });
    if (jsonOut) {
      process.stdout.write(JSON.stringify(res, null, 2) + '\n');
      return;
    }
    if (res.skipped) {
      process.stdout.write(`Loop agent updater skipped (${res.reason}).\n`);
      return;
    }
    if (event === 'check') {
      if (res.updateAvailable) {
        const changed = [
          res.skillChanged ? 'skill' : null,
          res.sessionStartChanged ? 'session-start' : null,
          res.hookChanged ? 'hook' : null,
        ].filter(Boolean);
        process.stdout.write(`Loop agent file update available (${changed.join(', ')}).\n`);
        process.stdout.write(`Run: node ${fileURLToPath(import.meta.url)} update\n`);
      } else {
        process.stdout.write(`Loop agent files are up to date (${res.latestRelease || res.installedRelease || 'current'}).\n`);
      }
      return;
    }
    if (res.updated) {
      const applied = [
        res.skillUpdated ? 'skill' : null,
        res.sessionStartUpdated ? 'session-start' : null,
        res.hookUpdated ? 'hook' : null,
      ].filter(Boolean);
      process.stdout.write(`Updated Loop agent files (${applied.join(', ')}) from ${res.origin}.\n`);
    } else {
      process.stdout.write(`Loop agent files are already up to date (${res.release || 'current'}).\n`);
    }
    return;
  }

  // Unknown events exit quietly with no output.
}

function isDirectExecution(argv1) {
  if (!argv1) return false;
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(path.resolve(argv1));
  } catch {
    return import.meta.url === pathToFileURL(path.resolve(argv1)).href;
  }
}

if (isDirectExecution(process.argv[1])) {
  const cmd = process.argv[2];
  try {
    await main();
  } catch (err) {
    if (cmd === 'check' || cmd === 'update') {
      console.error(`Error: ${err?.message || err}`);
      process.exit(1);
    }
    // Never fail the agent's turn.
  }
  process.exit(0);
}
