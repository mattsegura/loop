// End-to-end tests for Loop release publishing, download routes, SHA-256 verification,
// `loop` CLI update/rollback, and hosted agent `connect.mjs --update`.

import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn, spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import http from 'node:http';
import { lstat, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

import { startServer } from '../server.mjs';
import {
  isNodeVersionSupported,
  isValidTarballFilename,
  sha256Buffer,
  sha256File,
  signAgentFilesManifest,
  verifyAgentFilesSignature,
} from '../lib/release.mjs';
import {
  DEFAULT_SESSION_START_DATA,
  TRUSTED_RELEASE_PUBLIC_KEYS,
  maybeSpawnBackgroundRefresh,
  refreshStandaloneAgentFiles,
  sessionStartContext,
  validateSessionStartData,
  verifyEd25519ManifestSignature,
} from '../hooks/loop-hook.mjs';
import { runConnectCli } from '../scripts/connect-agents.mjs';
import { runLoopCli, validateReleaseOrigin } from '../scripts/loop-cli.mjs';
import { installAgentHooks, refreshAgentHooks } from '../lib/agent-hooks.mjs';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

async function makeMockReleaseArchive(outDir, { releaseTag, commit, notes = '' }) {
  const stage = await mkdtemp(path.join(os.tmpdir(), 'loop-tar-stage-'));
  try {
    await writeFile(path.join(stage, 'RELEASE'), `${releaseTag} ${commit}\n`);
    await writeFile(path.join(stage, 'package.json'), JSON.stringify({ name: 'loop-local-hub', version: '1.0.0', type: 'module' }));
    await writeFile(path.join(stage, 'server.mjs'), 'export const loaded = true;\n');
    await mkdir(path.join(stage, 'scripts'), { recursive: true });
    await writeFile(path.join(stage, 'scripts', 'loop-cli.mjs'), 'console.log("ok");\n');
    await mkdir(path.join(stage, 'hooks'), { recursive: true });
    await writeFile(path.join(stage, 'hooks', 'loop-hook.mjs'), '#!/usr/bin/env node\n');
    await mkdir(path.join(stage, 'skills', 'loop'), { recursive: true });
    await writeFile(path.join(stage, 'skills', 'loop', 'SKILL.md'), `---\nname: "loop"\n---\n# Loop ${releaseTag}\n`);

    const safeTag = releaseTag.replace(/\//g, '-');
    const filename = `loop-${safeTag}.tar.gz`;
    const tarPath = path.join(outDir, filename);
    execFileSync('tar', ['-czf', tarPath, '-C', stage, '.']);
    const sha256 = await sha256File(tarPath);
    const bytes = (await readFile(tarPath)).length;
    const manifest = {
      release: releaseTag,
      commit,
      publishedAt: '2026-11-25T12:00:00Z',
      notes,
      tarball: { filename, sha256, bytes },
    };
    await writeFile(path.join(outDir, 'release.json'), JSON.stringify(manifest, null, 2) + '\n');
    return { filename, tarPath, sha256, bytes, manifest };
  } finally {
    await rm(stage, { recursive: true, force: true });
  }
}

test('release helpers validate semver, filenames, and update origins strictly', () => {
  assert.equal(isNodeVersionSupported('22.13.0', '22.13.0'), true);
  assert.equal(isNodeVersionSupported('24.0.0', '22.13.0'), true);
  assert.equal(isNodeVersionSupported('22.12.9', '22.13.0'), false);

  assert.equal(isValidTarballFilename('loop-release-20261125-120000.tar.gz'), true);
  assert.equal(isValidTarballFilename('../loop-latest.tar.gz'), false);
  assert.equal(isValidTarballFilename('other.tar.gz'), false);

  assert.equal(validateReleaseOrigin('https://useloop.sh/release.json'), 'https://useloop.sh');
  assert.equal(validateReleaseOrigin('http://127.0.0.1:8799'), 'http://127.0.0.1:8799');
  assert.throws(() => validateReleaseOrigin('http://evil.example.com'), /https/);
  assert.throws(() => validateReleaseOrigin('https://user:pass@useloop.sh'), /credentials/);
});

test('server serves /release.json, /install.sh, /agent-files/*, /downloads/*, real MCP version, and /health version', async (t) => {
  const home = await mkdtemp(path.join(os.tmpdir(), 'loop-rel-srv-'));
  const releasesDir = path.join(home, 'releases');
  await mkdir(releasesDir, { recursive: true });
  await mkdir(path.join(home, 'data'), { recursive: true });
  const rel1 = await makeMockReleaseArchive(releasesDir, {
    releaseTag: 'release/20261125-120000',
    commit: '1111111111111111111111111111111111111111',
    notes: 'First downloadable release.',
  });

  const srv = await startServer({
    port: 0,
    dataDir: path.join(home, 'data'),
    home,
    releasesDir,
    authMode: 'local-test',
    detectLocalAgents: false,
    autoSync: false,
  });
  // Close the server before its folder goes: a server that still writes there makes the delete fail,
  // and a failed hook leaves the server open, so the test file never ends.
  t.after(async () => {
    await srv.close();
    await rm(home, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${srv.port}`;

  // /health includes version and keeps app/ok fields.
  const health = await (await fetch(`${base}/health?detail=1`)).json();
  assert.equal(health.app, 'loop-hub');
  assert.equal(health.ok, true);
  assert.ok(typeof health.version === 'string' && health.version.length > 0);

  // MCP initialize exposes real build/version instead of hardcoded 2.0.0.
  const setupRes = await fetch(`${base}/api/auth/setup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'test-password-1234' }),
  });
  const cookie = setupRes.headers.get('set-cookie').split(';')[0];
  const agentRes = await (await fetch(`${base}/api/agents`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookie },
    body: JSON.stringify({ name: 'Version Checker', kind: 'other', profile: 'all', canManage: true }),
  })).json();
  const initRes = await (await fetch(`${base}/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      Authorization: `Bearer ${agentRes.token}`,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1.0' } } }),
  })).json();
  assert.equal(initRes.result.serverInfo.version, health.version);
  assert.notEqual(initRes.result.serverInfo.version, '2.0.0');

  // /release.json lists tarball + agent file hashes.
  const manifest = await (await fetch(`${base}/release.json`)).json();
  assert.equal(manifest.release, 'release/20261125-120000');
  assert.equal(manifest.tarball.sha256, rel1.sha256);
  assert.equal(manifest.tarball.url, `${base}/downloads/loop-latest.tar.gz`);
  assert.equal(manifest.tarball.versionedUrl, `${base}/downloads/${rel1.filename}`);
  assert.match(manifest.agentFiles.skill.sha256, /^[0-9a-f]{64}$/);
  assert.match(manifest.agentFiles.sessionStart.sha256, /^[0-9a-f]{64}$/);
  assert.match(manifest.agentFiles.hook.sha256, /^[0-9a-f]{64}$/);
  assert.match(manifest.agentFiles.connect.sha256, /^[0-9a-f]{64}$/);

  // /downloads/loop-latest.tar.gz matches SHA-256 and blocks path traversal.
  const dlRes = await fetch(manifest.tarball.url);
  assert.equal(dlRes.status, 200);
  const dlBuf = Buffer.from(await dlRes.arrayBuffer());
  assert.equal(sha256Buffer(dlBuf), rel1.sha256);
  assert.equal((await fetch(`${base}/downloads/..%2Fsecret.tar.gz`)).status, 404);

  // /agent-files/* match manifest hashes.
  const skillRes = await fetch(manifest.agentFiles.skill.url);
  assert.equal(skillRes.status, 200);
  assert.equal(sha256Buffer(Buffer.from(await skillRes.arrayBuffer())), manifest.agentFiles.skill.sha256);
  const sessionStartRes = await fetch(manifest.agentFiles.sessionStart.url);
  assert.equal(sessionStartRes.status, 200);
  assert.equal(sha256Buffer(Buffer.from(await sessionStartRes.arrayBuffer())), manifest.agentFiles.sessionStart.sha256);
  const hookRes = await fetch(manifest.agentFiles.hook.url);
  assert.equal(hookRes.status, 200);
  assert.equal(sha256Buffer(Buffer.from(await hookRes.arrayBuffer())), manifest.agentFiles.hook.sha256);

  // /install.sh substitutes the server origin.
  const installScript = await (await fetch(`${base}/install.sh`)).text();
  assert.ok(installScript.includes(`DEFAULT_ORIGIN='${base}'`));

  // /connect.mjs bundle loads without syntax, duplicate identifier, or missing relative import errors,
  // and executes cleanly when piped via stdin (`curl .../connect.mjs | node - --check`).
  const connectRes = await fetch(`${base}/connect.mjs`);
  assert.equal(connectRes.status, 200);
  const bundleText = await connectRes.text();
  assert.doesNotMatch(bundleText, /^\s*import\s+[^'"]*['"]\.\.?\//m);
  const bundlePath = path.join(home, 'connect-bundle.mjs');
  await writeFile(bundlePath, bundleText);
  execFileSync(process.execPath, ['--check', bundlePath]);

  const pipedHelp = spawnSync(process.execPath, ['-', '--help'], {
    input: bundleText,
    encoding: 'utf8',
    cwd: os.tmpdir(),
    env: { ...process.env, HOME: home, LOOP_HOME: path.join(home, '.loop-pipe-test'), LOOP_NO_AUTO_UPDATE: '1' },
  });
  assert.equal(pipedHelp.status, 0, pipedHelp.stderr);
  assert.match(pipedHelp.stdout, /Usage:/);

  const pipedCheck = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['-', '--url', base, '--check', '--json'], {
      cwd: os.tmpdir(),
      env: { ...process.env, HOME: home, LOOP_HOME: path.join(home, '.loop-pipe-test'), LOOP_NO_AUTO_UPDATE: '1' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => { stdout += c; });
    child.stderr.on('data', (c) => { stderr += c; });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
    child.stdin.end(bundleText);
  });
  assert.equal(pipedCheck.status, 0, pipedCheck.stderr);
  const pipedCheckJson = JSON.parse(pipedCheck.stdout);
  assert.equal(pipedCheckJson.ok, true);
  assert.equal(pipedCheckJson.updateAvailable, true);
});

test('connect-agents --update and --check refresh hosted agent skill and hook with SHA-256 check and no sign-in', async (t) => {
  const home = await mkdtemp(path.join(os.tmpdir(), 'loop-agent-upd-'));
  await mkdir(path.join(home, '.claude'), { recursive: true });
  await mkdir(path.join(home, '.codex'), { recursive: true });
  await writeFile(path.join(home, '.claude', 'settings.json'), JSON.stringify({ theme: 'dark' }, null, 2));

  const srv = await startServer({
    port: 0,
    dataDir: path.join(home, 'data'),
    home,
    authMode: 'local-test',
    detectLocalAgents: false,
    autoSync: false,
  });
  // Close the server before its folder goes: a server that still writes there makes the delete fail,
  // and a failed hook leaves the server open, so the test file never ends.
  t.after(async () => {
    await srv.close();
    await rm(home, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${srv.port}`;

  const logs = [];
  const checkBefore = await runConnectCli(['--url', base, '--check'], { home, env: {}, log: (l) => logs.push(l) });
  assert.equal(checkBefore.updateAvailable, true);

  const updated = await runConnectCli(['--url', base, '--update'], { home, env: {}, log: (l) => logs.push(l) });
  assert.equal(updated.ok, true);
  assert.equal(updated.updated, true);

  // Verify standalone files were written and symlinked into Claude Code and Codex.
  const skillText = await readFile(path.join(home, '.loop', 'agent-files', 'skills', 'loop', 'SKILL.md'), 'utf8');
  assert.match(skillText, /loop__search/);
  const claudeLink = await lstat(path.join(home, '.claude', 'skills', 'loop'));
  assert.equal(claudeLink.isSymbolicLink(), true);
  const codexLink = await lstat(path.join(home, '.codex', 'skills', 'loop'));
  assert.equal(codexLink.isSymbolicLink(), true);

  // Verify SessionStart hook was added while preserving existing keys.
  const claudeSettings = JSON.parse(await readFile(path.join(home, '.claude', 'settings.json'), 'utf8'));
  assert.equal(claudeSettings.theme, 'dark');
  assert.ok(claudeSettings.hooks.SessionStart.some((g) => g.hooks.some((h) => h.command.includes('loop-hook.mjs'))));

  // Subsequent --check reports up to date.
  const checkAfter = await runConnectCli(['--url', base, '--check'], { home, env: {}, log: () => {} });
  assert.equal(checkAfter.updateAvailable, false);
});

test('loop CLI downloads, verifies SHA-256, updates, refuses corrupt checksums, and rolls back cleanly', async (t) => {
  const home = await mkdtemp(path.join(os.tmpdir(), 'loop-cli-upd-'));
  const releasesDir = path.join(home, 'srv-releases');
  await mkdir(releasesDir, { recursive: true });
  await makeMockReleaseArchive(releasesDir, {
    releaseTag: 'release/20261125-120000',
    commit: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    notes: 'Initial release.',
  });

  const srv = await startServer({
    port: 0,
    dataDir: path.join(home, 'srv-data'),
    home: path.join(home, 'srv-home'),
    releasesDir,
    authMode: 'local-test',
    detectLocalAgents: false,
    autoSync: false,
  });
  // Close the server before its folder goes: a server that still writes there makes the delete fail,
  // and a failed hook leaves the server open, so the test file never ends.
  t.after(async () => {
    await srv.close();
    await rm(home, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${srv.port}`;

  const clientHome = path.join(home, 'client-home');
  const installRoot = path.join(clientHome, '.loop', 'app');
  const binDir = path.join(clientHome, '.local', 'bin');
  const deps = {
    home: clientHome,
    env: {},
    installRoot,
    binDir,
    log: () => {},
    skipNpmCi: true,
    skipRestart: true,
  };

  // First update installs release 1 and writes the `loop` shim.
  const first = await runLoopCli(['update', '--url', base, '--no-hooks'], deps);
  assert.equal(first.ok, true);
  assert.equal(first.updated, true);
  assert.equal(first.version, 'release/20261125-120000');
  const shim = await readFile(path.join(binDir, 'loop'), 'utf8');
  assert.match(shim, /loop-cli\.mjs/);

  // Re-running update when already on latest is a no-op.
  const noop = await runLoopCli(['update', '--url', base, '--no-hooks'], deps);
  assert.equal(noop.updated, false);

  // Publish release 2, then update and verify previous symlink + rollback.
  await makeMockReleaseArchive(releasesDir, {
    releaseTag: 'release/20261125-130000',
    commit: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
    notes: 'Second release.',
  });

  const checked = await runLoopCli(['check', '--url', base], deps);
  assert.equal(checked.updateAvailable, true);
  assert.equal(checked.latest, 'release/20261125-130000');

  const second = await runLoopCli(['update', '--url', base, '--no-hooks'], deps);
  assert.equal(second.updated, true);
  assert.equal(second.version, 'release/20261125-130000');
  assert.equal(second.previous, 'release/20261125-120000');

  // Tamper with release.json sha256 -> update MUST refuse and keep release 2 active.
  const tampered = JSON.parse(await readFile(path.join(releasesDir, 'release.json'), 'utf8'));
  tampered.release = 'release/20261125-140000';
  tampered.tarball.sha256 = '0'.repeat(64);
  await writeFile(path.join(releasesDir, 'release.json'), JSON.stringify(tampered));
  await assert.rejects(() => runLoopCli(['update', '--url', base, '--no-hooks'], deps), /SHA-256 mismatch/);
  assert.equal(await realpath(path.join(installRoot, 'current')), await realpath(second.dir));

  // Rollback switches cleanly back to release 1.
  const rolled = await runLoopCli(['rollback', '--no-hooks'], deps);
  assert.equal(rolled.ok, true);
  assert.equal(rolled.rolledBack, true);
  assert.equal(rolled.version, 'release/20261125-120000');
  assert.equal(await realpath(path.join(installRoot, 'current')), await realpath(first.dir));
});

test('hooks/session-start.json matches built-in defaults and rejects malformed schemas', async () => {
  const fileData = JSON.parse(await readFile(path.join(ROOT, 'hooks', 'session-start.json'), 'utf8'));
  assert.ok(validateSessionStartData(fileData));
  for (const client of ['claude-code', 'codex', 'muse', 'cursor', '']) {
    assert.equal(
      sessionStartContext({ client, data: fileData }),
      sessionStartContext({ client, data: DEFAULT_SESSION_START_DATA }),
    );
  }
  assert.equal(validateSessionStartData({ schemaVersion: 2 }), null);
  assert.equal(validateSessionStartData({ ...fileData, lines: [] }), null);
  assert.equal(validateSessionStartData({ ...fileData, connectHelp: { '../bad': 'x' } }), null);
  assert.equal(validateSessionStartData({ ...fileData, orderRule: 'bad\u0000text' }), null);
});

test('Ed25519 agent-files signing verifies valid manifests and rejects tampering or wrong keys', () => {
  assert.ok(TRUSTED_RELEASE_PUBLIC_KEYS.length >= 1);
  assert.equal(
    verifyEd25519ManifestSignature(
      { release: 'r1', agentFiles: {}, agentFilesSignature: { alg: 'ed25519', sig: Buffer.alloc(64).toString('base64') } },
      TRUSTED_RELEASE_PUBLIC_KEYS,
    ).ok,
    false,
  );

  const keyA = generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const keyB = generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const hashes = {
    release: 'release/20261128-000000',
    skillSha256: 'a'.repeat(64),
    sessionStartSha256: 'b'.repeat(64),
    hookSha256: 'c'.repeat(64),
  };
  const sig = signAgentFilesManifest(hashes, keyA.privateKey);
  assert.equal(sig.alg, 'ed25519');
  assert.equal(verifyAgentFilesSignature(sig, hashes, [keyA.publicKey]).ok, true);
  assert.equal(verifyAgentFilesSignature(sig, hashes, [keyB.publicKey]).ok, false);
  assert.equal(
    verifyAgentFilesSignature(sig, { ...hashes, hookSha256: 'd'.repeat(64) }, [keyA.publicKey]).ok,
    false,
  );

  const manifest = {
    release: hashes.release,
    agentFiles: {
      skill: { sha256: hashes.skillSha256 },
      sessionStart: { sha256: hashes.sessionStartSha256 },
      hook: { sha256: hashes.hookSha256 },
    },
    agentFilesSignature: sig,
  };
  assert.equal(verifyEd25519ManifestSignature(manifest, [keyA.publicKey]).ok, true);
  assert.equal(verifyEd25519ManifestSignature(manifest, []).ok, false);
  assert.equal(
    verifyEd25519ManifestSignature(
      { ...manifest, agentFiles: { ...manifest.agentFiles, hook: { sha256: 'f'.repeat(64) } } },
      [keyA.publicKey],
    ).ok,
    false,
  );
});

async function startMockAgentFilesServer(initial) {
  const state = { ...initial };
  let manifestHits = 0;
  const server = http.createServer((req, res) => {
    const origin = `http://127.0.0.1:${server.address().port}`;
    if (req.url === '/redirect-skill') {
      res.writeHead(302, { Location: `${origin}/agent-files/loop-skill.md` });
      return res.end();
    }
    if (req.url === '/release.json') {
      manifestHits += 1;
      const skillBuf = Buffer.from(state.skill, 'utf8');
      const sessionStartBuf = Buffer.from(state.sessionStart, 'utf8');
      const hookBuf = Buffer.from(state.hook, 'utf8');
      const skillSha256 = state.overrideSkillSha || sha256Buffer(skillBuf);
      const sessionStartSha256 = state.overrideSessionStartSha || sha256Buffer(sessionStartBuf);
      const hookSha256 = state.overrideHookSha || sha256Buffer(hookBuf);
      const sig = state.privateKey
        ? signAgentFilesManifest(
            { release: state.release, skillSha256, sessionStartSha256, hookSha256 },
            state.privateKey,
          )
        : undefined;
      const body = JSON.stringify({
        app: 'loop-hub',
        version: '1.0.0',
        release: state.release,
        agentFiles: {
          skill: { url: state.skillUrl || `${origin}/agent-files/loop-skill.md`, sha256: skillSha256 },
          sessionStart: {
            url: state.sessionStartUrl || `${origin}/agent-files/session-start.json`,
            sha256: sessionStartSha256,
          },
          hook: { url: state.hookUrl || `${origin}/agent-files/loop-hook.mjs`, sha256: hookSha256 },
        },
        ...(sig ? { agentFilesSignature: sig } : {}),
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(body);
    }
    if (req.url === '/agent-files/loop-skill.md') {
      res.writeHead(200, { 'Content-Type': 'text/markdown; charset=utf-8' });
      return res.end(state.skill);
    }
    if (req.url === '/agent-files/session-start.json') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      return res.end(state.sessionStart);
    }
    if (req.url === '/agent-files/loop-hook.mjs') {
      res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8' });
      return res.end(state.hook);
    }
    res.writeHead(404);
    res.end('not found');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    origin: `http://127.0.0.1:${server.address().port}`,
    state,
    getManifestHits: () => manifestHits,
    close: () => new Promise((resolve) => { server.closeAllConnections?.(); server.close(resolve); }),
  };
}

test('standalone background refresh updates SKILL.md and session-start.json silently, guards loop-hook.mjs with Ed25519, and never false-positives on release tag', async (t) => {
  const home = await mkdtemp(path.join(os.tmpdir(), 'loop-auto-refresh-'));
  await mkdir(path.join(home, '.claude'), { recursive: true });
  await mkdir(path.join(home, '.cursor'), { recursive: true });

  const initialSkill = await readFile(path.join(ROOT, 'skills', 'loop', 'SKILL.md'), 'utf8');
  const initialSessionStart = await readFile(path.join(ROOT, 'hooks', 'session-start.json'), 'utf8');
  const initialHook = await readFile(path.join(ROOT, 'hooks', 'loop-hook.mjs'), 'utf8');

  const mock = await startMockAgentFilesServer({
    release: 'release/20261128-000001',
    skill: initialSkill,
    sessionStart: initialSessionStart,
    hook: initialHook,
    privateKey: null,
  });
  // Close the server before its folder goes: a server that still writes there makes the delete fail,
  // and a failed hook leaves the server open, so the test file never ends.
  t.after(async () => {
    await mock.close();
    await rm(home, { recursive: true, force: true });
  });

  // 1. Initial install via connect-agents --update writes skill, session-start.json, hook, and symlinks.
  const installed = await runConnectCli(['--url', mock.origin, '--update'], { home, env: {}, log: () => {} });
  assert.equal(installed.ok, true);
  const agentFilesDir = path.join(home, '.loop', 'agent-files');
  const hookPath = path.join(agentFilesDir, 'loop-hook.mjs');
  const skillPath = path.join(agentFilesDir, 'skills', 'loop', 'SKILL.md');
  const sessionStartPath = path.join(agentFilesDir, 'session-start.json');
  assert.equal((await lstat(path.join(home, '.cursor', 'skills', 'loop'))).isSymbolicLink(), true);

  // 2. Unrelated server release tag bump MUST NOT report updateAvailable.
  mock.state.release = 'release/20261128-000002';
  const connectCheck = await runConnectCli(['--url', mock.origin, '--check'], { home, env: {}, log: () => {} });
  assert.equal(connectCheck.updateAvailable, false);
  const hookCheck = await refreshStandaloneAgentFiles({ dir: agentFilesDir, checkOnly: true });
  assert.equal(hookCheck.updateAvailable, false);

  // 3. Local Loop checkout (no sibling release.json) and LOOP_NO_AUTO_UPDATE=1 never spawn background refresh.
  let spawnCount = 0;
  assert.equal(
    maybeSpawnBackgroundRefresh({
      hookScript: path.join(ROOT, 'hooks', 'loop-hook.mjs'),
      env: { LOOP_AGENT_UPDATE_INTERVAL_MS: '0' },
      spawnImpl: () => { spawnCount += 1; },
    }),
    false,
  );
  assert.equal(
    maybeSpawnBackgroundRefresh({
      hookScript: hookPath,
      env: { LOOP_NO_AUTO_UPDATE: '1', LOOP_AGENT_UPDATE_INTERVAL_MS: '0' },
      spawnImpl: () => { spawnCount += 1; },
    }),
    false,
  );
  // Fresh install is throttled within the default 6h window.
  assert.equal(
    maybeSpawnBackgroundRefresh({
      hookScript: hookPath,
      env: {},
      spawnImpl: () => { spawnCount += 1; },
    }),
    false,
  );
  assert.equal(spawnCount, 0);

  // 4. Publish updated SKILL.md, updated session-start.json, AND unsigned loop-hook.mjs change.
  const updatedSkill = `${initialSkill}\n<!-- updated-skill-v2 -->\n`;
  const parsedSS = JSON.parse(initialSessionStart);
  const updatedSessionStartObj = {
    ...parsedSS,
    lines: [...parsedSS.lines, 'Fresh server session-start rule v2.'],
  };
  const updatedHookV2 = `${initialHook}\n// signed-hook-v2\n`;
  mock.state.release = 'release/20261128-000003';
  mock.state.skill = updatedSkill;
  mock.state.sessionStart = JSON.stringify(updatedSessionStartObj, null, 2) + '\n';
  mock.state.hook = updatedHookV2;

  // Trigger real session-start subprocess with 0ms interval -> emits immediately and spawns detached refresh.
  const sessionRun1 = spawnSync(process.execPath, [hookPath, 'session-start', '--client', 'claude-code'], {
    encoding: 'utf8',
    timeout: 5_000,
    env: { ...process.env, LOOP_AGENT_UPDATE_INTERVAL_MS: '0' },
  });
  assert.equal(sessionRun1.status, 0);
  const out1 = JSON.parse(sessionRun1.stdout.trim());
  assert.equal(out1.hookSpecificOutput.hookEventName, 'SessionStart');
  assert.doesNotMatch(out1.hookSpecificOutput.additionalContext, /Fresh server session-start rule v2/);

  // Wait for detached background refresh to finish writing SKILL.md and session-start.json.
  const deadline = Date.now() + 5_000;
  while (Date.now() < deadline) {
    const curSkill = await readFile(skillPath, 'utf8').catch(() => '');
    const curSS = await readFile(sessionStartPath, 'utf8').catch(() => '');
    if (curSkill.includes('updated-skill-v2') && curSS.includes('Fresh server session-start rule v2')) break;
    await new Promise((r) => setTimeout(r, 40));
  }

  // Both Claude Code and Cursor symlinks now read the updated SKILL.md!
  assert.match(await readFile(path.join(home, '.claude', 'skills', 'loop', 'SKILL.md'), 'utf8'), /updated-skill-v2/);
  assert.match(await readFile(path.join(home, '.cursor', 'skills', 'loop', 'SKILL.md'), 'utf8'), /updated-skill-v2/);

  // Next session-start immediately uses updated session-start.json!
  const sessionRun2 = spawnSync(process.execPath, [hookPath, 'session-start', '--client', 'claude-code'], {
    encoding: 'utf8',
    timeout: 5_000,
    env: { ...process.env, LOOP_NO_AUTO_UPDATE: '1' },
  });
  assert.equal(sessionRun2.status, 0);
  const out2 = JSON.parse(sessionRun2.stdout.trim());
  assert.match(out2.hookSpecificOutput.additionalContext, /Fresh server session-start rule v2/);

  // Unsigned loop-hook.mjs was NOT silently overwritten in background; pendingHookUpdate was recorded.
  assert.doesNotMatch(await readFile(hookPath, 'utf8'), /signed-hook-v2/);
  const stateAfterUnsigned = JSON.parse(await readFile(path.join(agentFilesDir, 'release.json'), 'utf8'));
  assert.equal(stateAfterUnsigned.pendingHookUpdate?.release, 'release/20261128-000003');

  // 5. Sign the release with Ed25519 -> background refresh now updates loop-hook.mjs atomically with .prev backup!
  const keypair = generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  mock.state.privateKey = keypair.privateKey;
  const signedRes = await refreshStandaloneAgentFiles({
    dir: agentFilesDir,
    allowUnsignedHook: false,
    publicKeys: [keypair.publicKey],
  });
  assert.equal(signedRes.ok, true);
  assert.equal(signedRes.hookUpdated, true);
  assert.equal(signedRes.hookDeferred, false);
  assert.match(await readFile(hookPath, 'utf8'), /signed-hook-v2/);
  assert.doesNotMatch(await readFile(`${hookPath}.prev`, 'utf8'), /signed-hook-v2/);
  const stateAfterSigned = JSON.parse(await readFile(path.join(agentFilesDir, 'release.json'), 'utf8'));
  assert.equal(stateAfterSigned.pendingHookUpdate, undefined);

  // 6. Broken signed loop-hook.mjs fails syntax/smoke test and keeps current hook intact.
  mock.state.release = 'release/20261128-000004';
  mock.state.hook = 'this is not valid javascript {{{';
  await assert.rejects(
    () => refreshStandaloneAgentFiles({ dir: agentFilesDir, allowUnsignedHook: false, publicKeys: [keypair.publicKey] }),
    /failed safety check/,
  );
  assert.match(await readFile(hookPath, 'utf8'), /signed-hook-v2/);

  // 7. Security checks: SHA-256 mismatch, redirect, cross-origin URL, and invalid SKILL.md frontmatter all reject.
  mock.state.hook = updatedHookV2;
  mock.state.skill = '<html>not markdown</html>';
  await assert.rejects(
    () => refreshStandaloneAgentFiles({ dir: agentFilesDir, allowUnsignedHook: true }),
    /frontmatter validation/,
  );
  mock.state.skill = `${updatedSkill}\n<!-- v3 -->\n`;
  mock.state.overrideSkillSha = '0'.repeat(64);
  await assert.rejects(
    () => refreshStandaloneAgentFiles({ dir: agentFilesDir, allowUnsignedHook: true }),
    /SHA-256 mismatch/,
  );
  mock.state.overrideSkillSha = null;
  mock.state.skillUrl = `${mock.origin}/redirect-skill`;
  await assert.rejects(
    () => refreshStandaloneAgentFiles({ dir: agentFilesDir, allowUnsignedHook: true }),
  );
  mock.state.skillUrl = 'https://evil.example/loop-skill.md';
  await assert.rejects(
    () => refreshStandaloneAgentFiles({ dir: agentFilesDir, allowUnsignedHook: true }),
    /origin/,
  );

  // 8. Explicit local CLI `node loop-hook.mjs update` works without curl | node.
  mock.state.skillUrl = null;
  mock.state.privateKey = null;
  mock.state.release = 'release/20261128-000005';
  mock.state.hook = `${initialHook}\n// explicit-local-update-v3\n`;
  const explicitRun = await execFileAsync(process.execPath, [hookPath, 'update', '--json'], {
    encoding: 'utf8',
    timeout: 10_000,
    env: { ...process.env, LOOP_NO_AUTO_UPDATE: '1' },
  });
  const explicitJson = JSON.parse(explicitRun.stdout.trim());
  assert.equal(explicitJson.ok, true);
  assert.equal(explicitJson.skillUpdated, true);
  assert.equal(explicitJson.hookUpdated, true);
  assert.match(await readFile(hookPath, 'utf8'), /explicit-local-update-v3/);
});

test('refreshAgentHooks preserves standalone hosted hooks and Turn-1 context mentions skills and personal Projects', async (t) => {
  const home = await mkdtemp(path.join(os.tmpdir(), 'loop-preserve-standalone-'));
  t.after(() => rm(home, { recursive: true, force: true }));

  const claudeDir = path.join(home, '.claude');
  const standaloneHook = path.join(home, '.loop', 'agent-files', 'loop-hook.mjs');
  const standaloneSkillDir = path.join(home, '.loop', 'agent-files', 'skills', 'loop');
  await mkdir(claudeDir, { recursive: true });
  await mkdir(standaloneSkillDir, { recursive: true });
  await writeFile(path.join(standaloneSkillDir, 'SKILL.md'), '---\nname: loop\ndescription: Loop\n---\n# Loop\n', 'utf8');

  // Install standalone hosted hook (as connect-agents.mjs does).
  const installed = await installAgentHooks({
    home,
    agents: ['claude-code'],
    script: standaloneHook,
    skillDir: standaloneSkillDir,
  });
  assert.equal(installed[0].status, 'updated');
  const beforeSettings = await readFile(path.join(claudeDir, 'settings.json'), 'utf8');
  assert.match(beforeSettings, /\.loop[/\\]agent-files[/\\]loop-hook\.mjs/);

  // Simulating local dev server startup (default local hookScript) must NOT overwrite standalone hosted hooks.
  const refreshed = await refreshAgentHooks({ home, agents: ['claude-code'] });
  assert.equal(refreshed[0].status, 'unchanged');
  assert.match(refreshed[0].reason || '', /standalone Loop/i);
  const afterSettings = await readFile(path.join(claudeDir, 'settings.json'), 'utf8');
  assert.equal(afterSettings, beforeSettings);

  // Turn-1 session-start payload is concise and mentions loop__search, Vault capture, and profiles/skills.
  const joined = DEFAULT_SESSION_START_DATA.lines.join(' ');
  assert.match(joined, /loop__search/i);
  assert.match(joined, /Vault capture/);
  assert.match(joined, /Profiles, Skills/);
});
