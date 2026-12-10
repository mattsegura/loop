import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  DEFAULT_LOOP_HOST,
  isLoopbackBindHost,
  parseLoopHost,
} from '../lib/json-file-store.mjs';
import {
  isPrivateNetworkAddress,
  isProxyTrustEnabled,
  isTrustedProxyPeer,
  normalizeTrustProxyMode,
  resolveClientIp,
} from '../lib/security.mjs';
import { isPublicDeployment } from '../lib/owner-computer.mjs';
import { resolveLoopPublicOrigin } from '../lib/http/transport.mjs';
import { resolvePublicOrigin } from '../lib/mcp-oauth.mjs';
import { buildReleaseManifest, resolveTarballDownload } from '../lib/release.mjs';
import { packageRelease } from '../scripts/package-release.mjs';
import { startServer } from '../server.mjs';

test('parseLoopHost defaults safely to loopback and validates explicit bind addresses', () => {
  assert.equal(parseLoopHost(undefined), DEFAULT_LOOP_HOST);
  assert.equal(parseLoopHost(''), '127.0.0.1');
  assert.equal(parseLoopHost('  '), '127.0.0.1');
  assert.equal(parseLoopHost('127.0.0.1'), '127.0.0.1');
  assert.equal(parseLoopHost('LOCALHOST'), 'localhost');
  assert.equal(parseLoopHost('0.0.0.0'), '0.0.0.0');
  assert.equal(parseLoopHost('::'), '::');
  assert.equal(parseLoopHost('[::1]'), '::1');

  assert.equal(isLoopbackBindHost(''), true);
  assert.equal(isLoopbackBindHost('127.0.0.1'), true);
  assert.equal(isLoopbackBindHost('::1'), true);
  assert.equal(isLoopbackBindHost('[::1]'), true);
  assert.equal(isLoopbackBindHost('localhost'), true);
  assert.equal(isLoopbackBindHost('0.0.0.0'), false);
  assert.equal(isLoopbackBindHost('::'), false);

  for (const bad of ['0.0.0.0:8799', 'http://0.0.0.0', 'useloop.sh', '127.0.0.1 evil']) {
    assert.throws(() => parseLoopHost(bad), /Invalid LOOP_HUB_HOST/);
  }
});

test('isPublicDeployment treats non-loopback LOOP_HUB_HOST and private/fly proxy modes as public', () => {
  assert.equal(isPublicDeployment({ LOOP_HUB_HOST: '127.0.0.1' }), false);
  assert.equal(isPublicDeployment({ LOOP_HUB_HOST: '::1' }), false);
  assert.equal(isPublicDeployment({ LOOP_HUB_HOST: '[::1]' }), false);
  assert.equal(isPublicDeployment({ LOOP_HUB_HOST: '0.0.0.0' }), true);
  assert.equal(isPublicDeployment({ LOOP_HUB_HOST: '::' }), true);
  assert.equal(isPublicDeployment({ LOOP_TRUST_PROXY: 'private' }), true);
  assert.equal(isPublicDeployment({ LOOP_TRUST_PROXY: 'fly' }), true);
  assert.equal(isPublicDeployment({ LOOP_TRUST_PROXY: '0' }), false);
});

test('proxy trust modes restrict private/fly peers and reject public peer spoofing', () => {
  assert.equal(normalizeTrustProxyMode({}), '');
  assert.equal(normalizeTrustProxyMode({ LOOP_TRUST_PROXY: '1' }), 'loopback');
  assert.equal(normalizeTrustProxyMode({ LOOP_TRUST_PROXY: 'private' }), 'private');
  assert.equal(normalizeTrustProxyMode({ LOOP_TRUST_PROXY: 'FLY' }), 'fly');
  assert.equal(normalizeTrustProxyMode({ LOOP_TRUST_PROXY: 'all' }), '');
  assert.equal(isProxyTrustEnabled({ LOOP_TRUST_PROXY: 'fly' }), true);
  assert.equal(isProxyTrustEnabled({ LOOP_TRUST_PROXY: 'invalid' }), false);

  assert.equal(isPrivateNetworkAddress('127.0.0.1'), true);
  assert.equal(isPrivateNetworkAddress('10.1.2.3'), true);
  assert.equal(isPrivateNetworkAddress('172.19.0.12'), true);
  assert.equal(isPrivateNetworkAddress('192.168.1.5'), true);
  assert.equal(isPrivateNetworkAddress('::ffff:172.19.0.12'), true);
  assert.equal(isPrivateNetworkAddress('fdaa:0:1234:a7b:89::2'), true);
  assert.equal(isPrivateNetworkAddress('203.0.113.5'), false);
  assert.equal(isPrivateNetworkAddress('2001:db8::1'), false);
  assert.equal(isPrivateNetworkAddress('::ffff:10.0.0.'), false);
  assert.equal(isPrivateNetworkAddress('::ffff:10.0.0. '), false);
  assert.equal(isPrivateNetworkAddress('::ffff:not-an-ip'), false);

  // Mode 1 (loopback): rejects RFC1918 and Fly 6PN peers.
  assert.equal(isTrustedProxyPeer('127.0.0.1', { LOOP_TRUST_PROXY: '1' }), true);
  assert.equal(isTrustedProxyPeer('172.19.0.12', { LOOP_TRUST_PROXY: '1' }), false);
  assert.equal(isTrustedProxyPeer('fdaa:0:1234::2', { LOOP_TRUST_PROXY: '1' }), false);

  // Mode fly / private: trusts Fly 6PN / RFC1918 peers, still rejects public peers.
  assert.equal(isTrustedProxyPeer('fdaa:0:1234::2', { LOOP_TRUST_PROXY: 'fly' }), true);
  assert.equal(isTrustedProxyPeer('172.19.0.12', { LOOP_TRUST_PROXY: 'private' }), true);
  assert.equal(isTrustedProxyPeer('203.0.113.5', { LOOP_TRUST_PROXY: 'fly' }), false);
  assert.equal(isTrustedProxyPeer('203.0.113.5', { LOOP_TRUST_PROXY: 'private' }), false);
});

test('resolveClientIp extracts Fly-Client-IP in fly mode and falls back safely', () => {
  // Fly proxy sends Fly-Client-IP and appends its own edge IP to X-Forwarded-For.
  const flyReq = {
    socket: { remoteAddress: 'fdaa:0:1234::2' },
    headers: {
      'fly-client-ip': '198.51.100.42',
      'x-forwarded-for': '198.51.100.42, 66.241.124.1',
    },
  };
  assert.equal(resolveClientIp(flyReq, { LOOP_TRUST_PROXY: 'fly' }), '198.51.100.42');
  // In loopback mode, non-loopback peer headers are ignored.
  assert.equal(resolveClientIp(flyReq, { LOOP_TRUST_PROXY: '1' }), 'fdaa:0:1234::2');

  // Public peer cannot spoof Fly-Client-IP even in fly mode.
  const spoofReq = {
    socket: { remoteAddress: '203.0.113.9' },
    headers: {
      'fly-client-ip': '198.51.100.1',
      'x-forwarded-for': '198.51.100.1',
    },
  };
  assert.equal(resolveClientIp(spoofReq, { LOOP_TRUST_PROXY: 'fly' }), '203.0.113.9');

  // Private mode reads right-most X-Forwarded-For from private proxy peers.
  const privateReq = {
    socket: { remoteAddress: '::ffff:10.0.1.5' },
    headers: { 'x-forwarded-for': '198.51.100.7, 198.51.100.8' },
  };
  assert.equal(resolveClientIp(privateReq, { LOOP_TRUST_PROXY: 'private' }), '198.51.100.8');
});

test('resolvePublicOrigin trusts Fly private peers in fly mode and still rejects public peers', (t) => {
  const prevOrigin = process.env.LOOP_PUBLIC_ORIGIN;
  const prevTrust = process.env.LOOP_TRUST_PROXY;
  delete process.env.LOOP_PUBLIC_ORIGIN;
  process.env.LOOP_TRUST_PROXY = 'fly';
  t.after(() => {
    if (prevOrigin === undefined) delete process.env.LOOP_PUBLIC_ORIGIN;
    else process.env.LOOP_PUBLIC_ORIGIN = prevOrigin;
    if (prevTrust === undefined) delete process.env.LOOP_TRUST_PROXY;
    else process.env.LOOP_TRUST_PROXY = prevTrust;
  });

  assert.equal(
    resolvePublicOrigin(
      {
        headers: { 'x-forwarded-proto': 'https', host: 'staging.useloop.sh' },
        socket: { remoteAddress: 'fdaa:0:1234::2' },
      },
      8799,
      { allowedHostSet: new Set(['staging.useloop.sh']) },
    ),
    'https://staging.useloop.sh',
  );

  assert.equal(
    resolvePublicOrigin(
      {
        headers: { 'x-forwarded-proto': 'https', 'x-forwarded-host': 'evil.example', host: '127.0.0.1:8799' },
        socket: { remoteAddress: '203.0.113.5' },
      },
      8799,
    ),
    'http://127.0.0.1:8799',
  );
});

test('resolveLoopPublicOrigin honors explicit forwarded proto for fly/private peers only', (t) => {
  const prevOrigin = process.env.LOOP_PUBLIC_ORIGIN;
  const prevTrust = process.env.LOOP_TRUST_PROXY;
  const prevAllowed = process.env.LOOP_HUB_ALLOWED_HOSTS;
  delete process.env.LOOP_PUBLIC_ORIGIN;
  process.env.LOOP_TRUST_PROXY = 'fly';
  process.env.LOOP_HUB_ALLOWED_HOSTS = 'staging.useloop.sh';
  t.after(() => {
    if (prevOrigin === undefined) delete process.env.LOOP_PUBLIC_ORIGIN;
    else process.env.LOOP_PUBLIC_ORIGIN = prevOrigin;
    if (prevTrust === undefined) delete process.env.LOOP_TRUST_PROXY;
    else process.env.LOOP_TRUST_PROXY = prevTrust;
    if (prevAllowed === undefined) delete process.env.LOOP_HUB_ALLOWED_HOSTS;
    else process.env.LOOP_HUB_ALLOWED_HOSTS = prevAllowed;
  });

  // Trusted Fly 6PN peer with explicit http proto is preserved instead of forced to https.
  assert.equal(
    resolveLoopPublicOrigin(
      {
        headers: { 'x-forwarded-proto': 'http', host: 'staging.useloop.sh' },
        socket: { remoteAddress: 'fdaa:0:1234::2' },
      },
      8799,
    ),
    'http://staging.useloop.sh',
  );

  // Untrusted public peer cannot force http via spoofed x-forwarded-proto.
  assert.equal(
    resolveLoopPublicOrigin(
      {
        headers: { 'x-forwarded-proto': 'http', host: 'staging.useloop.sh' },
        socket: { remoteAddress: '203.0.113.5' },
      },
      8799,
    ),
    'https://staging.useloop.sh',
  );
});

test('startServer binds to explicit container host (0.0.0.0) and serves /health', async (t) => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'loop-bind-host-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const srv = await startServer({
    host: '0.0.0.0',
    port: 0,
    dataDir: dir,
    authMode: 'local-test',
    autoSync: false,
    detectLocalAgents: false,
    billingEnv: {},
  });
  t.after(() => srv.close());

  assert.equal(srv.host, '0.0.0.0');
  const res = await fetch(`http://127.0.0.1:${srv.port}/health`);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
});

test('packageRelease builds verifiable tarball, RELEASE file, and release.json manifest', async (t) => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), 'loop-pkg-rel-'));
  t.after(() => rmSync(tmp, { recursive: true, force: true }));

  const appDir = path.join(tmp, 'app');
  const outDir = path.join(tmp, 'releases');
  const { mkdirSync, writeFileSync, readFileSync } = await import('node:fs');
  const { execFileSync } = await import('node:child_process');
  mkdirSync(path.join(appDir, 'lib'), { recursive: true });
  mkdirSync(path.join(appDir, 'public'), { recursive: true });
  mkdirSync(path.join(appDir, 'skills', 'loop'), { recursive: true });
  mkdirSync(path.join(appDir, 'hooks'), { recursive: true });
  mkdirSync(path.join(appDir, 'scripts', 'cli'), { recursive: true });
  writeFileSync(path.join(appDir, 'package.json'), JSON.stringify({ name: 'loop-local-hub', version: '1.0.0' }));
  writeFileSync(path.join(appDir, 'package-lock.json'), JSON.stringify({ name: 'loop-local-hub', lockfileVersion: 3 }));
  writeFileSync(path.join(appDir, 'server.mjs'), '// server\n');
  writeFileSync(path.join(appDir, 'stdio.mjs'), '// stdio\n');
  writeFileSync(path.join(appDir, 'lib', 'placeholder.mjs'), 'export const ok = true;\n');
  writeFileSync(path.join(appDir, 'public', 'index.html'), '<!doctype html>\n');
  writeFileSync(path.join(appDir, 'skills', 'loop', 'SKILL.md'), '# loop skill\n');
  writeFileSync(path.join(appDir, 'hooks', 'session-start.json'), '{"hooks":[]}\n');
  writeFileSync(path.join(appDir, 'hooks', 'loop-hook.mjs'), '// hook\n');
  writeFileSync(path.join(appDir, 'scripts', 'loop.mjs'), '// loop\n');
  writeFileSync(path.join(appDir, 'scripts', 'loop-cli.mjs'), '// loop-cli\n');
  writeFileSync(path.join(appDir, 'scripts', 'cli', 'commands.mjs'), '// commands\n');
  writeFileSync(path.join(appDir, 'scripts', 'loop-relay.mjs'), '// loop-relay\n');
  writeFileSync(path.join(appDir, 'scripts', 'connect-agents.mjs'), '// connect-agents\n');
  writeFileSync(path.join(appDir, 'scripts', 'install.sh'), '#!/bin/sh\n');

  const res = packageRelease({
    root: appDir,
    outDir,
    release: 'release/20261206-090000',
    commit: '8887b0f1234567890abcdef1234567890abcdef1',
    notes: 'Container release test',
    publishedAt: '2026-12-06T09:00:00Z',
    env: {},
  });

  assert.equal(res.release, 'release/20261206-090000');
  assert.equal(readFileSync(path.join(appDir, 'RELEASE'), 'utf8').trim(), 'release/20261206-090000 8887b0f1234567890abcdef1234567890abcdef1');
  assert.match(res.manifest.tarball.sha256, /^[0-9a-f]{64}$/);
  assert.ok(res.manifest.tarball.bytes > 0);
  const tarList = execFileSync('tar', ['-tzf', res.tarPath], { encoding: 'utf8' }).split('\n');
  for (const file of ['scripts/loop-relay.mjs', 'scripts/cli/commands.mjs']) {
    assert.ok(tarList.includes(file), `release tarball must contain ${file}`);
  }

  const manifest = await buildReleaseManifest({
    root: appDir,
    origin: 'https://useloop.sh',
    releasesDir: outDir,
    env: {},
  });
  assert.equal(manifest.release, 'release/20261206-090000');
  assert.equal(manifest.tarball.sha256, res.manifest.tarball.sha256);
  assert.equal(manifest.tarball.url, 'https://useloop.sh/downloads/loop-latest.tar.gz');

  const download = await resolveTarballDownload(outDir, 'loop-latest.tar.gz');
  assert.ok(download);
  assert.equal(download.sha256, res.manifest.tarball.sha256);

  // Fail closed when a required release entry (e.g., scripts/loop-relay.mjs) is missing.
  rmSync(path.join(appDir, 'scripts', 'loop-relay.mjs'));
  assert.throws(
    () => packageRelease({
      root: appDir,
      outDir,
      release: 'release/20261206-090100',
      commit: '8887b0f1234567890abcdef1234567890abcdef1',
      env: {},
    }),
    /scripts\/loop-relay\.mjs/,
  );
});
