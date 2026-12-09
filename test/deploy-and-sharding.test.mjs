// Validation tests for deploy workflow hardening (Item 2), Fly/Litestream/Dockerfile configs,
// retired Hetzner script locks, and Option A fly-replay workspace shard routing.
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { verifyAgentFilesSignature } from '../lib/release.mjs';
import { packageRelease } from '../scripts/package-release.mjs';


const ROOT = fileURLToPath(new URL('..', import.meta.url));
const WS_0 = '0'.repeat(64);
const WS_1 = '1'.repeat(64);

function runScript(scriptRel, extraEnv = {}) {
  const env = { ...process.env };
  delete env.LOOP_ALLOW_LEGACY_HETZNER;
  delete env.LOOP_DEPLOY_HOST;
  return new Promise((resolve) => {
    execFile('/bin/sh', [scriptRel], { cwd: ROOT, env: { ...env, ...extraEnv }, timeout: 10_000 }, (err, stdout, stderr) => {
      resolve({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, out: `${stdout}${stderr}` });
    });
  });
}

test('deploy.yml promotes CI-tested digest to prod with volume snapshot, automatic rollback, and manual-only staging', async () => {
  const yml = await readFile(path.join(ROOT, '.github/workflows/deploy.yml'), 'utf8');
  const stagingStart = yml.indexOf('  deploy-staging:');
  const prodStart = yml.indexOf('  deploy-production:');
  assert.ok(stagingStart > 0 && prodStart > stagingStart, 'deploy-staging and deploy-production jobs must exist');
  const stagingJob = yml.slice(stagingStart, prodStart);
  const prodJob = yml.slice(prodStart);

  // Staging is opt-in manual dispatch only; main CI workflow_run promotes straight to production.
  assert.doesNotMatch(stagingJob, /workflow_run/, 'staging must not auto-deploy on main pushes');
  assert.match(stagingJob, /inputs\.target == 'staging'/);
  assert.match(prodJob, /github\.event_name == 'workflow_run'/);

  // Production must never rebuild from Dockerfile via --remote-only.
  assert.doesNotMatch(prodJob, /--remote-only/, 'production deploy must reuse CI-tested digest, never rebuild');
  assert.doesNotMatch(prodJob, /--dockerfile\b/, 'production deploy must not pass --dockerfile');

  // Production keeps optional staging gate, resolves immutable @sha256: digest, and deploys via --image.
  assert.match(prodJob, /STAGING_PUBLIC_ORIGIN.*\/health\?detail=1/);
  assert.match(prodJob, /@sha256:/);
  assert.match(prodJob, /flyctl deploy \\\n\s+--image "\$PROD_IMAGE_DIGEST"/);

  // Pre-deploy Fly volume snapshot runs before deploy_prod.
  const snapIdx = prodJob.indexOf('flyctl volumes snapshots create');
  const deployIdx = prodJob.indexOf('flyctl deploy \\\n            --image "$PROD_IMAGE_DIGEST"');
  assert.ok(snapIdx > 0, 'production deploy must run flyctl volumes snapshots create');
  assert.ok(deployIdx > snapIdx, 'volume snapshot must run before flyctl deploy');

  // Automatic rollback step triggers on failure and redeploys PREVIOUS_IMAGE.
  const rollbackIdx = prodJob.indexOf('Automatic rollback to previous image');
  assert.ok(rollbackIdx > deployIdx, 'automatic rollback step must follow deploy/verify');
  const rollbackSection = prodJob.slice(rollbackIdx);
  assert.match(rollbackSection, /if:\s*failure\(\).*previous_image != ''/);
  assert.match(rollbackSection, /flyctl deploy \\\n\s+--image "\$PREVIOUS_IMAGE"/);
  assert.match(rollbackSection, /\/ready/);
});

test('fly.production.toml, litestream.yml, and Dockerfile align on KEK, snapshots, and R2 replication', async () => {
  const prodToml = await readFile(path.join(ROOT, 'deploy/fly.production.toml'), 'utf8');
  assert.match(prodToml, /LOOP_HOSTED\s*=\s*"1"/);
  assert.match(prodToml, /strategy\s*=\s*"immediate"/);
  assert.match(prodToml, /snapshot_retention\s*=\s*30/);
  assert.match(prodToml, /grace_period\s*=\s*"30s"/);
  assert.match(prodToml, /LOOP_BACKUP_MAX_AGE_SEC\s*=\s*"129600"/);
  assert.match(prodToml, /LOOP_VAULT_KEK/);

  const lsYml = await readFile(path.join(ROOT, 'deploy/litestream.yml'), 'utf8');
  assert.match(lsYml, /path:\s*\$\{LOOP_HUB_DATA\}\/hub\.db/);
  assert.match(lsYml, /path:\s*\$\{LOOP_HUB_DATA\}\/workspace\.db/);
  assert.match(lsYml, /dir:\s*\$\{LOOP_HUB_DATA\}\/user-workspaces/);
  assert.match(lsYml, /pattern:\s*"workspace\.db"/);
  assert.match(lsYml, /recursive:\s*true/);
  assert.match(lsYml, /watch:\s*true/);
  assert.match(lsYml, /type:\s*s3/);
  assert.match(lsYml, /force-path-style:\s*true/);

  const dockerfile = await readFile(path.join(ROOT, 'Dockerfile'), 'utf8');
  assert.match(dockerfile, /FROM litestream\/litestream:/);
  assert.match(dockerfile, /COPY --from=litestream \/usr\/local\/bin\/litestream \/usr\/local\/bin\/litestream/);
  assert.match(dockerfile, /apt-get install.*age/);
  assert.match(dockerfile, /COPY deploy\/litestream\.yml \/etc\/litestream\.yml/);
  assert.match(dockerfile, /scripts\/backup-r2-upload\.mjs/);
  assert.match(dockerfile, /deploy\/restore-drill\.sh/);

  // Release signing key must use BuildKit secret mount only (never ARG or ENV).
  assert.match(
    dockerfile,
    /RUN --mount=type=secret,id=loop_release_signing_key,target=\/run\/secrets\/loop_release_signing_key/,
  );
  assert.match(dockerfile, /LOOP_RELEASE_SIGNING_KEY_FILE=\/run\/secrets\/loop_release_signing_key/);
  assert.doesNotMatch(dockerfile, /^\s*ARG\s+LOOP_RELEASE_SIGNING_KEY\b/m);
  assert.doesNotMatch(dockerfile, /^\s*ENV\s+LOOP_RELEASE_SIGNING_KEY\b/m);

  // CI and deploy workflows must pass the BuildKit secret safely and verify agentFilesSignature when enabled.
  const ciYml = await readFile(path.join(ROOT, '.github/workflows/ci.yml'), 'utf8');
  assert.match(ciYml, /secret-files:\s*\|\n\s+loop_release_signing_key=/);
  const buildArgsBlock = /build-args:\s*\|\n((?:\s{12}[^\n]+\n)+)/.exec(ciYml)?.[1] || '';
  assert.ok(buildArgsBlock.length > 0, 'ci.yml build-args block should exist');
  assert.doesNotMatch(buildArgsBlock, /LOOP_RELEASE_SIGNING_KEY/);
  assert.match(
    ciYml,
    /if \[ "\$\{GITHUB_EVENT_NAME\}" = "push" \] && \[ "\$\{GITHUB_REF\}" = "refs\/heads\/main" \] && \[ -n "\$\{LOOP_RELEASE_SIGNING_KEY:-\}" \]; then\n\s+printf '%s[^']*' "\$LOOP_RELEASE_SIGNING_KEY" > "\$KEY_PATH"/,
  );
  // The step itself gets the secret only on a push to main (not on pull_request or merge_group).
  assert.match(
    ciYml,
    /LOOP_RELEASE_SIGNING_KEY: \$\{\{ github\.event_name == 'push' && github\.ref == 'refs\/heads\/main' && secrets\.LOOP_RELEASE_SIGNING_KEY \|\| '' \}\}/,
  );
  assert.doesNotMatch(ciYml, /LOOP_RELEASE_SIGNING_KEY: \$\{\{ secrets\.LOOP_RELEASE_SIGNING_KEY \}\}/);
  assert.match(ciYml, /agentFilesSignature/);

  const deployYml = await readFile(path.join(ROOT, '.github/workflows/deploy.yml'), 'utf8');
  assert.match(deployYml, /--build-secret "loop_release_signing_key=\$\{LOOP_RELEASE_SIGNING_KEY\}"/);
  assert.doesNotMatch(deployYml, /--build-arg[^\n]*LOOP_RELEASE_SIGNING_KEY/);
  assert.match(deployYml, /agentFilesSignature/);
});

test('packageRelease signs release.json via LOOP_RELEASE_SIGNING_KEY_FILE (multiline and escaped PEM) and succeeds cleanly without a key', async (t) => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'loop-sign-file-'));
  t.after(() => rm(tmp, { recursive: true, force: true }));

  const appDir = path.join(tmp, 'app');
  await mkdir(path.join(appDir, 'skills', 'loop'), { recursive: true });
  await mkdir(path.join(appDir, 'hooks'), { recursive: true });
  await writeFile(path.join(appDir, 'package.json'), JSON.stringify({ name: 'loop-local-hub', version: '1.0.0' }));
  await writeFile(path.join(appDir, 'server.mjs'), '// server\n');
  await writeFile(path.join(appDir, 'skills', 'loop', 'SKILL.md'), '# loop skill\n');
  await writeFile(path.join(appDir, 'hooks', 'session-start.json'), '{"hooks":[]}\n');
  await writeFile(path.join(appDir, 'hooks', 'loop-hook.mjs'), '// hook\n');

  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

  // 1. Multiline PEM file (exact BuildKit secret mount format).
  const keyFile = path.join(tmp, 'loop_release_signing_key');
  await writeFile(keyFile, privPem, { mode: 0o600 });
  const signed = packageRelease({
    root: appDir,
    outDir: path.join(tmp, 'out-signed'),
    release: 'release/20261206-120000',
    commit: '1234567890abcdef1234567890abcdef12345678',
    env: { LOOP_RELEASE_SIGNING_KEY_FILE: keyFile },
  });
  assert.equal(signed.manifest.agentFilesSignature?.alg, 'ed25519');
  assert.ok(signed.manifest.agentFilesSignature?.sig);
  const check = verifyAgentFilesSignature(
    signed.manifest.agentFilesSignature,
    {
      release: signed.manifest.release,
      skillSha256: signed.manifest.agentFilesHashes.skill,
      sessionStartSha256: signed.manifest.agentFilesHashes.sessionStart,
      hookSha256: signed.manifest.agentFilesHashes.hook,
    },
    [pubPem],
  );
  assert.equal(check.ok, true);

  // 2. Single-line \n-escaped PEM file (e.g. from GitHub Secrets or flyctl --build-secret).
  const escapedKeyFile = path.join(tmp, 'loop_release_signing_key_escaped');
  await writeFile(escapedKeyFile, privPem.trim().replace(/\n/g, '\\n'), { mode: 0o600 });
  const signedEscaped = packageRelease({
    root: appDir,
    outDir: path.join(tmp, 'out-escaped'),
    release: 'release/20261206-120001',
    commit: '1234567890abcdef1234567890abcdef12345678',
    env: { LOOP_RELEASE_SIGNING_KEY_FILE: escapedKeyFile },
  });
  assert.equal(signedEscaped.manifest.agentFilesSignature?.alg, 'ed25519');

  // 3. Empty/missing secret file succeeds cleanly without agentFilesSignature (local/fork build).
  const emptyKeyFile = path.join(tmp, 'empty_key');
  await writeFile(emptyKeyFile, '', { mode: 0o600 });
  const unsigned = packageRelease({
    root: appDir,
    outDir: path.join(tmp, 'out-unsigned'),
    release: 'release/20261206-120002',
    commit: '1234567890abcdef1234567890abcdef12345678',
    env: { LOOP_RELEASE_SIGNING_KEY_FILE: emptyKeyFile },
  });
  assert.equal(unsigned.manifest.agentFilesSignature, undefined);
});
