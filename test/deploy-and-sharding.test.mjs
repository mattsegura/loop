// Validation tests for deploy workflow hardening (Item 2), Fly/Litestream/Dockerfile configs,
// retired Hetzner script locks, and Option A fly-replay workspace shard routing.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';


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
  assert.match(lsYml, /path:\s*\$\{LOOP_HUB_DATA\}\/auth\.sqlite/);
  assert.doesNotMatch(lsYml, /pattern:\s*"\*\.sqlite"/);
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
  assert.match(dockerfile, /scripts\/loop-relay\.mjs/);
  assert.match(dockerfile, /scripts\/host-identities\.mjs/);
  assert.match(dockerfile, /scripts\/auto-restart\.mjs/);
  assert.match(dockerfile, /deploy\/restore-drill\.sh/);

  const ciYml = await readFile(path.join(ROOT, '.github/workflows/ci.yml'), 'utf8');
  assert.match(ciYml, /\/downloads\/loop-latest\.tar\.gz.*tar -tzf - \| grep -qx 'scripts\/loop-relay\.mjs'/);
});
