#!/usr/bin/env node
// Fast zero-dependency test runner for Loop using built-in node:test + portable NODE_COMPILE_CACHE.
// Modes:
//   --mode=all      Full suite (test/*.test.mjs) with shared-process unit/server batches and LJF scheduling.
//   --mode=core     Core suite (alias of all kept core tests).
//   --mode=unit     Pure stateless unit tests only (--test-isolation=none, single process).
//   --mode=changed  Git Test Impact Analysis — runs only test files affected by working tree or PR changes.
//   --mode=rerun    Re-runs only failing tests using Node's --test-rerun-failures state file.
// Flags:
//   --test-shard=i/N  Balanced LJF sharding across N parallel CI runners (1-indexed).
//   --base=<ref>      Git base ref for --mode=changed (e.g. origin/main).
//   --dry-run         Print selected files, tiers, and shard split without executing tests.

import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TEST_DIR = path.join(ROOT, 'test');

// Foundational files whose change should always trigger the full test suite.
const FULL_SUITE_FILES = new Set([
  'package.json',
  'package-lock.json',
  'scripts/run-tests.mjs',
  '.github/workflows/ci.yml',
]);

// Core runtime files whose change impacts server integration tests broadly (allowed to traverse server.mjs).
const CORE_HUB_FILES = new Set([
  'server.mjs',
  'lib/access-view.mjs',
  'lib/agents.mjs',
  'cloud/app-workspaces.mjs',
  'cloud/better-auth.mjs',
  'lib/json-file-store.mjs',
  'lib/limits.mjs',
  'lib/mcp-client.mjs',
  'lib/mcp-errors.mjs',
  'lib/mcp-oauth.mjs',
  'lib/mcp-server.mjs',
  'lib/outbound-policy.mjs',
  'lib/owner.mjs',
  'lib/policies.mjs',
  'lib/profiles.mjs',
  'lib/security.mjs',
  'lib/services.mjs',
  'lib/store.mjs',
  'lib/vault-envelope.mjs',
  'lib/vault.mjs',
]);

const CORE_HUB_PREFIXES = [
  'lib/http/',
  'lib/mcp/',
  'lib/runtime/',
  'lib/storage/',
];

// Known slow test weights (ms) used for Longest-Job-First (LJF) scheduling and balanced sharding.
const KNOWN_WEIGHT_MS = new Map([
  ['test/cli-tool.test.mjs', 7500],
  ['test/people.test.mjs', 4600],
  ['test/sync.test.mjs', 4400],
  ['test/gateway.test.mjs', 4100],
  ['test/account-choice.test.mjs', 3900],
  ['test/surface-compiler.test.mjs', 3300],
  ['test/vault-destination.test.mjs', 3000],
  ['test/async-approvals.test.mjs', 2850],
  ['test/openapi-compile.test.mjs', 2700],
  ['test/profiles.test.mjs', 2000],
  ['test/approval-elicitation.test.mjs', 2000],
  ['test/access-view.test.mjs', 1850],
  ['test/release-and-update.test.mjs', 1700],
  ['test/agents-import.test.mjs', 1650],
  ['test/save-fields.test.mjs', 1600],
  ['test/security-regressions.test.mjs', 1550],
  ['test/mcp-skills.test.mjs', 1400],
  ['test/loop-connect.test.mjs', 1400],
  ['test/execution-contract.test.mjs', 1350],
  ['test/owner-computer.test.mjs', 1300],
  ['test/guard-approvals.test.mjs', 1300],
  ['test/rest-and-openapi31.test.mjs', 1200],
  ['test/rest-lifecycle.test.mjs', 1200],
  ['test/api-request-locks.test.mjs', 1100],
]);

// Static file-to-test mapping for non-JS assets, shell scripts, route modules, and spawned entrypoints
// that tests exercise indirectly rather than via direct ES imports.
const EXTRA_IMPACT_MAP = new Map([
  ['Dockerfile', ['test/container-deploy-runtime.test.mjs', 'test/deploy-and-sharding.test.mjs']],
  ['deploy/docker-entrypoint.sh', ['test/deploy-and-sharding.test.mjs']],
  ['deploy/fly.production.toml', ['test/deploy-and-sharding.test.mjs']],
  ['deploy/fly.staging.toml', ['test/deploy-and-sharding.test.mjs']],
  ['deploy/litestream.yml', ['test/deploy-and-sharding.test.mjs']],
  ['deploy/backup.sh', ['test/vault-kek-scripts.test.mjs']],
  ['deploy/restore.sh', ['test/vault-kek-scripts.test.mjs']],
  ['public/index.html', ['test/dashboard-ui-behavior.test.mjs']],
  ['scripts/check-data-copy.mjs', ['test/check-data-copy.test.mjs']],
  ['scripts/install.sh', ['test/release-and-update.test.mjs']],
  ['scripts/loop.mjs', ['test/release-and-update.test.mjs']],
  ['scripts/package-release.mjs', ['test/container-deploy-runtime.test.mjs', 'test/release-and-update.test.mjs']],
  ['scripts/vault-kek.mjs', ['test/vault-kek-scripts.test.mjs']],
  ['stdio.mjs', ['test/approval-elicitation.test.mjs', 'test/gateway.test.mjs']],
  ['test/fixtures/interrupted-write.mjs', ['test/hub-stores.test.mjs']],
  ['test/fixtures/refresh-lock-holder.mjs', ['test/refresh-lock.test.mjs']],
  ['lib/data-dir.mjs', ['test/release-and-update.test.mjs']],
  ['lib/profile-export.mjs', ['test/profiles.test.mjs']],
  ['lib/profile-import.mjs', ['test/profiles.test.mjs']],
  // Route handlers (imported only by server.mjs; mapped directly so leaf route PRs avoid full server fan-out).
  ['lib/routes/agents.mjs', ['test/agents-import.test.mjs', 'test/agent-removal.test.mjs', 'test/gateway.test.mjs', 'test/security-regressions.test.mjs']],
  ['lib/routes/approvals-and-policies.mjs', ['test/guard-approvals.test.mjs', 'test/async-approvals.test.mjs', 'test/approval-elicitation.test.mjs', 'test/text-approval-codes.test.mjs', 'test/security-regressions.test.mjs']],
  ['cloud/routes/billing-and-invites.mjs', ['test/billing.test.mjs', 'test/loop-connect.test.mjs', 'test/people.test.mjs']],
  ['lib/routes/connections-and-skills.mjs', ['test/gateway.test.mjs', 'test/account-choice.test.mjs', 'test/vault-destination.test.mjs', 'test/rest-lifecycle.test.mjs', 'test/rest-and-openapi31.test.mjs', 'test/hub-extraction.test.mjs', 'test/mcp-skills.test.mjs', 'test/sync.test.mjs', 'test/security-regressions.test.mjs']],
  ['lib/routes/memory-and-profiles.mjs', ['test/memory.test.mjs', 'test/profiles.test.mjs', 'test/security-regressions.test.mjs']],
  ['lib/routes/vault-and-settings.mjs', ['test/vault-capture.test.mjs', 'test/vault-destination.test.mjs', 'test/vault-kinds-ui.test.mjs', 'test/credential-modes.test.mjs', 'test/gateway.test.mjs', 'test/security-regressions.test.mjs']],
]);

// Prefix-based impact rules for non-JS asset folders read dynamically at runtime.
const EXTRA_PREFIX_IMPACT = [
  ['skills/', ['test/skills.test.mjs', 'test/save-fields.test.mjs', 'test/mcp-skills.test.mjs']],
  // scripts/route-marks.mjs reads the route files as text.
  ['server.mjs', ['test/route-marks.test.mjs']],
  ['lib/', ['test/route-marks.test.mjs']],
  ['cloud/', ['test/route-marks.test.mjs']],
];

function parseShardSpec(spec) {
  const m = /^(\d+)\/(\d+)$/.exec(String(spec || '').trim());
  if (!m) throw new Error(`Invalid --test-shard="${spec}". Expected format: <index>/<total> (e.g. 1/3).`);
  const index = Number(m[1]);
  const total = Number(m[2]);
  if (total < 1 || index < 1 || index > total) {
    throw new Error(`Invalid --test-shard="${spec}". Shard index must be between 1 and ${total}.`);
  }
  return { index, total };
}

function parseArgs(argv) {
  let mode = 'all';
  let baseRef = '';
  let dryRun = false;
  let shard = null;
  const passthrough = [];
  const explicitFiles = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith('--mode=')) {
      mode = arg.slice('--mode='.length);
    } else if (arg === '--mode' && argv[i + 1]) {
      mode = argv[++i];
    } else if (arg.startsWith('--base=')) {
      baseRef = arg.slice('--base='.length);
    } else if (arg === '--base' && argv[i + 1]) {
      baseRef = argv[++i];
    } else if (arg.startsWith('--test-shard=')) {
      shard = parseShardSpec(arg.slice('--test-shard='.length));
    } else if (arg === '--test-shard' && argv[i + 1]) {
      shard = parseShardSpec(argv[++i]);
    } else if (arg === '--dry-run') {
      dryRun = true;
    } else if (!arg.startsWith('-') && (arg.endsWith('.mjs') || arg.endsWith('.js'))) {
      explicitFiles.push(arg);
    } else {
      passthrough.push(arg);
    }
  }
  return { mode, baseRef, dryRun, shard, passthrough, explicitFiles };
}

function listAllTestFiles() {
  return readdirSync(TEST_DIR)
    .filter((f) => f.endsWith('.test.mjs'))
    .sort()
    .map((f) => path.join('test', f));
}

const sourceCache = new Map();
function readTestSource(relFile) {
  if (!sourceCache.has(relFile)) {
    sourceCache.set(relFile, readFileSync(path.join(ROOT, relFile), 'utf8'));
  }
  return sourceCache.get(relFile);
}

// Classify each test file into one of 3 execution tiers:
//   'unit'          - stateless unit tests (safe to share 1 process via --test-isolation=none)
//   'shared-server' - startServer tests with no process.env/globalThis/chdir/spawn mutations
//                     (safe to share a few persistent --test-isolation=none worker processes,
//                     avoiding repeated 666ms server.mjs + 116-module imports)
//   'isolated'      - mutates process.env/globalThis, uses loop-test-server, or spawns child processes
function classifyTest(relFile) {
  const src = readTestSource(relFile);
  if (/process\.env\.\w+\s*=|delete\s+process\.env/.test(src)) return 'isolated';
  if (/globalThis\.\w+\s*=|Object\.defineProperty\(\s*globalThis/.test(src)) return 'isolated';
  if (/process\.chdir\s*\(/.test(src)) return 'isolated';
  if (src.includes('loop-test-server')) return 'isolated';
  if (/\b(?:spawn|execFile|execSync|execFileSync|fork)\b/.test(src)) return 'isolated';
  if (src.includes('startServer')) return 'shared-server';
  return 'unit';
}

function weightOf(relFile) {
  if (KNOWN_WEIGHT_MS.has(relFile)) return KNOWN_WEIGHT_MS.get(relFile);
  const bytes = Buffer.byteLength(readTestSource(relFile), 'utf8');
  const tier = classifyTest(relFile);
  const base = tier === 'unit' ? 180 : 450;
  return base + Math.round(bytes / 35);
}

function sortLongestFirst(files) {
  return [...files].sort((a, b) => weightOf(b) - weightOf(a) || a.localeCompare(b));
}

// Deterministic greedy LPT (Longest Processing Time first) bin packing across `bucketCount` bins.
function balanceBuckets(files, bucketCount) {
  const n = Math.max(1, Math.min(bucketCount, files.length));
  const buckets = Array.from({ length: n }, () => ({ weight: 0, files: [] }));
  for (const file of sortLongestFirst(files)) {
    let lightest = buckets[0];
    for (let i = 1; i < buckets.length; i += 1) {
      if (buckets[i].weight < lightest.weight) lightest = buckets[i];
    }
    lightest.files.push(file);
    lightest.weight += weightOf(file);
  }
  return buckets;
}

function walkJsFiles(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || entry.name === 'node_modules') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (path.relative(ROOT, full) === path.join('test', 'audit')) continue;
      walkJsFiles(full, out);
    } else if (entry.name.endsWith('.mjs') || entry.name.endsWith('.js')) {
      out.push(path.relative(ROOT, full).replace(/\\/g, '/'));
    }
  }
  return out;
}

// The last form is how lib/cloud.mjs loads cloud/: `new URL('<module>', import.meta.url)`.
const IMPORT_RE =
  /(?:^|[^\w$])(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"]([^'"]+)['"]|import\(\s*['"]([^'"]+)['"]\s*\)|new URL\(\s*['"]([^'"]+\.m?js)['"]\s*,\s*import\.meta\.url\s*\)/gm;

function extractRelativeDeps(relFile) {
  const absFile = path.join(ROOT, relFile);
  let src;
  try {
    src = readFileSync(absFile, 'utf8');
  } catch {
    return [];
  }
  const deps = [];
  IMPORT_RE.lastIndex = 0;
  let match;
  while ((match = IMPORT_RE.exec(src)) !== null) {
    const spec = match[1] || match[2] || match[3];
    if (!spec || !spec.startsWith('.')) continue;
    const candidate = path.resolve(path.dirname(absFile), spec);
    if (existsSync(candidate) && statSync(candidate).isFile()) {
      deps.push(path.relative(ROOT, candidate).replace(/\\/g, '/'));
    }
  }
  return deps;
}

function getChangedFiles(baseRef) {
  const changed = new Set();
  const runGit = (args) => {
    try {
      return {
        ok: true,
        out: execFileSync('git', args, { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }),
      };
    } catch {
      return { ok: false, out: '' };
    }
  };
  if (baseRef) {
    const res = runGit(['diff', '--name-only', `${baseRef}...HEAD`]);
    if (!res.ok) return { ok: false, files: [] };
    for (const line of res.out.split('\n')) {
      if (line.trim()) changed.add(line.trim());
    }
  }
  for (const line of runGit(['diff', '--name-only', 'HEAD']).out.split('\n')) {
    if (line.trim()) changed.add(line.trim());
  }
  for (const line of runGit(['status', '--porcelain']).out.split('\n')) {
    if (!line.trim()) continue;
    const filePart = line.slice(3).trim();
    const renamed = filePart.includes(' -> ') ? filePart.split(' -> ').pop() : filePart;
    if (renamed) changed.add(renamed.replace(/^"|"$/g, ''));
  }
  return { ok: true, files: [...changed].map((f) => f.replace(/\\/g, '/')) };
}

function isCoreHubFile(file) {
  if (CORE_HUB_FILES.has(file)) return true;
  return CORE_HUB_PREFIXES.some((prefix) => file.startsWith(prefix));
}

function traverseReverse(startFiles, reverse, { crossServer }) {
  const visited = new Set();
  const queue = [];
  const enqueue = (target) => {
    if (!visited.has(target)) {
      visited.add(target);
      queue.push(target);
    }
  };
  for (const file of startFiles) {
    enqueue(file);
    const extraTargets = EXTRA_IMPACT_MAP.get(file);
    if (extraTargets) {
      for (const target of extraTargets) enqueue(target);
    }
    for (const [prefix, targets] of EXTRA_PREFIX_IMPACT) {
      if (file.startsWith(prefix)) {
        for (const target of targets) enqueue(target);
      }
    }
  }
  while (queue.length > 0) {
    const cur = queue.shift();
    if (!crossServer && cur === 'server.mjs') continue;
    const importers = reverse.get(cur);
    if (!importers) continue;
    for (const imp of importers) {
      if (!crossServer && imp === 'server.mjs') continue;
      enqueue(imp);
    }
  }
  return visited;
}

function resolveImpactedTests(allTests, baseRef) {
  const diff = getChangedFiles(baseRef);
  if (!diff.ok) {
    return { tests: allTests, changed: [], reason: 'base-ref-unavailable' };
  }
  const changed = diff.files;
  if (changed.length === 0) {
    return { tests: [], changed, reason: 'no-changes' };
  }

  // Foundational config/runner changes trigger the full suite.
  if (changed.some((f) => FULL_SUITE_FILES.has(f))) {
    return { tests: allTests, changed, reason: 'core-config-changed' };
  }

  const graphFiles = [
    ...(existsSync(path.join(ROOT, 'server.mjs')) ? ['server.mjs'] : []),
    ...(existsSync(path.join(ROOT, 'stdio.mjs')) ? ['stdio.mjs'] : []),
    ...walkJsFiles(path.join(ROOT, 'lib')),
    ...walkJsFiles(path.join(ROOT, 'cloud')),
    ...walkJsFiles(path.join(ROOT, 'public')),
    ...walkJsFiles(path.join(ROOT, 'scripts')),
    ...walkJsFiles(TEST_DIR),
  ];

  // Build reverse dependency map: dep -> Set<importer>
  const reverse = new Map();
  for (const file of graphFiles) {
    for (const dep of extractRelativeDeps(file)) {
      if (!reverse.has(dep)) reverse.set(dep, new Set());
      reverse.get(dep).add(file);
    }
  }

  const allTestSet = new Set(allTests);
  const impacted = new Set();

  // For each changed file, cross server.mjs only when it is a core hub file or when a leaf walk finds
  // zero matching tests (fail-safe: unmapped runtime files still trigger server tests).
  for (const file of changed) {
    const allowServer = isCoreHubFile(file);
    let reached = traverseReverse([file], reverse, { crossServer: allowServer });
    let matched = [...reached].filter((f) => allTestSet.has(f));
    // A test that a whole folder maps to (route marks) says nothing about this one file.
    const byFolder = new Set(EXTRA_PREFIX_IMPACT.filter(([prefix]) => file.startsWith(prefix)).flatMap(([, targets]) => targets));
    if (!allowServer && matched.every((f) => byFolder.has(f)) && reverse.has(file)) {
      reached = traverseReverse([file], reverse, { crossServer: true });
      matched = [...reached].filter((f) => allTestSet.has(f));
    }
    for (const t of matched) impacted.add(t);
  }

  const list = [...impacted].sort();
  return { tests: list, changed, reason: changed.some(isCoreHubFile) ? 'graph-core' : 'graph-leaf' };
}

function buildTestEnv() {
  const cacheDir = process.env.NODE_COMPILE_CACHE || path.join(os.tmpdir(), 'loop-node-compile-cache');
  try {
    mkdirSync(cacheDir, { recursive: true });
  } catch {
    // Best-effort compile cache directory creation.
  }
  const env = {
    ...process.env,
    NODE_COMPILE_CACHE: cacheDir,
    NODE_COMPILE_CACHE_PORTABLE: process.env.NODE_COMPILE_CACHE_PORTABLE ?? '1',
    LOOP_TEST_FAST_KDF: process.env.LOOP_TEST_FAST_KDF ?? '1',
    LOOP_TEST_FAST_DB: process.env.LOOP_TEST_FAST_DB ?? '1',
    LOOP_SIGN_IN_POLL_MS: process.env.LOOP_SIGN_IN_POLL_MS ?? '50',
  };
  // Never pass an inherited NODE_TEST_CONTEXT into default process-isolated `node --test`:
  // Node 22 treats it as a recursive run() call and silently skips every test file.
  delete env.NODE_TEST_CONTEXT;
  return env;
}

const JOB_TIMEOUT_MS = (() => {
  const raw = Number(process.env.LOOP_TEST_JOB_TIMEOUT_MS);
  return Number.isFinite(raw) && raw >= 5000 ? raw : 120_000;
})();

function spawnNodeTest(args, env, { capture = false, timeoutMs = JOB_TIMEOUT_MS } = {}) {
  return new Promise((resolve) => {
    const started = performance.now();
    const usesNoIsolation = args.some(
      (a) => a === '--test-isolation=none' || a === '--experimental-test-isolation=none',
    );
    const childEnv = usesNoIsolation ? { ...env, NODE_TEST_CONTEXT: 'main' } : env;
    const child = spawn(process.execPath, ['--test', ...args], {
      cwd: ROOT,
      env: childEnv,
      stdio: capture ? ['ignore', 'pipe', 'pipe'] : 'inherit',
    });
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let killTimer = null;
    if (capture) {
      child.stdout.on('data', (chunk) => { stdout += chunk; });
      child.stderr.on('data', (chunk) => { stderr += chunk; });
    }
    const timer = timeoutMs > 0
      ? setTimeout(() => {
        timedOut = true;
        try { child.kill('SIGTERM'); } catch { /* ignore */ }
        killTimer = setTimeout(() => {
          try { child.kill('SIGKILL'); } catch { /* ignore */ }
        }, 2000);
        killTimer.unref?.();
      }, timeoutMs)
      : null;
    timer?.unref?.();
    child.on('close', (code, signal) => {
      if (timer) clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
      resolve({
        code: timedOut ? 124 : (code ?? (signal ? 1 : 0)),
        stdout,
        stderr,
        timedOut,
        ms: performance.now() - started,
      });
    });
  });
}

function defaultConcurrency() {
  const override = Number(process.env.LOOP_TEST_CONCURRENCY);
  if (Number.isSafeInteger(override) && override >= 1 && override <= 32) return override;
  const cpus = typeof os.availableParallelism === 'function' ? os.availableParallelism() : os.cpus().length;
  if (process.env.CI) return Math.min(8, Math.max(4, cpus));
  return Math.min(10, Math.max(2, cpus - 1));
}

function supportsNodeFlag(flag) {
  try {
    execFileSync(process.execPath, [flag, '-e', ''], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function detectIsolationNoneFlag() {
  for (const flag of ['--test-isolation=none', '--experimental-test-isolation=none']) {
    if (supportsNodeFlag(flag)) return flag;
  }
  return null;
}

function parseTapTotals(text) {
  const clean = String(text || '').replace(/\x1b\[[0-9;]*m/g, '');
  const read = (key) => {
    const matches = [...clean.matchAll(new RegExp(`^(?:#|ℹ)\\s+${key}\\s+(\\d+)`, 'gm'))];
    return matches.reduce((sum, m) => sum + Number(m[1]), 0);
  };
  return {
    tests: read('tests'),
    pass: read('pass'),
    fail: read('fail'),
    skipped: read('skipped'),
  };
}

async function runJobPool(jobs, concurrency, env) {
  const ordered = [...jobs].sort((a, b) => b.weight - a.weight);
  const results = new Array(ordered.length);
  let nextIdx = 0;

  await Promise.all(
    Array.from({ length: Math.min(concurrency, ordered.length) }, async () => {
      while (nextIdx < ordered.length) {
        const idx = nextIdx++;
        const job = ordered[idx];
        const res = await spawnNodeTest(job.args, env, { capture: true });
        const totals = parseTapTotals(res.stdout);
        const zeroTests = res.code === 0 && totals.tests === 0;
        results[idx] = { job, ...res, totals, zeroTests };
        if (res.code !== 0 || zeroTests) {
          const reason = res.timedOut ? `timed out after ${(res.ms / 1000).toFixed(1)}s` : (zeroTests ? 'ran 0 tests' : `code=${res.code}`);
          console.error(`\n✖ FAILED [${job.label}] (${(res.ms / 1000).toFixed(2)}s, ${reason})`);
          if (res.stdout) process.stdout.write(res.stdout);
          if (res.stderr) process.stderr.write(res.stderr);
        }
      }
    }),
  );

  let tests = 0;
  let pass = 0;
  let fail = 0;
  let skipped = 0;
  let failedCode = 0;
  for (const r of results) {
    const t = r.totals;
    tests += t.tests;
    pass += t.pass;
    fail += t.fail;
    skipped += t.skipped;
    if (r.code !== 0 && failedCode === 0) failedCode = r.code;
    else if (r.zeroTests && failedCode === 0) failedCode = 1;
  }
  return { code: failedCode, tests, pass, fail, skipped, results };
}

async function main() {
  const started = performance.now();
  const { mode, baseRef, dryRun, shard, passthrough, explicitFiles } = parseArgs(process.argv.slice(2));
  const allTests = listAllTestFiles();
  const env = buildTestEnv();
  const concurrency = defaultConcurrency();

  let selected = allTests;
  if (explicitFiles.length > 0) {
    selected = explicitFiles;
  } else if (mode === 'core') {
    selected = allTests;
  } else if (mode === 'unit') {
    selected = allTests.filter((f) => classifyTest(f) === 'unit');
  } else if (mode === 'changed') {
    const impact = resolveImpactedTests(allTests, baseRef);
    if (impact.reason === 'base-ref-unavailable') {
      console.log(`[test:changed] Base ref "${baseRef}" unavailable; falling back to all ${impact.tests.length} test file(s).`);
    } else {
      if (impact.changed.some((f) => f.startsWith('test/audit/'))) {
        console.log('[test:changed] Notice: files under test/audit/ changed. Run `npm run test:audit` as well.');
      }
      if (impact.tests.length === 0) {
        console.log(`[test:changed] No test files affected (${impact.changed.length} changed file(s)).`);
        return;
      }
      console.log(`[test:changed] Running ${impact.tests.length} affected test file(s) from ${impact.changed.length} changed file(s) (${impact.reason}).`);
    }
    selected = impact.tests;
  } else if (mode === 'rerun') {
    const stateFile = path.join(os.tmpdir(), 'loop-test-rerun-state.json');
    const args = [
      `--test-concurrency=${concurrency}`,
      '--test-timeout=45000',
      `--test-rerun-failures=${stateFile}`,
      ...passthrough,
      ...sortLongestFirst(allTests),
    ];
    if (dryRun) {
      console.log('DRY RUN:', process.execPath, '--test', ...args);
      return;
    }
    const res = await spawnNodeTest(args, env);
    process.exitCode = res.code;
    return;
  } else if (mode !== 'all') {
    console.error(`Unknown --mode="${mode}". Expected one of: all, core, unit, changed, rerun.`);
    process.exitCode = 2;
    return;
  }

  if (shard) {
    const buckets = balanceBuckets(selected, shard.total);
    selected = buckets[shard.index - 1]?.files || [];
    console.log(`[test:shard ${shard.index}/${shard.total}] Selected ${selected.length} balanced file(s).`);
    if (selected.length === 0) return;
  }

  const unitFiles = selected.filter((f) => classifyTest(f) === 'unit');
  const sharedServerFiles = selected.filter((f) => classifyTest(f) === 'shared-server');
  const isolatedFiles = selected.filter((f) => classifyTest(f) === 'isolated');

  if (dryRun) {
    console.log(
      `mode=${mode} total=${selected.length} unit=${unitFiles.length} shared-server=${sharedServerFiles.length} isolated=${isolatedFiles.length} concurrency=${concurrency}`,
    );
    for (const f of sortLongestFirst(selected)) {
      console.log(`  [${classifyTest(f).padEnd(13)}] ${f}`);
    }
    return;
  }

  // If caller passed name filtering, rerun flags, or explicit isolation, run in a single invocation.
  const hasSingleRunnerFlag = passthrough.some((a) =>
    a.startsWith('--test-rerun-failures') ||
    a.startsWith('--test-isolation') ||
    a.startsWith('--experimental-test-isolation') ||
    a.startsWith('--test-name-pattern') ||
    a === '-t',
  );

  const isolationNoneFlag = detectIsolationNoneFlag();
  const forceExitFlags = supportsNodeFlag('--test-force-exit') ? ['--test-force-exit'] : [];
  const unitIsolationFlag = isolationNoneFlag ?? `--test-concurrency=${concurrency}`;

  if (mode === 'unit') {
    const args = [unitIsolationFlag, ...forceExitFlags, '--test-timeout=45000', ...passthrough, ...sortLongestFirst(selected)];
    const res = await spawnNodeTest(args, env);
    process.exitCode = res.code;
    return;
  }

  if (hasSingleRunnerFlag || selected.length <= 2) {
    const hasExplicitIsolation = passthrough.some(
      (a) => a.startsWith('--test-isolation') || a.startsWith('--experimental-test-isolation'),
    );
    const allShareable = Boolean(isolationNoneFlag) && selected.every((f) => classifyTest(f) !== 'isolated') && !hasExplicitIsolation;
    const args = [
      ...(allShareable ? [isolationNoneFlag] : [`--test-concurrency=${Math.min(concurrency, selected.length)}`]),
      ...forceExitFlags,
      '--test-timeout=45000',
      ...passthrough,
      ...sortLongestFirst(selected),
    ];
    const res = await spawnNodeTest(args, env);
    process.exitCode = res.code;
    return;
  }

  // Build unified LJF worker pool:
  // - Pure unit files share 1 process (isolation=none).
  // - Non-mutating server files share K balanced processes (isolation=none), avoiding 35+ redundant server.mjs imports.
  // - Isolated files each run in their own process (isolation=none for 1 file avoids an extra nested child process).
  const jobs = [];
  if (unitFiles.length > 0) {
    const orderedUnits = sortLongestFirst(unitFiles);
    const weight = orderedUnits.reduce((s, f) => s + weightOf(f), 0);
    jobs.push({
      label: `unit (${orderedUnits.length} files)`,
      weight,
      args: [unitIsolationFlag, ...forceExitFlags, '--test-timeout=45000', ...passthrough, ...orderedUnits],
    });
  }

  if (sharedServerFiles.length > 0) {
    if (isolationNoneFlag && sharedServerFiles.length > 1) {
      const targetBatches = Math.min(
        Math.max(1, Math.min(concurrency, Math.ceil(sharedServerFiles.length / 5))),
        sharedServerFiles.length,
      );
      const serverBuckets = balanceBuckets(sharedServerFiles, targetBatches);
      serverBuckets.forEach((b, i) => {
        jobs.push({
          label: `server-pool-${i + 1} (${b.files.length} files)`,
          weight: b.weight,
          args: [isolationNoneFlag, ...forceExitFlags, '--test-timeout=45000', ...passthrough, ...b.files],
        });
      });
    } else {
      for (const f of sortLongestFirst(sharedServerFiles)) {
        jobs.push({
          label: f,
          weight: weightOf(f),
          args: [isolationNoneFlag ?? '--test-concurrency=1', ...forceExitFlags, '--test-timeout=45000', ...passthrough, f],
        });
      }
    }
  }

  for (const f of sortLongestFirst(isolatedFiles)) {
    jobs.push({
      label: f,
      weight: weightOf(f),
      args: [isolationNoneFlag ?? '--test-concurrency=1', ...forceExitFlags, '--test-timeout=45000', ...passthrough, f],
    });
  }

  const summary = await runJobPool(jobs, concurrency, env);
  const elapsedSec = ((performance.now() - started) / 1000).toFixed(2);
  console.log(
    `\n# tests ${summary.tests}\n# pass ${summary.pass}\n# fail ${summary.fail}\n# skipped ${summary.skipped}\n# files ${selected.length} (unit=${unitFiles.length}, shared-server=${sharedServerFiles.length}, isolated=${isolatedFiles.length}) in ${elapsedSec}s (${jobs.length} worker jobs, concurrency=${concurrency})`,
  );
  if (selected.length > 0 && summary.tests === 0) {
    console.error(`ERROR: selected ${selected.length} test file(s) but 0 tests ran.`);
    process.exitCode = 1;
    return;
  }
  process.exitCode = summary.code;
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
