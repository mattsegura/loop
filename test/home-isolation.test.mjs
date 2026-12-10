// startServer({ home }) writes nothing under the home folder of the process: skill stubs, agent files and agent
// configs go under the `home` that it was given (lib/host-place.mjs). The server runs in a child process whose HOME
// is a temp folder too, so a regression can never write the real home folder of whoever runs the tests.
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync, readdirSync } from 'node:fs';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { envForHome, hostPlaceOf, withHostPlace } from '../lib/host-place.mjs';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function filesUnder(root) {
  const out = [];
  const walk = (dir) => {
    if (!existsSync(dir)) return;
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory() && !entry.isSymbolicLink()) walk(full);
      else out.push(path.relative(root, full));
    }
  };
  walk(root);
  return out.sort();
}

test('withHostPlace: an explicit home becomes the installer home, with no variable that points elsewhere', () => {
  const home = path.join(os.tmpdir(), 'loop-host-place-home');
  const saved = { ...process.env };
  try {
    Object.assign(process.env, { LOOP_HOME: '/real/.loop', CODEX_HOME: '/real/.codex', CLAUDE_CONFIG_DIR: '/real/.claude', XDG_CONFIG_HOME: '/real/.config' });
    const opts = withHostPlace({ home, port: 0 });
    assert.equal(opts.installerHome, home);
    assert.equal(opts.installerEnv.HOME, home);
    for (const key of ['LOOP_HOME', 'CODEX_HOME', 'CLAUDE_CONFIG_DIR', 'XDG_CONFIG_HOME']) assert.equal(opts.installerEnv[key], undefined, key);
    assert.equal(opts.installerEnv.PATH, process.env.PATH);
    assert.deepEqual(hostPlaceOf(opts), { home, env: opts.installerEnv });
  } finally {
    for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key];
    Object.assign(process.env, saved);
  }
  // An explicit installer place wins and is kept as it is; no home at all keeps the account that runs Loop.
  const env = { HOME: '/x', LOOP_HOME: '/x/.loop' };
  assert.equal(withHostPlace({ home: '/a', installerHome: '/b', installerEnv: env }).installerEnv, env);
  assert.equal(withHostPlace({ home: '/a', installerHome: '/b' }).installerHome, '/b');
  const plain = { port: 0 };
  assert.equal(withHostPlace(plain), plain);
  assert.deepEqual(hostPlaceOf(plain), {});
  assert.equal(envForHome('/h', { CODEX_HOME: '/c', PATH: '/bin' }).CODEX_HOME, undefined);
});

test('startServer({ home }) puts the skill stubs of a saved skill under that home, nothing under the process HOME', async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'loop-home-isolation-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const processHome = path.join(root, 'process-home');
  const optsHome = path.join(root, 'opts-home');
  await mkdir(processHome, { recursive: true });
  await mkdir(optsHome, { recursive: true });

  const script = `
    import { existsSync } from 'node:fs';
    import path from 'node:path';
    import { startServer } from ${JSON.stringify(path.join(repoRoot, 'server.mjs'))};
    const [home, dataDir] = process.argv.slice(1);
    console.log = (...a) => console.error(...a);
    const srv = await startServer({ authMode: 'local-test', hosted: false, port: 0, dataDir, home, autoSync: false, detectLocalAgents: false, searchEnv: { LOOP_EMBEDDING_PROVIDER: 'off' } });
    const base = 'http://127.0.0.1:' + srv.port;
    const setup = await fetch(base + '/api/auth/setup', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: 'owner-pass-123456' }) });
    const cookie = (setup.headers.get('set-cookie') || '').split(';')[0];
    const saved = await fetch(base + '/api/skills', { method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie }, body: JSON.stringify({ name: 'isolated-skill', content: '# isolated\\n\\nhello' }) });
    const state = path.join(home, '.loop', 'agent-files', 'skill-stubs.json');
    for (let i = 0; i < 50 && !existsSync(state); i += 1) await new Promise((r) => setTimeout(r, 100));
    await srv.close();
    process.stdout.write(JSON.stringify({ status: saved.status }));
    process.exit(0);
  `;
  const env = { ...process.env, HOME: processHome };
  for (const key of ['LOOP_NO_SKILL_STUBS', 'LOOP_HOME', 'CODEX_HOME', 'CLAUDE_CONFIG_DIR', 'GEMINI_CONFIG_DIR', 'HERMES_HOME', 'XDG_CONFIG_HOME']) delete env[key];
  const out = await new Promise((resolve) => {
    execFile(process.execPath, ['--input-type=module', '-e', script, optsHome, path.join(root, 'data')], { cwd: repoRoot, env, timeout: 60_000 }, (err, stdout, stderr) => {
      resolve({ code: err ? err.code : 0, stdout, stderr });
    });
  });
  assert.equal(out.code, 0, out.stderr);
  assert.equal(JSON.parse(out.stdout).status, 201);
  assert.deepEqual(filesUnder(processHome), [], 'nothing under the process HOME');
  assert.ok(filesUnder(optsHome).includes(path.join('.loop', 'agent-files', 'skill-stubs.json')), filesUnder(optsHome).join(', '));
});
