#!/usr/bin/env node
// Starts a safe Clerk/hosted preview server for the current Loop worktree
// on a free localhost port using an APFS-cloned copy of local Loop data.

import { execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const cwd = process.cwd();
const worktreeName = path.basename(cwd).replace(/[^A-Za-z0-9._-]+/g, '-') || 'worktree';
const mainRepo = process.env.LOOP_MAIN_REPO || path.join(os.homedir(), 'Documents', 'Dev', 'loop');
const liveDataDir = process.env.LOOP_LIVE_DATA || path.join(os.homedir(), 'Library', 'Application Support', 'Loop Hub');
const previewDataDir = path.join(os.platform() === 'darwin' ? '/private/tmp' : os.tmpdir(), `loop-hub-preview-${worktreeName}`);

function parsePortArg() {
  const args = process.argv.slice(2);
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--port' && args[i + 1]) return Number(args[i + 1]);
    if (args[i].startsWith('--port=')) return Number(args[i].slice('--port='.length));
  }
  return Number(process.env.LOOP_PREVIEW_PORT || process.env.LOOP_HUB_PORT || 8800);
}

function isPortFree(port) {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.unref();
    server.on('error', () => resolve(false));
    server.listen({ host: '127.0.0.1', port }, () => {
      server.close(() => resolve(true));
    });
  });
}

async function pickPort(startPort) {
  const base = Number.isInteger(startPort) && startPort > 0 ? startPort : 8800;
  for (let port = base; port < base + 40; port += 1) {
    if (await isPortFree(port)) return port;
  }
  throw new Error(`No free preview port found in range ${base}-${base + 39}`);
}

const localEnvPath = path.join(cwd, '.env.local');
const mainEnvPath = path.join(mainRepo, '.env.local');
if (!existsSync(localEnvPath) && existsSync(mainEnvPath)) {
  copyFileSync(mainEnvPath, localEnvPath);
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

const pidLockPath = path.join(previewDataDir, '.preview.pid');
const freshClone = !process.argv.includes('--reuse-data');
if (freshClone || !existsSync(previewDataDir)) {
  if (existsSync(pidLockPath)) {
    const existingPid = Number.parseInt(readFileSync(pidLockPath, 'utf8').trim(), 10);
    if (isPidAlive(existingPid)) {
      console.error(`An active preview server (PID ${existingPid}) is already using ${previewDataDir}. Stop it first or pass --reuse-data.`);
      process.exit(1);
    }
  }
  rmSync(previewDataDir, { recursive: true, force: true });
  if (existsSync(liveDataDir)) {
    const cpArgs = os.platform() === 'darwin' ? ['-cRp', liveDataDir, previewDataDir] : ['-Rp', liveDataDir, previewDataDir];
    execFileSync('cp', cpArgs, { stdio: 'inherit' });
    chmodSync(previewDataDir, 0o700);
  } else {
    mkdirSync(previewDataDir, { recursive: true, mode: 0o700 });
    chmodSync(previewDataDir, 0o700);
  }
} else {
  chmodSync(previewDataDir, 0o700);
}
writeFileSync(pidLockPath, `${process.pid}\n`, { mode: 0o600 });
const cleanupPidLock = () => {
  try {
    if (existsSync(pidLockPath) && readFileSync(pidLockPath, 'utf8').trim() === String(process.pid)) {
      unlinkSync(pidLockPath);
    }
  } catch { /* ignore */ }
};

const port = await pickPort(parsePortArg());
const hosted = process.env.LOOP_HOSTED ?? '1';
const clonedKekPath = path.join(previewDataDir, '.vault-kek');
const env = {
  ...process.env,
  LOOP_HUB_PORT: String(port),
  LOOP_HUB_DATA: previewDataDir,
  LOOP_HOSTED: hosted,
  LOOP_PREVIEW: '1',
  LOOP_PREVIEW_WORKTREE: worktreeName,
  LOOP_AUTH_MODE: process.env.LOOP_AUTH_MODE || 'clerk',
  LOOP_NO_AGENT_HOOKS: process.env.LOOP_NO_AGENT_HOOKS || '1',
  LOOP_SERVICES: process.env.LOOP_SERVICES || 'gateway,web',
  ...(hosted === '1' && !process.env.LOOP_VAULT_KEK && !process.env.LOOP_VAULT_KEK_FILE
    ? (existsSync(clonedKekPath)
      ? { LOOP_VAULT_KEK_FILE: clonedKekPath }
      : { LOOP_VAULT_KEK: randomBytes(32).toString('hex') })
    : {}),
};

console.log(`Loop preview (${worktreeName}): http://127.0.0.1:${port}/`);
console.log(`Data dir: ${previewDataDir}`);

const child = spawn(process.execPath, ['server.mjs'], { cwd, env, stdio: 'inherit' });
for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => child.kill(sig));
}
child.on('exit', (code, signal) => {
  cleanupPidLock();
  if (signal) process.kill(process.pid, signal);
  process.exit(code ?? 0);
});
