// Real git repositories in a temporary folder, for the tests of project resolution.
// The user's own git config is never read or changed.

import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const GIT_ENV = {
  ...process.env,
  GIT_CONFIG_GLOBAL: os.devNull,
  GIT_CONFIG_SYSTEM: os.devNull,
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_AUTHOR_NAME: 'Loop Test',
  GIT_AUTHOR_EMAIL: 'loop-test@example.invalid',
  GIT_COMMITTER_NAME: 'Loop Test',
  GIT_COMMITTER_EMAIL: 'loop-test@example.invalid',
};

export function git(cwd, ...args) {
  return execFileSync('git', ['-c', 'commit.gpgsign=false', '-c', 'init.defaultBranch=main', ...args], {
    cwd,
    env: GIT_ENV,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

export const hasGit = (() => {
  try {
    execFileSync('git', ['--version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
})();

/**
 * A repository with one commit, a remote, a subfolder, and one linked worktree that is NOT
 * under the main checkout: `{ home, main, sub, worktree }` (real paths). Removed after the test.
 */
export async function makeRepo(t, { remote = 'git@github.com:Acme/Rocket.git', name = 'main', home = null } = {}) {
  const root = home || (await realpath(await mkdtemp(path.join(os.tmpdir(), 'loop-git-repo-'))));
  // Retries: a server that still closes can write under an attached folder while this runs.
  if (!home) t.after(() => rm(root, { recursive: true, force: true, maxRetries: 8, retryDelay: 100 }));
  const main = path.join(root, name);
  await mkdir(path.join(main, 'packages', 'api'), { recursive: true });
  git(main, 'init', '-q');
  await writeFile(path.join(main, 'README.md'), 'hello\n');
  git(main, 'add', '.');
  git(main, 'commit', '-q', '-m', 'first');
  if (remote) git(main, 'remote', 'add', 'origin', remote);
  const worktree = path.join(root, 'elsewhere', `${name}-feature-x`);
  await mkdir(path.dirname(worktree), { recursive: true });
  git(main, 'worktree', 'add', '-q', '-b', `${name}-feature-x`, worktree);
  return { home: root, main, worktree, sub: path.join(main, 'packages', 'api') };
}
