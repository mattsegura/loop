#!/usr/bin/env node
// Packages a clean downloadable release tarball + release.json manifest for Loop containers and CI.
// Mirrors deploy/release.sh so https://useloop.sh/release.json, /install.sh, /downloads/loop-latest.tar.gz,
// and /agent-files/* work identically inside Docker / Fly.io deployments.

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { isMainModule } from '../lib/main-module.mjs';

const REQUIRED_INCLUDE = [
  'package.json',
  'package-lock.json',
  'server.mjs',
  'stdio.mjs',
  'lib',
  'public',
  'scripts/loop.mjs',
  'scripts/loop-cli.mjs',
  'scripts/cli/commands.mjs',
  'scripts/loop-relay.mjs',
  'scripts/connect-agents.mjs',
  'scripts/install.sh',
  'skills',
];

const OPTIONAL_INCLUDE = [
  'LICENSE',
  'NOTICE',
  'THIRD_PARTY_NOTICES.md',
  'README.md',
  'GLOSSARY.md',
  'RELEASE',
  'scripts/host-identities.mjs',
  'scripts/restart-loop.sh',
  'scripts/auto-restart.mjs',
  'scripts/vault-kek.mjs',
];

// Hosted-only marketing, legal, and cloud-invite web assets excluded from downloadable Local Loop tarballs.
const TAR_EXCLUDES = [
  'cloud',
  'deploy',
  'public/landing.html',
  'public/changelog.html',
  'public/ui/changelog.js',
  'public/ui/changelog.css',
  'public/landing.css',
  'public/landing.js',
  'public/landing-beacons.js',
  'public/landing-features.js',
  'public/llms.txt',
  'public/og-preview.png',
  'public/terms.html',
  'public/privacy.html',
  'public/invite.html',
  'public/invite.js',
  'public/people-join.html',
  'public/people-join.js',
  'public/share.html',
  'public/ui/share.js',
  'public/profiles.html',
  'public/connect-link.html',
  'public/connect-link.js',
  'public/ui/people-door.js',
];

function parseArgs(argv) {
  const opts = {
    root: process.cwd(),
    outDir: '',
    release: '',
    commit: '',
    notes: '',
    publishedAt: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--root' && argv[i + 1]) opts.root = path.resolve(argv[++i]);
    else if (arg === '--out' && argv[i + 1]) opts.outDir = path.resolve(argv[++i]);
    else if (arg === '--release' && argv[i + 1]) opts.release = argv[++i].trim();
    else if (arg === '--commit' && argv[i + 1]) opts.commit = argv[++i].trim();
    else if (arg === '--notes' && argv[i + 1]) opts.notes = argv[++i].trim();
    else if (arg === '--published-at' && argv[i + 1]) opts.publishedAt = argv[++i].trim();
  }
  if (!opts.outDir) opts.outDir = path.join(opts.root, 'releases');
  return opts;
}

function sha256(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function sanitizeTag(raw) {
  const clean = String(raw || '')
    .replace(/\//g, '-')
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 72);
  return clean || 'release-dev';
}

export function packageRelease({
  root = process.cwd(),
  outDir = path.join(root, 'releases'),
  release = '',
  commit = '',
  notes = '',
  publishedAt = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
  env = process.env,
} = {}) {
  const stamp = publishedAt.replace(/[-:]/g, '').replace('T', '-').replace(/Z$/, '');
  const releaseTag = String(release || `release/${stamp}`).trim().slice(0, 80);
  const cleanCommit = /^[0-9a-f]{7,64}$/i.test(String(commit || '').trim()) ? String(commit).trim() : '';
  const safeTag = sanitizeTag(releaseTag);
  const filename = `loop-${safeTag}.tar.gz`;

  mkdirSync(outDir, { recursive: true });
  writeFileSync(path.join(root, 'RELEASE'), `${releaseTag}${cleanCommit ? ` ${cleanCommit}` : ''}\n`, 'utf8');

  const missingRequired = REQUIRED_INCLUDE.filter((rel) => !existsSync(path.join(root, rel)));
  if (missingRequired.length > 0) {
    throw new Error(`Cannot package release: missing required entries in ${root}: ${missingRequired.join(', ')}`);
  }
  const entries = [
    ...REQUIRED_INCLUDE,
    ...OPTIONAL_INCLUDE.filter((rel) => existsSync(path.join(root, rel))),
  ];
  const tarPath = path.join(outDir, filename);
  const excludeArgs = TAR_EXCLUDES.flatMap((rel) => ['--exclude', rel]);
  execFileSync('tar', ['-czf', tarPath, ...excludeArgs, '-C', root, ...entries], {
    env: { ...process.env, COPYFILE_DISABLE: '1' },
    stdio: ['ignore', 'ignore', 'pipe'],
  });

  const tarBuf = readFileSync(tarPath);
  const readHash = (rel) => {
    const p = path.join(root, rel);
    return existsSync(p) ? sha256(readFileSync(p)) : '';
  };
  const agentFilesHashes = {
    skill: readHash('skills/loop/SKILL.md'),
  };

  const manifest = {
    release: releaseTag,
    commit: cleanCommit,
    publishedAt,
    notes: notes || '',
    tarball: {
      filename,
      sha256: sha256(tarBuf),
      bytes: tarBuf.length,
    },
    agentFilesHashes,
  };

  const manifestPath = path.join(outDir, 'release.json');
  writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  return { release: releaseTag, commit: cleanCommit, tarPath, manifestPath, manifest };
}

if (isMainModule(import.meta.url)) {
  const opts = parseArgs(process.argv.slice(2));
  const result = packageRelease(opts);
  console.log(`Packaged ${result.release} -> ${result.tarPath} (${result.manifest.tarball.bytes} bytes)`);
}
