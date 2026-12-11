#!/usr/bin/env node
// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Best-effort postinstall hook for the `loopsh` npm package.
// Downloads the SHA-256-verified `loop-net` (`iroh` QUIC) sidecar binary on macOS/Linux
// when not already installed. Never fails `npm install` or `npm ci`.

const skip = process.env.LOOP_NO_BINARY === '1'
  || process.env.CI === '1'
  || process.env.CI === 'true'
  || process.env.npm_config_offline === 'true';

if (skip) process.exit(0);

const [maj, min] = process.versions.node.split('.').map(Number);
if (maj < 22 || (maj === 22 && min < 13)) process.exit(0);

try {
  const [{ findIrohSidecarBinary }, { installLoopNetBinary, loopNetArtifactName }] = await Promise.all([
    import('../lib/connect/loop-net.mjs'),
    import('../lib/connect/binary-installer.mjs'),
  ]);

  if (findIrohSidecarBinary()) process.exit(0);
  if (!loopNetArtifactName()) process.exit(0);

  const res = await installLoopNetBinary({ release: 'latest', timeoutMs: 25_000 });
  process.stderr.write(`loopsh: installed verified loop-net binary (${res.path})\n`);
} catch (err) {
  process.stderr.write(
    `loopsh: skipped prebuilt loop-net download (${err?.code || err?.message || 'unavailable'}). Run "loop install-binary" later for direct iroh QUIC P2P.\n`,
  );
}
process.exit(0);
