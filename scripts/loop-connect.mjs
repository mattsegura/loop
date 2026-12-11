#!/usr/bin/env node
// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// `loop <command>` CLI — Tailscale connects machines. Loop connects capabilities.
// Peer-to-peer E2E encrypted streams via iroh + instant allow/revoke + MCP/A2A/CLI adapters + Vault + approvals.

import { spawn } from 'node:child_process';
import { closeSync, existsSync, openSync, statSync } from 'node:fs';
import { mkdir, readFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { isMainModule } from '../lib/base/main-module.mjs';
import { connectCommand } from '../lib/connect/hooks.mjs';
import { listBuiltinAddons } from '../lib/connect/addon-manifest.mjs';
import { diagnoseLoopConnect, installLoopNetBinary } from '../lib/connect/binary-installer.mjs';
import {
  CONNECT_SERVER_NAME,
  connectAgentsToLoopConnect,
  disconnectAgentsFromLoopConnect,
} from '../lib/connect/connect.mjs';
import { discoverLocalImports, extractSecretsForVault, resolveExposeSpec } from '../lib/connect/expose.mjs';
import { decodeInviteTicket, findIrohSidecarBinary, isInviteTicket } from '../lib/connect/loop-net.mjs';
import { corePaths, coreSocketRequest, defaultCoreDir, runCoreMcpStdio } from '../lib/connect/runtime.mjs';
import {
  resolveFolderScope,
  updateProjectScopeFile,
  writeOperatorScope,
} from '../lib/connect/scopes.mjs';
import { connectServiceStatus, installConnectService, uninstallConnectService } from '../lib/connect/service.mjs';

const DAEMON_RUNNER = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../lib/connect/daemon-runner.mjs');

export const CONNECT_SUBCOMMANDS = Object.freeze(new Set([
  'up',
  'join',
  'invite',
  'peers',
  'allow',
  'revoke',
  'rotate-key',
  'metrics',
  'service',
  'expose',
  'unexpose',
  'import',
  'use',
  'install',
  'addons',
  'reload',
  'remove',
  'pin',
  'unpin',
  'pins',
  'map',
  'discover',
  'call',
  'logs',
  'activity',
  'vault',
  'approvals',
  'approve',
  'deny',
  'link',
  'unlink',
  'mcp-stdio',
  'status',
  'doctor',
  'install-binary',
  'down',
  'help',
]));

function helpText(builtins = []) {
  return [
    'Loop — Tailscale connects machines. Loop connects capabilities.',
    'Peer-to-peer E2E encrypted agent pipe (iroh) + unified MCP + Vault + approvals.',
    '',
    'Usage:',
    '  loop up [--port 8899] [--host 127.0.0.1] [--name <label>] [--auto-allow] [--no-link] [--service] [--transport auto|relay|iroh] [--dir <dir>] [--json]',
    '  loop expose <url|:port|./script> [--as mcp|a2a|cmd] [--name <label>] [--remote <mode>] [--dir <dir>] [--json]',
    '  loop expose [--cmd] [--name <label>] [--cwd <dir>] [--remote <mode>] -- <command> [args...]',
    '  loop unexpose <name> [--dir <dir>] [--json]',
    '  loop invite [--public-url <https://host>] [--insecure] [--auto-allow] [--ttl-hours 24] [--max-uses 1] [--dir <dir>] [--json]',
    '  loop join <loop1_ticket | https://control-plane --code LOOP-...> [--name <label>] [--no-link] [--service] [--insecure] [--transport auto|relay|iroh] [--dir <dir>] [--json]',
    '  loop peers [--dir <dir>] [--json]',
    '  loop allow <deviceId> [--only pat1,pat2] [--peers id1,id2] [--dir <dir>] [--json]',
    '  loop revoke <deviceId> [--dir <dir>] [--json]',
    '  loop map [query] [--device <peer>] [--verbose] [--no-scope] [--dir <dir>] [--json]',
    '  loop discover [query] [--dir <dir>] [--json]',
    '  loop call <target> [--device <peer>] [--args \'{...}\'] [--approval <id>] [--wait <ms>] [--call-id <id>] [--no-scope] [--dir <dir>] [--json]',
    '  loop import [name...] [--all] [--dir <dir>] [--json]',
    '  loop use [pattern...] [--deny <pat>] [--pin <target>] [--replace] [--lock] [--clear] [--dir <dir>] [--json]',
    '  loop pin <target> [--name <toolName>] [--dir <dir>] [--json]',
    '  loop unpin <target> [--dir <dir>] [--json]',
    '  loop pins [--dir <dir>] [--json]',
    '  loop vault list | set <KEY> [--description <text>] | delete <KEY> [--dir <dir>] [--json]',
    '  loop approvals [--watch] | rules | approve <id> [--session|--always] | deny <id> [--dir <dir>] [--json]',
    '  loop logs [--limit 50] [--follow] [--dir <dir>] [--json]',
    `  loop link [agent...] [--server-name ${CONNECT_SERVER_NAME}] [--skill-only] [--no-skill] [--dir <dir>] [--json]`,
    `  loop unlink [agent...] [--server-name ${CONNECT_SERVER_NAME}] [--no-skill] [--dir <dir>] [--json]`,
    '  loop mcp-stdio [--dir <dir>]',
    '  loop status [--dir <dir>] [--json]',
    '  loop doctor [--dir <dir>] [--json]',
    '  loop install-binary [--release <tag>] [--base-url <url>] [--json]',
    '  loop service <install|uninstall|status> [--dir <dir>] [--json]',
    '  loop rotate-key [--dir <dir>] [--json]',
    '  loop metrics [--dir <dir>] [--json]',
    '  loop addons | reload <adapterId> | remove <adapterId> [--dir <dir>] [--json]',
    '  loop down [--dir <dir>] [--json]',
    '  loop version',
    '',
    'Agent linking (automatic on up and join; --no-link skips it):',
    `  Registers one unified '${CONNECT_SERVER_NAME}' stdio MCP server (loop_map + loop_call) and prunes stale legacy duplicates (loop-connect, agentmesh, loop-mesh).`,
    '  Note: `loop connect <command>` is kept as an alias for all commands.',
    '',
    ...(builtins.length
      ? ['Built-in adapters:', ...builtins.map((b) => `  ${b.id.padEnd(10)} ${b.description}`)]
      : []),
  ].join('\n');
}

function parseConnectArgs(argv) {
  const flags = {
    json: false,
    help: false,
    link: true,
    publicUrl: null,
    service: false,
    insecure: false,
    noSkill: false,
    skillOnly: false,
    verbose: false,
    autoAllow: false,
    all: false,
    cmd: false,
    as: null,
    cwd: null,
    passthrough: [],
    only: null,
    peersFilter: null,
    denyPatterns: [],
    pinTargets: [],
    replace: false,
    clear: false,
    lock: false,
    watch: false,
    follow: false,
    limit: 50,
    session: false,
    always: false,
    noScope: false,
    dir: null,
    port: 8899,
    portExplicit: false,
    host: '127.0.0.1',
    name: null,
    serverName: CONNECT_SERVER_NAME,
    code: null,
    transport: 'auto',
    config: null,
    remote: null,
    device: null,
    args: null,
    approval: null,
    callId: null,
    waitMs: null,
    description: '',
    ttlHours: 24,
    maxUses: 1,
    release: null,
    baseUrl: null,
  };
  const positional = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--') {
      flags.passthrough = argv.slice(i + 1);
      break;
    }
    const next = (label) => {
      if (i + 1 >= argv.length) throw new Error(`${label} requires a value.`);
      i += 1;
      return argv[i];
    };
    if (arg === '--json') flags.json = true;
    else if (arg === '-h' || arg === '--help') flags.help = true;
    else if (arg === '--link' || arg === '--connect') flags.link = true;
    else if (arg === '--no-link') flags.link = false;
    else if (arg === '--public-url') flags.publicUrl = next('--public-url');
    else if (arg === '--service') flags.service = true;
    else if (arg === '--insecure') flags.insecure = true;
    else if (arg === '--no-skill') flags.noSkill = true;
    else if (arg === '--skill-only') flags.skillOnly = true;
    else if (arg === '--verbose') flags.verbose = true;
    else if (arg === '--auto-allow') flags.autoAllow = true;
    else if (arg === '--all') flags.all = true;
    else if (arg === '--cmd') flags.cmd = true;
    else if (arg === '--as') flags.as = next('--as');
    else if (arg === '--cwd') flags.cwd = next('--cwd');
    else if (arg === '--only') flags.only = next('--only');
    else if (arg === '--peers') flags.peersFilter = next('--peers');
    else if (arg === '--deny') flags.denyPatterns.push(next('--deny'));
    else if (arg === '--pin') flags.pinTargets.push(next('--pin'));
    else if (arg === '--replace') flags.replace = true;
    else if (arg === '--clear') flags.clear = true;
    else if (arg === '--lock') flags.lock = true;
    else if (arg === '--watch') flags.watch = true;
    else if (arg === '--follow' || arg === '-f') flags.follow = true;
    else if (arg === '--limit') flags.limit = Number.parseInt(next('--limit'), 10) || 50;
    else if (arg === '--session') flags.session = true;
    else if (arg === '--always') flags.always = true;
    else if (arg === '--no-scope') flags.noScope = true;
    else if (arg === '--dir') flags.dir = next('--dir');
    else if (arg.startsWith('--dir=')) flags.dir = arg.slice(6);
    else if (arg === '--port') {
      flags.port = Number.parseInt(next('--port'), 10);
      flags.portExplicit = true;
    }
    else if (arg === '--host') flags.host = next('--host');
    else if (arg === '--name') flags.name = next('--name');
    else if (arg === '--server-name') flags.serverName = next('--server-name');
    else if (arg.startsWith('--server-name=')) flags.serverName = arg.slice(14);
    else if (arg === '--code') flags.code = next('--code');
    else if (arg === '--transport') flags.transport = next('--transport');
    else if (arg === '--config') flags.config = next('--config');
    else if (arg === '--remote') flags.remote = next('--remote');
    else if (arg === '--device') flags.device = next('--device');
    else if (arg === '--args') flags.args = next('--args');
    else if (arg === '--approval') flags.approval = next('--approval');
    else if (arg === '--call-id') flags.callId = next('--call-id');
    else if (arg === '--wait') flags.waitMs = Number.parseInt(next('--wait'), 10);
    else if (arg === '--description') flags.description = next('--description');
    else if (arg === '--ttl-hours') flags.ttlHours = Number.parseFloat(next('--ttl-hours'));
    else if (arg === '--max-uses') flags.maxUses = Number.parseInt(next('--max-uses'), 10);
    else if (arg === '--release') flags.release = next('--release');
    else if (arg.startsWith('--release=')) flags.release = arg.slice(10);
    else if (arg === '--base-url') flags.baseUrl = next('--base-url');
    else if (arg.startsWith('--base-url=')) flags.baseUrl = arg.slice(11);
    else if (arg.startsWith('-')) throw new Error(`Unknown option "${arg}". Run "loop help" for usage.`);
    else positional.push(arg);
  }
  return { sub: positional[0] || 'help', rest: positional.slice(1), flags };
}

function emit(data, lines, { json }) {
  if (json) {
    process.stdout.write(`${JSON.stringify(data, null, 2)}\n`);
  } else {
    for (const line of lines) process.stdout.write(`${line}\n`);
  }
  return data;
}

async function promptSecret(promptText) {
  if (!process.stdin.isTTY) {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    return Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
  }
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
    rl.question(promptText, (answer) => {
      rl.close();
      resolve(answer);
    });
  });
}

async function waitForSocketReady(socketPath, logFile, { timeoutMs = 10_000, logOffset = 0, exitState = null } = {}) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      return await coreSocketRequest(socketPath, 'GET', '/status', null, { timeoutMs: 1500 });
    } catch {
      if (exitState?.exited) break;
      await new Promise((r) => setTimeout(r, 120));
    }
  }
  const rawLog = existsSync(logFile) ? await readFile(logFile, 'utf8').catch(() => '') : '';
  const tail = (logOffset > 0 && rawLog.length > logOffset ? rawLog.slice(logOffset) : rawLog.slice(-800)).trim();
  if (exitState?.exited && tail) {
    throw new Error(tail);
  }
  throw new Error(`Loop Connect daemon did not start within ${timeoutMs}ms.${tail ? `\n${tail}` : ''}`);
}

async function spawnConnectDaemon(connectDir, extraArgs) {
  const paths = corePaths(connectDir);
  await mkdir(paths.root, { recursive: true, mode: 0o700 });
  const logOffset = existsSync(paths.logFile) ? statSync(paths.logFile).size : 0;
  const logFd = openSync(paths.logFile, 'a');
  const exitState = { exited: false, code: null };
  try {
    const child = spawn(process.execPath, [DAEMON_RUNNER, '--dir', paths.root, ...extraArgs], {
      detached: true,
      stdio: ['ignore', logFd, logFd],
    });
    child.once('exit', (code) => {
      exitState.exited = true;
      exitState.code = code;
    });
    child.unref();
  } finally {
    closeSync(logFd);
  }
  return waitForSocketReady(paths.socketPath, paths.logFile, { logOffset, exitState });
}

function parseJsonFlag(raw, label) {
  if (raw === null || raw === undefined || raw === '') return undefined;
  try {
    return JSON.parse(raw);
  } catch (err) {
    throw new Error(`${label} must be valid JSON: ${err.message}`);
  }
}

async function linkOnboardingClients(connectDir, flags) {
  if (!flags.link) return null;
  return connectAgentsToLoopConnect({
    connectDir,
    installMcp: !flags.skillOnly,
    installSkill: !flags.noSkill,
    serverName: flags.serverName,
    preserveExisting: true,
    pruneLegacy: false,
  });
}

function onboardingLinkLines(linked) {
  if (!linked) return [];
  return [
    `  Linked agents: ${linked.connected.map((a) => `${a.name} (${a.serverName})`).join(', ') || 'none'}`,
    ...linked.failed.map((a) => `  Could not link ${a.name}: ${a.error}`),
    ...(linked.failed.length ? ['  Rerun this command after fixing the client configuration. The existing pairing will be reused.'] : []),
  ];
}

export async function runLoopConnectCli(argv = process.argv.slice(2)) {
  const { sub, rest, flags } = parseConnectArgs(argv);
  const connectDir = flags.dir || defaultCoreDir();
  const paths = corePaths(connectDir);

  if (flags.help || sub === 'help') {
    const builtins = await listBuiltinAddons();
    const text = helpText(builtins);
    if (flags.json) process.stdout.write(`${JSON.stringify({ ok: true, help: text, builtins }, null, 2)}\n`);
    else process.stdout.write(`${text}\n`);
    return { ok: true };
  }

  if (sub === 'mcp-stdio') {
    await runCoreMcpStdio({ dataDir: connectDir });
    return { ok: true };
  }

  if (sub === 'up') {
    let status = await coreSocketRequest(paths.socketPath, 'GET', '/status', null, { timeoutMs: 1000 }).catch(() => null);
    if (!status) {
      const daemonArgs = [
        '--host-cp',
        '--port', String(flags.port ?? 8899),
        ...(flags.portExplicit ? ['--pin-port'] : []),
        '--host', flags.host || '127.0.0.1',
        '--name', flags.name || os.hostname(),
        '--transport', flags.transport,
        ...(flags.autoAllow ? ['--auto-allow'] : []),
      ];
      status = await spawnConnectDaemon(connectDir, daemonArgs);
    } else if (!status.controlPlane?.running && (!status.pairing || status.controlPlane?.running === false)) {
      // Promote a local-only (or degraded-CP) running daemon in-place without dropping `connect.sock`.
      const promoted = await coreSocketRequest(paths.socketPath, 'POST', '/control-plane/start', {
        port: flags.portExplicit ? flags.port : (status.controlPlane?.port ?? flags.port ?? 8899),
        host: flags.host || status.controlPlane?.host || '127.0.0.1',
        autoAllow: flags.autoAllow,
        allowFallbackPort: !flags.portExplicit,
      });
      status = promoted.status;
    }
    const linked = await linkOnboardingClients(connectDir, flags);
    let service = null;
    if (flags.service) {
      service = await installConnectService({ connectDir });
    }
    const irohBin = findIrohSidecarBinary();
    const out = {
      ...status,
      ok: linked?.ok !== false,
      ...(linked ? { link: linked } : {}),
      ...(service ? { service } : {}),
      irohAvailable: Boolean(irohBin),
    };
    const cpLine = status.controlPlane?.running
      ? `  Control plane: ${status.controlPlane.url}${status.controlPlane.fallbackUsed ? ` (port ${status.controlPlane.requestedPort} was in use; auto-selected ${status.controlPlane.port})` : ''}`
      : `  Control plane: ${status.pairing?.controlPlaneUrl || 'local-only (zero open TCP ports)'}`;
    return emit(
      out,
      [
        `Loop is running (${status.deviceId}, transport=${status.transport}).`,
        cpLine,
        `  Socket:        ${status.socketPath}`,
        ...onboardingLinkLines(linked),
        ...(linked?.prunedLegacy?.length
          ? [`  Pruned legacy: ${linked.prunedLegacy.map((p) => `${p.name} (${p.serverName})`).join(', ')}`]
          : []),
        ...(service ? [`  Login service: ${service.installed ? `installed (${service.file})` : `skipped (${service.reason || service.error})`}`] : []),
        '',
        'Next steps:',
        '  loop expose http://127.0.0.1:9000 --name agent   # expose an A2A agent or MCP server',
        '  loop expose -- npx -y @modelcontextprotocol/server-filesystem .  # expose a stdio MCP server',
        '  loop invite                                      # generate a one-line join command for another machine',
        ...(flags.link ? [] : [`  loop link                                        # link local agents onto the unified '${CONNECT_SERVER_NAME}' MCP`]),
      ],
      flags,
    );
  }

  if (sub === 'join') {
    const first = rest[0];
    let url = first;
    let code = flags.code;
    if (first && isInviteTicket(first)) {
      const decoded = decodeInviteTicket(first);
      url = decoded.controlPlaneUrl;
      code = decoded.code;
    }
    if (!url || !code) {
      throw new Error(
        'Usage: loop join <loop1_ticket>\n'
        + '   or: loop join <https://control-plane> --code <LOOP-XXXX-XXXX> [--insecure]',
      );
    }
    // A first MCP call may already have started this machine's local-only daemon.
    const running = await coreSocketRequest(paths.socketPath, 'GET', '/status', null, { timeoutMs: 800 }).catch(() => null);
    if (!running) {
      await spawnConnectDaemon(connectDir, [
        '--local-only', '--name', flags.name || os.hostname(), '--transport', flags.transport,
      ]);
    }
    const status = await coreSocketRequest(paths.socketPath, 'POST', '/join', {
      controlPlaneUrl: url, code, deviceName: flags.name, insecure: flags.insecure,
    }, { timeoutMs: 30_000 });
    const linked = await linkOnboardingClients(connectDir, flags);
    let service = null;
    if (flags.service) {
      service = await installConnectService({ connectDir });
    }
    const out = { ...status, ok: linked?.ok !== false, ...(linked ? { link: linked } : {}), ...(service ? { service } : {}) };
    const pendingHint = status.pairing?.status === 'pending'
      ? `Waiting for owner approval. On the host machine run: loop allow ${status.deviceId}`
      : 'Approved and connected — capabilities from paired computers are live.';
    return emit(
      out,
      [
        `Joined Loop at ${url} as ${status.deviceId} (${status.pairing?.status || 'connected'}).`,
        `  Transport: ${status.transport}`,
        ...onboardingLinkLines(linked),
        ...(linked?.prunedLegacy?.length
          ? [`  Pruned legacy: ${linked.prunedLegacy.map((p) => `${p.name} (${p.serverName})`).join(', ')}`]
          : []),
        ...(service ? [`  Login service: ${service.installed ? `installed (${service.file})` : `skipped (${service.reason || service.error})`}`] : []),
        `  ${pendingHint}`,
      ],
      flags,
    );
  }

  if (sub === 'link') {
    const res = await connectAgentsToLoopConnect({
      connectDir,
      agents: rest,
      installMcp: !flags.skillOnly,
      installSkill: !flags.noSkill,
      serverName: flags.serverName,
    });
    return emit(
      res,
      [
        ...(flags.skillOnly
          ? ['Skipped MCP registration (--skill-only); shell agents can call `loop map|call` directly.']
          : res.connected.length
            ? [
              `Linked ${res.connected.length} agent(s) to Loop Connect as unified '${res.serverName}' MCP over ${paths.socketPath} (zero tokens, 2-tool MCP):`,
              ...res.connected.map((a) => `  - ${a.name} (${a.configPath})`),
            ]
            : ['No supported local agents detected.']),
        ...(res.failed?.length
          ? [
            `Failed to link ${res.failed.length} agent(s):`,
            ...res.failed.map((a) => `  - ${a.name}: ${a.error}`),
          ]
          : []),
        ...(res.prunedLegacy?.length
          ? [`Pruned ${res.prunedLegacy.length} legacy MCP ${res.prunedLegacy.length === 1 ? 'entry' : 'entries'}: ${res.prunedLegacy.map((p) => `${p.name} (${p.serverName})`).join(', ')}.`]
          : []),
        ...(res.skill?.installed ? [`Installed Loop Connect skill (${res.skill.path}).`] : []),
      ],
      flags,
    );
  }

  if (sub === 'unlink') {
    const res = await disconnectAgentsFromLoopConnect({
      agents: rest,
      removeSkill: !flags.noSkill,
      serverName: flags.serverName,
    });
    const failed = (res.results || []).filter((r) => !r.ok);
    return emit(
      res,
      [
        ...(res.removed.length
          ? [`Unlinked unified '${res.serverName}' MCP from ${res.removed.length} agent(s).`]
          : !res.prunedLegacy?.length
            ? [`No '${res.serverName}' MCP entries found to remove.`]
            : []),
        ...(res.prunedLegacy?.length
          ? [`Pruned ${res.prunedLegacy.length} legacy MCP ${res.prunedLegacy.length === 1 ? 'entry' : 'entries'}: ${res.prunedLegacy.map((p) => `${p.name} (${p.serverName})`).join(', ')}.`]
          : []),
        ...(failed.length
          ? [
            `Failed to unlink ${failed.length} agent(s):`,
            ...failed.map((a) => `  - ${a.name}: ${a.error}`),
          ]
          : []),
        ...(res.skill?.removed ? [`Removed Loop Connect skill (${res.skill.path}).`] : []),
      ],
      flags,
    );
  }

  if (sub === 'rotate-key') {
    const res = await coreSocketRequest(paths.socketPath, 'POST', '/rotate-key', {});
    return emit(
      res,
      [
        `Rotated Control Plane Ed25519 signing key (new fingerprint: ${res.issuerFingerprint}).`,
        `Trusted keys in overlap window: ${res.activeKeys}. Fresh standing grants pushed to online peers.`,
      ],
      flags,
    );
  }

  if (sub === 'metrics') {
    const res = await coreSocketRequest(paths.socketPath, 'GET', '/metrics');
    return emit(res, [JSON.stringify(res, null, 2)], flags);
  }

  if (sub === 'service') {
    const action = rest[0] || 'status';
    if (action === 'install') {
      const res = await installConnectService({ connectDir });
      return emit(
        res,
        [res.ok ? `Installed Loop Connect auto-start service (${res.file}).` : `Could not install service: ${res.reason || res.error}`],
        flags,
      );
    }
    if (action === 'uninstall' || action === 'remove') {
      const res = await uninstallConnectService();
      return emit(
        res,
        [res.removed ? `Removed Loop Connect auto-start service (${res.file}).` : `Service not installed (${res.reason || res.file}).`],
        flags,
      );
    }
    if (action === 'status') {
      const res = await connectServiceStatus();
      return emit(
        res,
        [res.installed ? `Loop Connect service: installed (${res.file})` : `Loop Connect service: not installed (${res.platform})`],
        flags,
      );
    }
    throw new Error(`Unknown service action "${action}". Use: install | uninstall | status.`);
  }

  if (sub === 'status') {
    try {
      const status = await coreSocketRequest(paths.socketPath, 'GET', '/status');
      return emit(
        status,
        [
          `Loop: running (${status.deviceId}, transport=${status.transport})`,
          `  Socket:    ${status.socketPath}`,
          ...(status.controlPlane?.running
            ? [`  Control:   ${status.controlPlane.url}${status.controlPlane.fallbackUsed ? ` (fallback from ${status.controlPlane.requestedPort})` : ''}`]
            : status.controlPlane && status.controlPlane.running === false
              ? [`  Control:   degraded — ${status.controlPlane.message} (${status.controlPlane.nextStep})`]
              : !status.pairing
                ? ['  Control:   local-only (zero open TCP ports; run `loop invite` or `loop up` to pair peers)']
                : []),
          ...(status.pairing ? [`  Pairing:   ${status.pairing.status} -> ${status.pairing.controlPlaneUrl}`] : []),
          `  Peers:     ${status.peers.length} allowed (${status.peers.filter((p) => p.online).length} online)`,
          `  Adapters:  ${status.addons.map((a) => a.id).join(', ') || '(none)'}`,
          `  Approvals: ${status.pendingApprovals} pending`,
        ],
        flags,
      );
    } catch {
      const out = { ok: true, running: false, connectDir, socketPath: paths.socketPath };
      return emit(out, [`Loop is stopped (${connectDir}). Start it with: loop up`], flags);
    }
  }

  if (sub === 'doctor') {
    const res = await diagnoseLoopConnect({ connectDir });
    const extraChecks = [];
    // Add live add-on health check + active folder scope when daemon is running.
    try {
      const hc = await coreSocketRequest(paths.socketPath, 'POST', '/health-check', {}, { timeoutMs: 5000 });
      const bad = (hc.services || []).filter((s) => s.status !== 'ready');
      extraChecks.push(
        bad.length === 0
          ? { status: 'pass', label: 'Add-on health', detail: `${(hc.services || []).length} service(s) healthy` }
          : {
            status: 'warn',
            label: 'Add-on health',
            detail: bad.map((s) => `${s.id} (${s.status}${s.lastHealthError ? `: ${s.lastHealthError}` : ''})`).join('; '),
            fix: 'Check upstream URLs or run: loop reload <adapterId>',
          },
      );
    } catch {
      // Daemon already reported by diagnoseLoopConnect
    }
    const folderScope = await resolveFolderScope({ cwd: process.cwd(), connectDir });
    if (folderScope) {
      extraChecks.push({
        status: folderScope.parseError ? 'fail' : 'pass',
        label: 'Folder scope',
        detail: folderScope.parseError || `${folderScope.source} (${folderScope.file}) allow=[${(folderScope.allow || []).join(', ') || '*'}]`,
        ...(folderScope.parseError ? { fix: 'Fix JSON syntax or run: loop use --clear' } : {}),
      });
    }
    const allChecks = [...res.checks, ...extraChecks];
    const summary = {
      pass: allChecks.filter((c) => c.status === 'pass').length,
      warn: allChecks.filter((c) => c.status === 'warn').length,
      fail: allChecks.filter((c) => c.status === 'fail').length,
    };
    const merged = { ...res, ok: summary.fail === 0, checks: allChecks, summary };
    const lines = [
      `Loop Connect Doctor (${connectDir}):`,
      ...allChecks.flatMap((check) => {
        const badge = `[${String(check.status || 'warn').toUpperCase()}]`;
        return [
          `  ${badge.padEnd(6)} ${check.label}: ${check.detail}`,
          ...(check.fix ? [`         Fix: ${check.fix}`] : []),
        ];
      }),
      '',
      `Summary: ${summary.pass} passed, ${summary.warn} warning(s), ${summary.fail} failed.`,
    ];
    return emit(merged, lines, flags);
  }

  if (sub === 'install-binary') {
    const res = await installLoopNetBinary({
      release: flags.release || 'latest',
      baseUrl: flags.baseUrl || null,
    });
    return emit(
      res,
      [
        `Installed ${res.artifact} (${res.bytes} bytes, SHA-256 verified):`,
        `  Path:   ${res.path}`,
        `  SHA256: ${res.sha256}`,
        'Restart Loop (`loop down && loop up`) to activate direct QUIC / NAT traversal.',
      ],
      flags,
    );
  }

  if (sub === 'down') {
    try {
      await coreSocketRequest(paths.socketPath, 'POST', '/shutdown');
      return emit({ ok: true, stopped: true }, ['Loop Connect stopped.'], flags);
    } catch {
      return emit({ ok: true, stopped: false }, ['Loop Connect is not running.'], flags);
    }
  }

  if (sub === 'invite') {
    const res = await coreSocketRequest(paths.socketPath, 'POST', '/invite', {
      autoAllow: flags.autoAllow,
      ttlMs: Math.round((Number.isFinite(flags.ttlHours) ? flags.ttlHours : 24) * 3600 * 1000),
      maxUses: flags.maxUses || 1,
      remoteInvite: true, publicUrl: flags.publicUrl, insecure: flags.insecure,
    });
    const ticketJoinCmd = res.ticket ? `loop join ${res.ticket}` : null;
    const address = res.httpJoinUrl ? new URL(res.httpJoinUrl) : null;
    const httpJoinCmd = address
      ? `loop join ${address.origin} --code ${res.code}${address.protocol === 'http:' ? ' --insecure' : ''}`
      : null;
    const joinCommand = ticketJoinCmd || httpJoinCmd;
    const installAndJoinCommand = res.ticket
      ? `curl -fsSL https://raw.githubusercontent.com/mattsegura/loop/main/install.sh | sh -s -- join ${res.ticket}`
      : null;
    return emit(
      { ...res, joinCommand, httpJoinCommand: httpJoinCmd, ...(ticketJoinCmd ? { ticketJoinCommand: ticketJoinCmd, installAndJoinCommand } : {}) },
      [
        'Run this on the computer you want to connect:',
        `  ${joinCommand}`,
        ...(installAndJoinCommand
          ? ['One-line install + connect on a fresh Mac or Linux machine:', `  ${installAndJoinCommand}`]
          : ['Tip: run `loop install-binary && loop down && loop up` for direct cross-NAT P2P tickets (`loop1_...`).']),
        ...(ticketJoinCmd && httpJoinCmd ? [`  Alternative: ${httpJoinCmd}`] : []),
        ...(res.autoAllow ? [] : ['After joining, run `loop allow <deviceId>` on this host (or create the invite with `--auto-allow`).']),
      ],
      flags,
    );
  }

  if (sub === 'expose') {
    const spec = await resolveExposeSpec({
      target: rest[0] || '',
      command: flags.passthrough,
      as: flags.cmd ? 'cmd' : flags.as,
      name: flags.name,
      description: flags.description,
      remoteAccess: flags.remote,
      cwd: flags.cwd,
    });
    // Ensure a local-only daemon is running (zero TCP ports opened) if stopped.
    const alive = await coreSocketRequest(paths.socketPath, 'GET', '/status', null, { timeoutMs: 800 }).catch(() => null);
    if (!alive) {
      await spawnConnectDaemon(connectDir, ['--local-only', '--name', os.hostname()]);
    }
    const res = await coreSocketRequest(paths.socketPath, 'POST', '/addons/install', {
      source: spec.source,
      config: spec.config,
      ...(spec.remoteAccess ? { remoteAccess: spec.remoteAccess } : {}),
    });
    const agentName = spec.source === 'a2a' ? spec.config.agents?.[0]?.name : null;
    const sendCapability = agentName && `a2a.${agentName}/send`;
    const exampleCall = sendCapability && res.capabilities.includes(sendCapability)
      ? { target: `local/${sendCapability}`, args: { message: 'Please reply with hello.' } }
      : null;
    return emit(
      { ok: true, detectedAs: spec.detectedAs, summary: spec.summary, ...res, ...(exampleCall ? { exampleCall } : {}) },
      [
        `Exposed via "${res.addon.id}" (${spec.detectedAs}):`,
        `  ${spec.summary}`,
        `  Capabilities: ${res.capabilities.join(', ') || '(none)'}`,
        'Live immediately via `loop map` and across paired machines.',
        ...(exampleCall ? [`To check the agent from this computer, try loop_call(${JSON.stringify(exampleCall)}).`] : []),
      ],
      flags,
    );
  }

  if (sub === 'unexpose') {
    const targetName = rest[0];
    if (!targetName) throw new Error('Usage: loop unexpose <name>');
    const res = await coreSocketRequest(paths.socketPath, 'POST', '/unexpose', { name: targetName });
    return emit(
      res,
      [
        res.addonRemoved
          ? `Unexposed "${targetName}" and removed empty add-on "${res.addonId}".`
          : `Unexposed "${targetName}" from "${res.addonId}" (${res.remaining} remaining; capabilities: ${res.capabilities.join(', ') || '(none)'}).`,
      ],
      flags,
    );
  }

  if (sub === 'use') {
    const cwd = flags.cwd ? path.resolve(flags.cwd) : process.cwd();
    const hasEdits = rest.length > 0 || flags.denyPatterns.length > 0 || flags.pinTargets.length > 0 || flags.clear;

    if (!hasEdits) {
      const scope = await resolveFolderScope({ cwd, connectDir });
      if (!scope) {
        return emit(
          { ok: true, cwd, scope: null },
          [
            `No folder scope active for ${cwd} (full global access).`,
            'Scope this folder with: loop use <pattern...> [--pin <target>] [--lock]',
          ],
          flags,
        );
      }
      return emit(
        { ok: true, cwd, scope },
        [
          `Active folder scope for ${cwd} (${scope.source}):`,
          `  File:  ${scope.files.join(', ')}`,
          `  Allow: ${(scope.allow || []).join(', ') || '*'}`,
          ...(scope.deny?.length ? [`  Deny:  ${scope.deny.join(', ')}`] : []),
          ...(scope.pin?.length ? [`  Pin:   ${scope.pin.join(', ')}`] : []),
        ],
        flags,
      );
    }

    if (flags.lock) {
      const nextObj = flags.clear
        ? null
        : {
          ...(rest.length > 0 ? { allow: rest } : {}),
          ...(flags.denyPatterns.length > 0 ? { deny: flags.denyPatterns } : {}),
          ...(flags.pinTargets.length > 0 ? { pin: flags.pinTargets } : {}),
        };
      const saved = await writeOperatorScope(connectDir, cwd, nextObj);
      return emit(
        { ok: true, locked: true, ...saved },
        [
          flags.clear
            ? `Cleared operator-locked scope for ${saved.dir} (${saved.file}).`
            : `Locked operator scope for ${saved.dir} in ${saved.file} (cannot be widened by repo .loop.json).`,
        ],
        flags,
      );
    }

    const updated = await updateProjectScopeFile(cwd, {
      allow: rest.length > 0 ? rest : null,
      deny: flags.denyPatterns.length > 0 ? flags.denyPatterns : null,
      pin: flags.pinTargets.length > 0 ? flags.pinTargets : null,
      replace: flags.replace,
      clear: flags.clear,
    });
    return emit(
      { ok: true, locked: false, ...updated },
      [
        updated.cleared
          ? `Removed ${updated.file} (folder now has full global access unless locked in scopes.json).`
          : `Updated ${updated.file}:\n${JSON.stringify(updated.scope, null, 2)}`,
      ],
      flags,
    );
  }

  if (sub === 'import') {
    const found = await discoverLocalImports();
    const allItems = [...found.mcp];
    const requested = rest.map((s) => String(s).trim().toLowerCase()).filter(Boolean);

    if (!flags.all && requested.length === 0) {
      const preview = {
        ok: true,
        applied: false,
        mcp: found.mcp.map(({ spec, ...meta }) => meta),
      };
      const lines = allItems.length
        ? [
          `Found ${found.mcp.length} MCP server(s) already configured on this computer:`,
          ...found.mcp.map(
            (m) => `  [mcp] ${m.id.padEnd(18)} (${m.transport}, from ${m.sources.join(', ')}) ${m.preview}${m.envKeys.length ? ` [env: ${m.envKeys.join(',')}]` : ''}`,
          ),
          '',
          'Import everything: loop import --all',
          'Import selected:   loop import <name...>',
          '(Detected tokens/keys in env or headers are automatically migrated into encrypted Vault.)',
        ]
        : ['No existing MCP servers detected in local agent configs.'];
      return emit(preview, lines, flags);
    }

    const selected = flags.all
      ? allItems
      : allItems.filter((item) => requested.includes(item.id.toLowerCase()));
    if (selected.length === 0) {
      throw new Error(
        `No matching items found for: ${requested.join(', ')}. Run \`loop import\` to see available names.`,
      );
    }

    const alive = await coreSocketRequest(paths.socketPath, 'GET', '/status', null, { timeoutMs: 800 }).catch(() => null);
    if (!alive) {
      await spawnConnectDaemon(connectDir, ['--local-only', '--name', os.hostname()]);
    }

    const rawMcpServers = selected.filter((i) => i.kind === 'mcp').map((i) => i.spec);
    const imported = [];
    const migratedVaultKeys = [];

    if (rawMcpServers.length > 0) {
      const sanitizedServers = [];
      for (const srv of rawMcpServers) {
        const { sanitizedSpec, vaultEntries } = extractSecretsForVault(srv, srv.name);
        for (const v of vaultEntries) {
          await coreSocketRequest(paths.socketPath, 'POST', '/vault', {
            key: v.key,
            value: v.value,
            description: v.description,
          });
          migratedVaultKeys.push(v.key);
        }
        sanitizedServers.push(sanitizedSpec);
      }
      const res = await coreSocketRequest(paths.socketPath, 'POST', '/addons/install', {
        source: 'mcp',
        config: { servers: sanitizedServers },
        ...(flags.remote ? { remoteAccess: flags.remote } : {}),
      });
      imported.push({ addonId: 'mcp', items: sanitizedServers.map((s) => s.name), capabilities: res.capabilities });
    }

    return emit(
      { ok: true, applied: true, imported, migratedVaultKeys },
      [
        `Imported ${selected.length} MCP server(s) into Loop:`,
        ...imported.map((g) => `  - ${g.addonId}: ${g.items.join(', ')} (${g.capabilities.length} capability/capabilities)`),
        ...(migratedVaultKeys.length
          ? [`Migrated ${migratedVaultKeys.length} secret(s) into encrypted Vault (${migratedVaultKeys.join(', ')}) — zero plaintext keys in addons.json.`]
          : []),
        'Live immediately via `loop map` and your linked agents.',
      ],
      flags,
    );
  }

  if (sub === 'pin') {
    const target = rest[0];
    if (!target) throw new Error('Usage: loop pin <target> [--name <toolName>]');
    const res = await coreSocketRequest(paths.socketPath, 'POST', '/pins', {
      target,
      ...(flags.name ? { toolName: flags.name } : {}),
    });
    return emit(
      res,
      [
        `Pinned "${res.pin.target}"${res.pin.toolName ? ` as MCP tool "${res.pin.toolName}"` : ''}.`,
        'New MCP sessions will expose it directly alongside loop_map and loop_call (prompt-cache stable).',
      ],
      flags,
    );
  }

  if (sub === 'unpin') {
    const target = rest[0];
    if (!target) throw new Error('Usage: loop unpin <target>');
    const res = await coreSocketRequest(paths.socketPath, 'DELETE', `/pins/${encodeURIComponent(target)}`);
    return emit(
      res,
      [res.removed ? `Unpinned "${target}".` : `Pin "${target}" was not found.`],
      flags,
    );
  }

  if (sub === 'pins') {
    const qs = new URLSearchParams();
    if (!flags.noScope) qs.set('cwd', flags.cwd ? path.resolve(flags.cwd) : process.cwd());
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    const res = await coreSocketRequest(paths.socketPath, 'GET', `/pins${suffix}`);
    return emit(
      res,
      res.pins.length
        ? res.pins.map((p) => `  ${p.target.padEnd(36)} ${p.toolName ? `tool=${p.toolName}` : ''}`)
        : ['No capabilities pinned (MCP exposes only loop_map + loop_call). Pin one with: loop pin <target>'],
      flags,
    );
  }

  if (sub === 'peers') {
    const res = await coreSocketRequest(paths.socketPath, 'GET', '/peers');
    return emit(
      res,
      res.peers.length
        ? res.peers.map((p) => {
          const caps = Array.isArray(p.allowedCapabilities) && p.allowedCapabilities.length
            ? `  only=${p.allowedCapabilities.join(',')}`
            : '';
          const acl = Array.isArray(p.acl) ? `  peers=${p.acl.join(',') || 'none'}` : '';
          return `  ${p.deviceId}  ${p.name.padEnd(20)}  ${p.status.padEnd(8)}  ${p.online ? 'online ' : 'offline'}  services=${p.services.map((s) => s.id).join(',') || '-'}${caps}${acl}`;
        })
        : ['No peers enrolled yet. Create a join code with: loop invite'],
      flags,
    );
  }

  if (sub === 'allow' || sub === 'revoke') {
    const deviceId = rest[0];
    if (!deviceId) throw new Error(`Usage: loop ${sub} <deviceId>${sub === 'allow' ? ' [--only pat1,pat2] [--peers id1,id2]' : ''}`);
    const body = sub === 'allow'
      ? {
        ...(flags.only !== null ? { only: flags.only } : {}),
        ...(flags.peersFilter !== null ? { peers: flags.peersFilter } : {}),
      }
      : {};
    const res = await coreSocketRequest(paths.socketPath, 'POST', `/peers/${encodeURIComponent(deviceId)}/${sub}`, body);
    const scopeNote = Array.isArray(res.peer?.allowedCapabilities) && res.peer.allowedCapabilities.length
      ? ` (only: ${res.peer.allowedCapabilities.join(', ')})`
      : '';
    return emit(
      res,
      [`Peer ${res.peer.deviceId} (${res.peer.name}) is now ${res.peer.status}${scopeNote}.`],
      flags,
    );
  }

  if (sub === 'addons') {
    const res = await coreSocketRequest(paths.socketPath, 'GET', '/addons');
    return emit(
      res,
      [
        'Installed add-ons:',
        ...(res.addons.length
          ? res.addons.map((a) => `  ${a.id.padEnd(12)} ${a.remoteAccess.padEnd(13)} ${a.isolated ? 'isolated  ' : 'built-in  '} capabilities=${a.capabilities.length}`)
          : ['  (none)']),
        '',
        'Available built-in add-ons:',
        ...res.availableBuiltins.map(
          (b) => `  ${b.id.padEnd(12)} ${b.installed ? '[installed] ' : '            '}${b.description}`,
        ),
      ],
      flags,
    );
  }

  if (sub === 'install') {
    const source = rest[0];
    if (!source) {
      throw new Error('Usage: loop install <mcp|a2a|cmd> [--config \'{...}\']');
    }
    const config = parseJsonFlag(flags.config, '--config');
    const res = await coreSocketRequest(paths.socketPath, 'POST', '/addons/install', {
      source,
      ...(config ? { config } : {}),
      ...(flags.remote ? { remoteAccess: flags.remote } : {}),
    });
    return emit(
      res,
      [
        `Enabled adapter "${res.addon.id}" (${res.addon.remoteAccess}).`,
        `  Services:     ${res.services.join(', ') || '(none)'}`,
        `  Capabilities: ${res.capabilities.join(', ') || '(none)'}`,
        'Live immediately across all paired machines — no agent restart needed.',
      ],
      flags,
    );
  }

  if (sub === 'reload') {
    const addonId = rest[0];
    if (!addonId) throw new Error('Usage: loop reload <adapterId> [--config \'{...}\']');
    const config = parseJsonFlag(flags.config, '--config');
    const res = await coreSocketRequest(paths.socketPath, 'POST', `/addons/${encodeURIComponent(addonId)}/reload`, {
      ...(config ? { config } : {}),
      ...(flags.remote ? { remoteAccess: flags.remote } : {}),
    });
    return emit(res, [`Hot-reloaded adapter "${res.addon.id}".`], flags);
  }

  if (sub === 'remove') {
    const addonId = rest[0];
    if (!addonId) throw new Error('Usage: loop remove <adapterId>');
    const res = await coreSocketRequest(paths.socketPath, 'DELETE', `/addons/${encodeURIComponent(addonId)}`);
    return emit(res, [`Removed adapter "${addonId}" and withdrew its services from all peers.`], flags);
  }

  if (sub === 'map') {
    const qs = new URLSearchParams();
    const q = rest.join(' ').trim();
    if (q) qs.set('q', q);
    if (flags.device) qs.set('device', flags.device);
    if (flags.verbose) qs.set('verbose', '1');
    if (!flags.noScope) qs.set('cwd', flags.cwd ? path.resolve(flags.cwd) : process.cwd());
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    const res = await coreSocketRequest(paths.socketPath, 'GET', `/map${suffix}`);
    return emit(res, [res.text], flags);
  }

  if (sub === 'discover') {
    const q = encodeURIComponent(rest.join(' '));
    const res = await coreSocketRequest(paths.socketPath, 'GET', `/discover?q=${q}`);
    return emit(
      res,
      res.items.length
        ? res.items.map(
          (i) => `  ${i.capabilityId.padEnd(28)} [${i.location}:${i.deviceName}] (${i.remoteAccess}) ${i.summary}`,
        )
        : ['No capabilities matched. Share a tool or agent with: loop expose <url-or-command>'],
      flags,
    );
  }

  if (sub === 'call') {
    if (flags.callId) {
      const wait = Number.isFinite(flags.waitMs) ? flags.waitMs : (flags.approval ? 30_000 : 0);
      const res = await coreSocketRequest(
        paths.socketPath,
        flags.approval ? 'POST' : 'GET',
        `/calls/${encodeURIComponent(flags.callId)}?waitMs=${wait}`,
        flags.approval ? { approvalId: flags.approval, waitMs: wait } : null,
        { timeoutMs: Math.max(30_000, wait + 10_000) },
      );
      if (res.status === 'running') {
        return emit(res, ['Running. Check again with ' + connectCommand(['call', '--call-id', res.callId], flags.dir)], flags);
      }
      return emit(res, [JSON.stringify(res.output !== undefined ? res.output : res, null, 2)], flags);
    }
    const target = rest[0];
    if (!target) throw new Error('Usage: loop call <target> [--device <peer>] [--args \'{...}\'] [--approval <id>]');
    const callArgs = parseJsonFlag(flags.args, '--args') || {};
    const wait = Number.isFinite(flags.waitMs) ? flags.waitMs : 30_000;
    const res = await coreSocketRequest(
      paths.socketPath,
      'POST',
      '/call',
      {
        target,
        arguments: callArgs,
        ...(flags.device ? { device: flags.device } : {}),
        ...(flags.approval ? { approvalId: flags.approval } : {}),
        ...(!flags.noScope ? { cwd: flags.cwd ? path.resolve(flags.cwd) : process.cwd() } : {}),
        waitMs: wait,
      },
      { timeoutMs: Math.max(30_000, (wait || 0) + 10_000) },
    );
    if (res.status === 'approval_required' || res.code === 'APPROVAL_REQUIRED') {
      return emit(
        res,
        [
          res.error || 'Owner approval required.',
          res.nextStep || connectCommand(['approve', res.approvalId]),
          'After approval, run on this machine: ' + connectCommand(
            res.callId ? ['call', '--call-id', res.callId, '--approval', res.approvalId]
              : ['call', target, '--args', JSON.stringify(callArgs), '--approval', res.approvalId, ...(flags.device ? ['--device', flags.device] : [])],
            flags.dir,
          ),
        ],
        flags,
      );
    }
    if (res.status === 'running') {
      return emit(
        res,
        [
          `Still running (${res.callId}, ${res.elapsedMs}ms).`,
          '  Wait: ' + connectCommand(['call', '--call-id', res.callId, '--wait', '15000'], flags.dir),
        ],
        flags,
      );
    }
    return emit(res, [JSON.stringify(res.output, null, 2)], flags);
  }

  if (sub === 'vault') {
    const action = rest[0] || 'list';
    if (action === 'list') {
      const res = await coreSocketRequest(paths.socketPath, 'GET', '/vault');
      return emit(
        res,
        res.items.length
          ? res.items.map((i) => `  ${i.key.padEnd(24)} ${i.description || ''}`)
          : ['Vault is empty. Add a key with: loop vault set <KEY>'],
        flags,
      );
    }
    if (action === 'set') {
      const key = rest[1];
      if (!key) throw new Error('Usage: loop vault set <KEY> [--description <text>]');
      const value = await promptSecret(`Enter secret value for ${key}: `);
      if (!value) throw new Error('Secret value cannot be empty.');
      const res = await coreSocketRequest(paths.socketPath, 'POST', '/vault', {
        key,
        value,
        description: flags.description,
      });
      return emit(res, [`Stored encrypted Vault key "${key}" (agents reference it as {{vault:${key}}}).`], flags);
    }
    if (action === 'delete') {
      const key = rest[1];
      if (!key) throw new Error('Usage: loop vault delete <KEY>');
      const res = await coreSocketRequest(paths.socketPath, 'DELETE', `/vault/${encodeURIComponent(key)}`);
      return emit(res, [res.deleted ? `Deleted Vault key "${key}".` : `Vault key "${key}" not found.`], flags);
    }
    throw new Error(`Unknown vault action "${action}". Use: list | set | delete.`);
  }

  if (sub === 'logs' || sub === 'activity') {
    const formatEntry = (e) => {
      const ts = String(e.at || '').slice(11, 19) || '--:--:--';
      const outcome = String(e.outcome || 'ok').toUpperCase().padEnd(7);
      const target = String(e.capabilityId || e.serviceId || e.addonId || '-').padEnd(28);
      const where = e.remote ? `remote:${e.remoteDeviceId || '?'}` : 'local';
      const dur = Number.isFinite(e.durationMs) ? `${e.durationMs}ms` : '';
      const err = e.error ? ` — ${e.error}` : '';
      return `  ${ts}  ${outcome}  ${target}  ${where.padEnd(24)}  ${dur}${err}`;
    };

    const limit = Math.max(1, Math.min(500, Number(flags.limit) || 50));
    const initial = await coreSocketRequest(paths.socketPath, 'GET', `/activity?limit=${limit}`);
    const entries = [...(initial.activity || [])].reverse();

    if (!flags.follow) {
      return emit(
        initial,
        entries.length ? entries.map(formatEntry) : ['No capability calls recorded yet.'],
        flags,
      );
    }

    const seen = new Set();
    for (const e of entries) {
      seen.add(e.id);
      process.stdout.write(`${flags.json ? JSON.stringify(e) : formatEntry(e)}\n`);
    }
    if (!flags.json) process.stderr.write('Watching Loop Connect activity (Ctrl-C to stop)...\n');
    await new Promise((resolve) => {
      let stopped = false;
      const timer = setInterval(async () => {
        if (stopped) return;
        try {
          const next = await coreSocketRequest(paths.socketPath, 'GET', '/activity?limit=50', null, { timeoutMs: 2000 });
          const fresh = [...(next.activity || [])].reverse().filter((e) => !seen.has(e.id));
          for (const e of fresh) {
            seen.add(e.id);
            process.stdout.write(`${flags.json ? JSON.stringify(e) : formatEntry(e)}\n`);
          }
        } catch {
          // Daemon temporarily unreachable; keep polling
        }
      }, 600);
      const stop = () => {
        if (stopped) return;
        stopped = true;
        clearInterval(timer);
        resolve();
      };
      process.once('SIGINT', stop);
      process.once('SIGTERM', stop);
    });
    return { ok: true };
  }

  if (sub === 'approvals') {
    const action = rest[0] || '';
    if (action === 'rules') {
      const subAct = rest[1] || 'list';
      if (subAct === 'remove' || subAct === 'delete') {
        const ruleId = rest[2];
        if (!ruleId) throw new Error('Usage: loop approvals rules remove <ruleId>');
        const res = await coreSocketRequest(paths.socketPath, 'DELETE', `/approvals/rules/${encodeURIComponent(ruleId)}`);
        return emit(res, [res.removed ? `Removed approval rule ${ruleId}.` : `Rule "${ruleId}" not found.`], flags);
      }
      const res = await coreSocketRequest(paths.socketPath, 'GET', '/approvals/rules');
      return emit(
        res,
        res.rules.length
          ? res.rules.map((r) => `  ${r.id}  peer=${r.deviceId}  allow=${r.capabilityPattern}  ${r.expiresAt ? `until ${r.expiresAt}` : 'always'}`)
          : ['No remembered approval rules.'],
        flags,
      );
    }

    if (flags.watch) {
      process.stderr.write('Watching for incoming Loop Connect approval requests (Ctrl-C to stop)...\n');
      const handled = new Set();
      let stopping = false;
      const onStop = () => { stopping = true; };
      process.once('SIGINT', onStop);
      process.once('SIGTERM', onStop);

      while (!stopping) {
        try {
          const res = await coreSocketRequest(paths.socketPath, 'GET', '/approvals', null, { timeoutMs: 2000 });
          const nextPending = (res.approvals || []).find((a) => !handled.has(a.id));
          if (nextPending) {
            handled.add(nextPending.id);
            process.stderr.write(
              `\nApproval requested (${nextPending.id}):\n`
              + `  Target: ${nextPending.target || nextPending.title || ''}\n`
              + `  Reason: ${nextPending.reason || ''}\n`,
            );
            const answer = (await promptSecret('Decision [a=once / s=session 1h / A=always / d=deny / skip]: ')).trim();
            if (answer === 'a' || answer === 'y') {
              await coreSocketRequest(paths.socketPath, 'POST', `/approvals/${encodeURIComponent(nextPending.id)}/approve`, { remember: 'once' });
              process.stderr.write(`Approved ${nextPending.id} (once).\n`);
            } else if (answer === 's') {
              const r = await coreSocketRequest(paths.socketPath, 'POST', `/approvals/${encodeURIComponent(nextPending.id)}/approve`, { remember: 'session' });
              process.stderr.write(`Approved ${nextPending.id} + allowed for 1 hour (${r.rule?.id || 'session'}).\n`);
            } else if (answer === 'A') {
              const r = await coreSocketRequest(paths.socketPath, 'POST', `/approvals/${encodeURIComponent(nextPending.id)}/approve`, { remember: 'always' });
              process.stderr.write(`Approved ${nextPending.id} + remembered always (${r.rule?.id || 'always'}).\n`);
            } else if (answer === 'd' || answer === 'n') {
              await coreSocketRequest(paths.socketPath, 'POST', `/approvals/${encodeURIComponent(nextPending.id)}/deny`, {});
              process.stderr.write(`Denied ${nextPending.id}.\n`);
            } else {
              handled.delete(nextPending.id);
            }
            continue;
          }
        } catch {
          // Wait and retry
        }
        await new Promise((r) => setTimeout(r, 500));
      }
      return { ok: true };
    }

    const res = await coreSocketRequest(paths.socketPath, 'GET', '/approvals');
    const lines = [
      ...(res.approvals.length
        ? res.approvals.map((a) => `  ${a.id}  ${a.target || a.title || ''}  — ${a.reason || ''}`)
        : ['No pending approvals.']),
      ...(Array.isArray(res.rules) && res.rules.length
        ? [
          '',
          'Remembered approval rules:',
          ...res.rules.map((r) => `  ${r.id}  peer=${r.deviceId}  allow=${r.capabilityPattern}  ${r.expiresAt ? `until ${r.expiresAt}` : 'always'}`),
        ]
        : []),
    ];
    return emit(res, lines, flags);
  }

  if (sub === 'approve' || sub === 'deny') {
    const id = rest[0];
    if (!id) throw new Error(`Usage: loop ${sub} <approvalId>${sub === 'approve' ? ' [--session | --always]' : ''}`);
    const remember = sub === 'approve'
      ? (flags.always ? 'always' : flags.session ? 'session' : 'once')
      : undefined;
    const res = await coreSocketRequest(
      paths.socketPath,
      'POST',
      `/approvals/${encodeURIComponent(id)}/${sub}`,
      remember ? { remember } : {},
    );
    const ruleNote = res.rule
      ? ` (remembered ${res.rule.expiresAt ? 'for 1 hour' : 'always'} as ${res.rule.id})`
      : '';
    return emit(res, [`Approval ${id}: ${res.approval.status}${ruleNote}.`], flags);
  }

  throw new Error(`Unknown command "${sub}". Run "loop help" for usage.`);
}

if (isMainModule(import.meta.url)) {
  runLoopConnectCli(process.argv.slice(2))
    .then((result) => {
      if (result?.ok === false && !process.exitCode) process.exitCode = 1;
    })
    .catch((err) => {
      process.stderr.write(`Error: ${err.message}\n`);
      process.exit(1);
    });
}
