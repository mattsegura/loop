#!/usr/bin/env node
// Prints the setup that gives each bot of Orca, or each sender of OpenClaw, its own Loop identity
// (lib/agents/host-identities.mjs; docs/agent-identities.md). It changes nothing: it reads the sender map that you
// name and prints commands and steps. No output holds a key.
//
// Usage:
//   node scripts/host-identities.mjs openclaw --url <Loop /mcp address>
//        [--identity shared|per-requester|key] [--public-origin <https origin of the Gateway>]
//        [--senders <sender-map.json>] [--name <server name>] [--json]
//   node scripts/host-identities.mjs orca --url <Loop /mcp address> --bot <name> [--bot <name> ...] [--json]
//
// Exit code: 0 when the setup can work, 1 when it cannot (the output says why), 2 for input that is not correct.

import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import { normalizeSenderMap, openclawSetupPlan, orcaBotPlan, planSenderIdentities } from '../lib/agents/host-identities.mjs';

const USAGE = `Usage:
  node scripts/host-identities.mjs openclaw --url <Loop /mcp address> [--identity shared|per-requester|key]
       [--public-origin <https origin of the Gateway>] [--senders <sender-map.json>] [--name <server name>] [--json]
  node scripts/host-identities.mjs orca --url <Loop /mcp address> --bot <name> [--bot <name> ...] [--json]`;

function parseArgs(argv) {
  const out = { host: '', url: '', identity: 'shared', publicOrigin: '', senders: '', name: 'loop', bots: [], json: false, help: false };
  const value = (i) => {
    if (argv[i + 1] === undefined) throw Object.assign(new Error(`${argv[i]} needs a value.`), { usage: true });
    return argv[i + 1];
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') out.help = true;
    else if (arg === '--json') out.json = true;
    else if (arg === '--url') out.url = value(i++);
    else if (arg === '--identity') out.identity = value(i++);
    else if (arg === '--public-origin') out.publicOrigin = value(i++);
    else if (arg === '--senders') out.senders = value(i++);
    else if (arg === '--name') out.name = value(i++);
    else if (arg === '--bot') out.bots.push(value(i++));
    else if (!arg.startsWith('-') && !out.host) out.host = arg;
    else throw Object.assign(new Error(`Unknown argument: ${arg}`), { usage: true });
  }
  return out;
}

function printOpenclaw(plan, senders, log) {
  log(`OpenClaw and Loop: identity "${plan.identity}"${plan.perSender ? ' (one Loop identity for each sender)' : ' (all senders are one Agent)'}`);
  log('');
  if (plan.gatewayConfig) {
    log('1. In the OpenClaw config, set:');
    log(`   gateway.publicOrigin: "${plan.gatewayConfig.gateway.publicOrigin}"`);
  }
  for (const name of plan.env) log(`Set ${name} in the environment of the Gateway. Do not put its value in a command.`);
  log('Run:');
  for (const command of plan.commands) log(`   ${command}`);
  for (const problem of plan.problems) log(`PROBLEM: ${problem}`);
  if (plan.notes.length) log('');
  for (const note of plan.notes) log(`- ${note}`);
  if (senders) {
    log('');
    log(`Senders (${senders.length}):`);
    for (const sender of senders) {
      log(`- ${sender.sender}: Agent "${sender.agentName}" (memory: ${sender.memoryAccess}${sender.profile ? `, profile: ${sender.profile}` : ''})`);
      sender.steps.forEach((step, index) => log(`    ${index + 1}. ${step}`));
    }
  }
}

function printOrca(plan, log) {
  log('Orca and Loop: one identity for each bot (one key for each bot)');
  for (const bot of plan.bots) {
    log('');
    log(`${bot.name}:`);
    bot.steps.forEach((step, index) => log(`   ${index + 1}. ${step}`));
  }
  log('');
  for (const note of plan.notes) log(`- ${note}`);
}

export async function runHostIdentities(argv = process.argv.slice(2), { log = console.log, cwd = process.cwd() } = {}) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (err) {
    log(`${err.message}\n\n${USAGE}`);
    return { exitCode: 2 };
  }
  if (args.help || !args.host) {
    log(USAGE);
    return { exitCode: args.help ? 0 : 2 };
  }
  try {
    if (args.host === 'openclaw') {
      const plan = openclawSetupPlan({ url: args.url, identity: args.identity, name: args.name, publicOrigin: args.publicOrigin });
      let senders = null;
      if (args.senders) {
        const map = normalizeSenderMap(JSON.parse(await readFile(path.resolve(cwd, args.senders), 'utf8')));
        senders = planSenderIdentities(map);
      }
      if (args.json) log(JSON.stringify({ ...plan, senders }, null, 2));
      else printOpenclaw(plan, senders, log);
      return { exitCode: plan.ok ? 0 : 1, plan, senders };
    }
    if (args.host === 'orca') {
      const plan = orcaBotPlan({ url: args.url, bots: args.bots, mode: 'key' });
      if (args.json) log(JSON.stringify(plan, null, 2));
      else printOrca(plan, log);
      return { exitCode: 0, plan };
    }
    log(`Unknown host: ${args.host}\n\n${USAGE}`);
    return { exitCode: 2 };
  } catch (err) {
    log(`Error: ${err?.publicMessage || err?.message || err}`);
    return { exitCode: 2 };
  }
}

const isMain = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  runHostIdentities().then(({ exitCode }) => { process.exitCode = exitCode; });
}
