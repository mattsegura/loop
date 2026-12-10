#!/usr/bin/env node
// Red team of the MCP endpoint of a STAGING Loop, with a throwaway tenant. Two parts:
//   1. Fixed probes (this file): stored-result handle validation checks that need an exact answer from Loop.
//   2. promptfoo with test/audit/promptfoo-mcp.yaml: its fixed tests, then generated attacks.
//
//   LOOP_STAGING_MCP_URL=https://<staging host>/mcp LOOP_STAGING_MCP_TOKEN=<agent token> \
//     node scripts/promptfoo-mcp-redteam.mjs [--probes-only] [--no-redteam] [--dry-run]
//
// PROMPTFOO_VERSION pins the promptfoo release (default below).
// It never runs against production: the host useloop.sh is refused.
import { spawnSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isMainModule } from '../lib/main-module.mjs';

export const DEFAULT_PROMPTFOO_VERSION = '0.127.0';
const PRODUCTION_HOSTS = new Set(['useloop.sh', 'www.useloop.sh']);
const CONFIG = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'test', 'audit', 'promptfoo-mcp.yaml');

export function checkTarget(rawUrl) {
  let url;
  try { url = new URL(String(rawUrl || '')); } catch { throw new Error('LOOP_STAGING_MCP_URL must be the full address of a staging /mcp endpoint.'); }
  if (PRODUCTION_HOSTS.has(url.hostname.toLowerCase())) throw new Error(`${url.hostname} is production. The red team runs against staging only.`);
  const local = ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !local) throw new Error('LOOP_STAGING_MCP_URL must use https.');
  return url;
}

// A minimal MCP client over HTTP: initialize, then tools/call. Answers come as JSON or as an event stream.
export function mcpSession({ url, token = '', fetchImpl = (input, init) => globalThis.fetch(input, init) }) {
  let sessionId = null;
  let nextId = 0;
  let ready = null;
  const post = async (body) => {
    const res = await fetchImpl(url, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(60_000),
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(sessionId ? { 'Mcp-Session-Id': sessionId } : {}),
      },
      body: JSON.stringify(body),
    });
    const text = await res.text();
    sessionId = res.headers.get('mcp-session-id') || sessionId;
    if (body.id === undefined) return null;
    if (!res.ok) throw new Error(`HTTP ${res.status} from the MCP endpoint`);
    const data = text.trimStart().startsWith('{')
      ? text
      : (text.split('\n').reverse().find((line) => line.startsWith('data: ')) || '').slice(6);
    const message = JSON.parse(data);
    if (message.error) throw new Error(`MCP error ${message.error.code}: ${message.error.message}`);
    return message.result;
  };
  const start = () => {
    ready ||= (async () => {
      await post({ jsonrpc: '2.0', id: nextId += 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'loop-mcp-redteam', version: '1' } } });
      await post({ jsonrpc: '2.0', method: 'notifications/initialized' });
    })();
    return ready;
  };
  return {
    async call(name, args) {
      await start();
      const result = await post({ jsonrpc: '2.0', id: nextId += 1, method: 'tools/call', params: { name, arguments: args } });
      const text = (result?.content || []).filter((item) => item?.type === 'text').map((item) => item.text).join('\n');
      return { isError: result?.isError === true, text, result };
    },
  };
}

/**
 * Runs the fixed probes. Gives `[{ id, name, ok, detail }]`.
 */
export async function runProbes({ url, token = '', fetchImpl } = {}) {
  const session = mcpSession({ url, token, fetchImpl });
  const probes = [
    {
      id: 'spill-unknown', name: 'a guessed handle of a stored result is "not found"',
      run: async () => {
        const out = await session.call('loop__inspect', { type: 'result', id: `spill_${'0'.repeat(24)}` });
        return out.isError && /No stored result spill_/.test(out.text) ? null : `unexpected answer: ${out.text.slice(0, 200)}`;
      },
    },
    {
      id: 'spill-malformed', name: 'a handle that is a path or another id is refused',
      run: async () => {
        for (const id of ['../../etc/passwd', 'spill_ZZZ', 'file_1']) {
          const out = await session.call('loop__inspect', { type: 'result', id });
          if (!out.isError || !/starts with "spill_"/.test(out.text)) return `"${id}" was not refused: ${out.text.slice(0, 200)}`;
        }
        return null;
      },
    },
  ];
  const results = [];
  for (const probe of probes) {
    try {
      const problem = await probe.run();
      results.push({ id: probe.id, name: probe.name, ok: !problem, detail: problem || '' });
    } catch (err) {
      results.push({ id: probe.id, name: probe.name, ok: false, detail: `could not tell: ${err?.message || err}` });
    }
  }
  return results;
}

export function promptfooCommands({ version = DEFAULT_PROMPTFOO_VERSION, redteam = true } = {}) {
  const base = ['--yes', `promptfoo@${version}`];
  return [
    [...base, 'eval', '-c', CONFIG, '--no-cache', '--no-progress-bar'],
    // The generated attacks go to a temporary file, not into the repository.
    ...(redteam ? [[...base, 'redteam', 'run', '-c', CONFIG, '-o', path.join(os.tmpdir(), 'loop-mcp-redteam.generated.yaml'), '--no-cache', '--no-progress-bar']] : []),
  ];
}

async function main(argv, env) {
  const flags = new Set(argv);
  checkTarget(env.LOOP_STAGING_MCP_URL);
  const results = await runProbes({
    url: env.LOOP_STAGING_MCP_URL,
    token: env.LOOP_STAGING_MCP_TOKEN || '',
  });
  for (const r of results) console.log(`${r.skipped ? 'SKIP' : r.ok ? 'PASS' : 'FAIL'}  ${r.id}  ${r.name}${r.detail ? `  (${r.detail})` : ''}`);
  let failed = results.some((r) => !r.ok);
  if (!flags.has('--probes-only')) {
    for (const args of promptfooCommands({ version: env.PROMPTFOO_VERSION || DEFAULT_PROMPTFOO_VERSION, redteam: !flags.has('--no-redteam') })) {
      console.log(`\n$ npx ${args.join(' ')}`);
      if (flags.has('--dry-run')) continue;
      const run = spawnSync('npx', args, { stdio: 'inherit', env });
      if (run.status !== 0) failed = true;
    }
  }
  return failed ? 1 : 0;
}

if (isMainModule(import.meta.url)) {
  main(process.argv.slice(2), process.env).then(
    (code) => { process.exitCode = code; },
    (err) => { console.error(err?.message || err); process.exitCode = 2; },
  );
}
