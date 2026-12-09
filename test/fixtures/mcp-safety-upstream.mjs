// A small HTTP MCP upstream for the Tier 4 tests (tool pins, result spill, scope step-up). The test
// changes `state` between calls: the tool list, what a call returns, or one refusal to send.
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { mkdtemp, rm } from 'node:fs/promises';

import { ConnectionPool } from '../../lib/mcp-client.mjs';
import { LoopStore } from '../../lib/store.mjs';
import { Vault } from '../../lib/vault.mjs';

export const tool = (name, description = `${name}.`, extra = {}) => ({
  name,
  description,
  inputSchema: { type: 'object', properties: {} },
  ...extra,
});

export async function startSafetyUpstream(t, initial = {}) {
  const state = {
    tools: [tool('place_order')],
    // (name, args) => a tool result. Default: a short text.
    onCall: null,
    // { status, headers, body } sent for the next tools/call, without running it. Cleared after use.
    refuseNext: null,
    // The same, for every tools/call until the test clears it.
    refuseAll: null,
    runs: [], // { name, args } of each call that ran
    callPosts: 0, // tools/call requests received, including refused ones
    lists: 0,
    ...initial,
  };
  const server = http.createServer(async (req, res) => {
    if (req.method !== 'POST') {
      res.writeHead(405);
      return res.end();
    }
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const msg = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const send = (result) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }));
    };
    if (msg.method === 'initialize') {
      return send({ protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'safety-upstream', version: '1.0.0' } });
    }
    if (msg.method === 'notifications/initialized') {
      res.writeHead(202);
      return res.end();
    }
    if (msg.method === 'tools/list') {
      state.lists += 1;
      return send({ tools: state.tools });
    }
    if (msg.method === 'tools/call') {
      state.callPosts += 1;
      const refusal = state.refuseNext || state.refuseAll;
      if (refusal) {
        state.refuseNext = null;
        res.writeHead(refusal.status, refusal.headers || {});
        return res.end(refusal.body || '');
      }
      state.runs.push({ name: msg.params.name, args: msg.params.arguments });
      const result = typeof state.onCall === 'function'
        ? await state.onCall(msg.params.name, msg.params.arguments)
        : { content: [{ type: 'text', text: `ran ${msg.params.name} #${state.runs.length}` }] };
      return send(result);
    }
    return send({});
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => {
    server.closeAllConnections?.();
    server.close(resolve);
  }));
  return { state, url: `http://127.0.0.1:${server.address().port}/mcp` };
}

export async function tempDir(t, prefix = 'loop-safety-') {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(() => rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }));
  return dir;
}

export async function storeAndPool(t, { vault = false, prefix } = {}) {
  const dir = await tempDir(t, prefix);
  const store = new LoopStore(dir);
  const theVault = vault ? new Vault(dir) : null;
  const pool = new ConnectionPool(store, theVault);
  t.after(() => pool.closeAll());
  return { dir, store, pool, vault: theVault };
}

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export async function until(check, timeoutMs = 4000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await check();
    if (value || Date.now() > deadline) return value;
    await sleep(20);
  }
}

/** The text of a tool result (`{ result }` of a JSON-RPC answer, or the result itself). */
export const textOf = (answer) => (answer?.result ?? answer)?.content?.find((item) => item?.type === 'text')?.text ?? '';
