// A load scenario for Loop (arch-v2 step 1.9): many agents, each with its own token, call one tool of
// one upstream service at the same time, through one Loop. The upstream service counts its calls and
// the most calls it had in flight at once. Used by test/load-agents-calls.test.mjs and by
// scripts/bench-agents-calls.mjs (larger numbers). Everything runs on loopback in a temporary folder.
import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { DatabaseSync } from 'node:sqlite';
import { startServer } from '../../server.mjs';

const UPSTREAM_TOKEN = 'load-upstream-token-31337';

/** A streamable HTTP MCP service with one read-only tool, slow_echo, that waits `delayMs`. */
export async function startSlowMcpServer({ delayMs = 10, extraTools = [] } = {}) {
  const stats = { calls: 0, inFlight: 0, maxInFlight: 0, unauthorized: 0 };
  const server = http.createServer(async (req, res) => {
    const send = (status, body) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(body === undefined ? '' : JSON.stringify(body));
    };
    if (new URL(req.url, 'http://127.0.0.1').pathname !== '/mcp') return send(404, { error: 'Not found' });
    if (req.method === 'DELETE') return send(200);
    if (req.method !== 'POST') return send(405, { error: 'Method not allowed' });
    if (req.headers.authorization !== `Bearer ${UPSTREAM_TOKEN}`) {
      stats.unauthorized += 1;
      return send(401, { error: 'Unauthorized' });
    }
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (body.id === undefined || body.id === null) {
      res.writeHead(202);
      res.end();
      return;
    }
    const reply = (result) => send(200, { jsonrpc: '2.0', id: body.id, result });
    switch (body.method) {
      case 'initialize':
        return reply({ protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'load-mcp', version: '1.0.0' } });
      case 'ping':
        return reply({});
      case 'tools/list':
        return reply({
          tools: [{
            name: 'slow_echo',
            description: 'Echo a message after a short wait',
            annotations: { readOnlyHint: true },
            inputSchema: { type: 'object', properties: { message: { type: 'string' } }, required: ['message'] },
          }, ...extraTools],
        });
      case 'resources/list':
        return reply({ resources: [] });
      case 'resources/templates/list':
        return reply({ resourceTemplates: [] });
      case 'prompts/list':
        return reply({ prompts: [] });
      case 'tools/call': {
        stats.calls += 1;
        stats.inFlight += 1;
        stats.maxInFlight = Math.max(stats.maxInFlight, stats.inFlight);
        await new Promise((resolve) => setTimeout(resolve, delayMs));
        stats.inFlight -= 1;
        return reply({ content: [{ type: 'text', text: `echo:${body.params?.arguments?.message ?? ''}` }] });
      }
      default:
        return send(200, { jsonrpc: '2.0', id: body.id, error: { code: -32601, message: `Unknown method ${body.method}` } });
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    url: `http://127.0.0.1:${server.address().port}/mcp`,
    token: UPSTREAM_TOKEN,
    stats,
    close: () => new Promise((resolve) => {
      server.closeAllConnections?.();
      server.close(resolve);
    }),
  };
}

/**
 * Starts Loop (local mode) in a temporary folder, adds the slow service as a Connection, makes
 * `agents` agents, and sends `calls` calls of loop__run, at most `concurrency` at the same time, each
 * from agent (i % agents). Returns counts, failures and times; removes the folder at the end.
 */
export async function runLoadScenario({ agents = 100, calls = 1000, concurrency = 64, delayMs = 10 } = {}) {
  const tempDir = await mkdtemp(path.join(os.tmpdir(), 'loop-load-'));
  const dataDir = path.join(tempDir, 'data');
  const upstream = await startSlowMcpServer({ delayMs });
  let loop = null;
  try {
    loop = await startServer({ authMode: 'local-test', port: 0, dataDir });
    const base = `http://127.0.0.1:${loop.port}`;
    const setup = await fetch(`${base}/api/auth/setup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'load-owner-password' }),
    });
    if (setup.status !== 200) throw new Error(`Owner setup failed: HTTP ${setup.status}`);
    const cookie = setup.headers.get('set-cookie').split(';')[0];
    const post = async (route, body) => {
      const res = await fetch(base + route, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: cookie },
        body: JSON.stringify(body),
      });
      return { status: res.status, json: await res.json() };
    };

    const conn = await post('/api/mcps', { name: 'Load', transport: 'http', url: upstream.url, token: upstream.token });
    if (conn.status !== 201) throw new Error(`Adding the Connection failed: HTTP ${conn.status}`);
    const tool = `${conn.json.mcp.id}__slow_echo`;
    const setupStarted = performance.now();
    const tokens = [];
    for (let i = 0; i < agents; i += 1) {
      const made = await post('/api/agents', { name: `Load bot ${i}`, kind: 'other', profile: 'all', canManage: false });
      if (made.status !== 201) throw new Error(`Making agent ${i} failed: HTTP ${made.status}`);
      tokens.push(made.json.token);
    }
    const setupMs = Math.round(performance.now() - setupStarted);

    const callOnce = async (i) => {
      const res = await fetch(`${base}/mcp?mode=progressive`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokens[i % tokens.length]}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: i,
          method: 'tools/call',
          params: { name: 'loop__run', arguments: { tool, arguments: { message: `m${i}` } } },
        }),
      });
      const json = await res.json().catch(() => null);
      const text = json?.result?.content?.[0]?.text;
      return { ok: res.status === 200 && text === `echo:m${i}`, status: res.status, text: String(text ?? '').slice(0, 200) };
    };

    const times = [];
    const failures = [];
    let next = 0;
    const started = performance.now();
    await Promise.all(Array.from({ length: Math.min(concurrency, calls) }, async () => {
      while (next < calls) {
        const i = next;
        next += 1;
        const t0 = performance.now();
        const result = await callOnce(i);
        times.push(performance.now() - t0);
        if (!result.ok) failures.push({ i, status: result.status, text: result.text });
      }
    }));
    const elapsedMs = performance.now() - started;

    await loop.close();
    loop = null;
    const db = new DatabaseSync(path.join(dataDir, 'workspace.db'));
    let recorded;
    let recordedAgents;
    try {
      const row = db.prepare(
        "SELECT COUNT(*) AS n, COUNT(DISTINCT agent_id) AS agents FROM activity_log WHERE method = 'tools/call' AND target LIKE '%slow_echo%' AND ok = 1",
      ).get();
      recorded = Number(row.n);
      recordedAgents = Number(row.agents);
    } finally {
      db.close();
    }

    times.sort((a, b) => a - b);
    const pct = (p) => Math.round(times[Math.min(times.length - 1, Math.max(0, Math.ceil(p * times.length) - 1))]);
    return {
      agents,
      calls,
      concurrency,
      delayMs,
      failures,
      upstream: { ...upstream.stats },
      recorded,
      recordedAgents,
      setupMs,
      elapsedMs: Math.round(elapsedMs),
      callsPerSecond: Math.round((calls * 1000) / elapsedMs),
      p50Ms: pct(0.5),
      p95Ms: pct(0.95),
      p99Ms: pct(0.99),
    };
  } finally {
    if (loop) await loop.close().catch(() => {});
    await upstream.close();
    await rm(tempDir, { recursive: true, force: true });
  }
}
