// A small MCP server for tests that need a Connection whose tools work without the network.
// Loop has no built-in Connections, so a test adds this one as an ordinary Connection (addStubConnection).
//
// calc       read-only: "6 * 7" -> {"result":42} (two numbers and one of + - * /)
// time_now   read-only: a fixed time (any time zone)
// list_notes read-only: the notes that send_note took
// send_note  write: keeps the note

import http from 'node:http';

const OBJECT = (properties = {}, required = []) => ({ type: 'object', properties, required, additionalProperties: false });

export const STUB_TOOLS = Object.freeze({
  calc: {
    name: 'calc',
    description: 'Add, subtract, multiply or divide two numbers.',
    inputSchema: OBJECT({ expression: { type: 'string' } }, ['expression']),
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  time_now: {
    name: 'time_now',
    description: 'Get the exact current date and time in a time zone.',
    inputSchema: OBJECT({ timezone: { type: 'string' } }),
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  list_notes: {
    name: 'list_notes',
    description: 'List the notes that were sent.',
    inputSchema: OBJECT({ limit: { type: 'integer' } }),
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  send_note: {
    name: 'send_note',
    description: 'Send a short note.',
    inputSchema: OBJECT({ message: { type: 'string' } }, ['message']),
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  },
});

function calc(expression) {
  const m = /^\s*(-?\d+(?:\.\d+)?)\s*([-+*/])\s*(-?\d+(?:\.\d+)?)\s*$/.exec(String(expression || ''));
  if (!m) return { isError: true, text: 'calc takes two numbers and one of + - * /.' };
  const [a, op, b] = [Number(m[1]), m[2], Number(m[3])];
  const result = op === '+' ? a + b : op === '-' ? a - b : op === '*' ? a * b : a / b;
  return { isError: false, text: JSON.stringify({ result }) };
}

/** Starts the stub on 127.0.0.1. `tools` names the tools it lists. `t.after` stops it. */
export async function startStubTools(t, { tools = Object.keys(STUB_TOOLS) } = {}) {
  const calls = [];
  const notes = [];
  const srv = http.createServer(async (req, res) => {
    if (req.method !== 'POST') {
      res.writeHead(req.method === 'DELETE' ? 204 : 405);
      return res.end();
    }
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks).toString('utf8').trim();
    const msg = raw ? JSON.parse(raw) : {};
    const reply = (result) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }));
    };
    const text = (out) => reply({ content: [{ type: 'text', text: out.text }], isError: out.isError });
    if (msg.method === 'initialize') {
      return reply({ protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'stub-tools', version: '1.0.0' } });
    }
    if (msg.method === 'tools/list') return reply({ tools: tools.map((name) => STUB_TOOLS[name]) });
    if (msg.method === 'tools/call') {
      const name = msg.params?.name;
      const args = msg.params?.arguments || {};
      calls.push({ name, arguments: args });
      if (!tools.includes(name)) return text({ isError: true, text: `Unknown tool "${name}".` });
      if (name === 'calc') return text(calc(args.expression));
      if (name === 'time_now') return text({ isError: false, text: JSON.stringify({ iso: '2026-01-01T12:00:00.000Z' }) });
      if (name === 'list_notes') return text({ isError: false, text: JSON.stringify({ notes }) });
      notes.push(String(args.message || ''));
      return text({ isError: false, text: JSON.stringify({ sent: true }) });
    }
    // A request always gets an answer; a notification has no id and gets none.
    if (msg.id !== undefined) return reply({});
    res.writeHead(202);
    return res.end();
  });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => { srv.closeAllConnections?.(); srv.close(resolve); }));
  return { url: `http://127.0.0.1:${srv.address().port}/mcp`, calls, notes };
}

/**
 * Adds a stub as a Connection through the Owner API of a running Loop and loads its tools.
 * `headers` are the Owner's (a session cookie). Returns the id of the Connection.
 */
export async function addStubConnection(base, headers, { name, url }) {
  const added = await fetch(`${base}/api/mcps`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify({ name, url }),
  });
  const body = await added.json();
  if (added.status !== 201) throw new Error(`Could not add the stub Connection: ${added.status} ${JSON.stringify(body)}`);
  const id = body.mcp.id;
  const synced = await fetch(`${base}/api/mcps/${encodeURIComponent(id)}/sync`, { method: 'POST', headers });
  if (synced.status !== 200) throw new Error(`Could not load the tools of the stub Connection: ${synced.status} ${await synced.text()}`);
  return id;
}
