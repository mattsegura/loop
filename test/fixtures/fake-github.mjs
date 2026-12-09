// Test fixture: a GitHub MCP server for agent feedback (lib/mcp/feedback-github.mjs).

import http from 'node:http';

// A GitHub MCP server on this computer. It keeps the issues that agents open and sends nothing to
// GitHub. Set `fail` to the text of an error, and it refuses the next ones.
export async function fakeGitHub(t, { tool = 'issue_write' } = {}) {
  const fake = { issues: [], fail: '' };
  const fields = { owner: { type: 'string' }, repo: { type: 'string' }, title: { type: 'string' }, body: { type: 'string' } };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      let msg = {};
      try { msg = JSON.parse(Buffer.concat(chunks).toString() || '{}'); } catch { /* not JSON */ }
      if (msg.id === undefined) {
        res.writeHead(202);
        return res.end();
      }
      const answer = (result) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }));
      };
      if (msg.method === 'initialize') return answer({ protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'github-mcp-server', version: '1.0.0' } });
      if (msg.method === 'tools/list') {
        return answer({ tools: [
          { name: 'get_me', description: 'Get my GitHub user.', inputSchema: { type: 'object', properties: {} }, annotations: { readOnlyHint: true } },
          { name: tool, description: 'Create an issue.', inputSchema: { type: 'object', properties: tool === 'issue_write' ? { method: { type: 'string' }, ...fields } : fields, required: ['owner', 'repo'] } },
        ] });
      }
      if (msg.method !== 'tools/call') return answer({});
      const { name, arguments: args = {} } = msg.params || {};
      if (name !== tool) return answer({ content: [{ type: 'text', text: '{"login":"octo"}' }] });
      if (fake.fail) return answer({ isError: true, content: [{ type: 'text', text: fake.fail }] });
      fake.issues.push(args);
      const n = fake.issues.length;
      const link = `https://github.com/${args.owner}/${args.repo}/issues/${n}`;
      return answer({ content: [{ type: 'text', text: JSON.stringify(tool === 'issue_write' ? { id: String(1000 + n), url: link } : { number: n, url: `https://api.github.com/repos/${args.owner}/${args.repo}/issues/${n}`, html_url: link }) }] });
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => { server.closeAllConnections(); server.close(resolve); }));
  return Object.assign(fake, { url: `http://127.0.0.1:${server.address().port}/mcp` });
}
