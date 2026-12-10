// resources/list lists what an agent can read, never the HTML templates of MCP Apps (`ui://`,
// `text/html;profile=mcp-app`): those exist only for the inline card of a tool result, and a client that turns
// each resource into a read tool would show the agent tools that it cannot use.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { handleMcpRequest } from '../lib/mcp-server.mjs';

test('resources/list leaves out MCP App UI templates and keeps the readable resources', async () => {
  const store = {
    list: async () => [
      {
        id: 'doop_design',
        name: 'Doop Design',
        enabled: true,
        tools: [{ name: 'get_canvas' }],
        resources: [
          { uri: 'ui://doop/frame-preview-1.html', name: 'frame-preview-1', mimeType: 'text/html;profile=mcp-app' },
          { uri: 'ui://doop/frame-preview-2.html', name: 'frame-preview-2' },
          { uri: 'https://doop.design/preview.html', name: 'app card', mimeType: 'text/html; profile=mcp-app' },
          { uri: 'doop://guide/instructions', name: 'guide', mimeType: 'text/markdown' },
        ],
      },
      {
        id: 'luma',
        name: 'Luma',
        enabled: true,
        tools: [{ name: 'luma_whoami' }],
        resources: [{ uri: 'luma://whoami', name: 'whoami', mimeType: 'application/json' }],
      },
    ],
  };
  const { result } = await handleMcpRequest(store, null, null, { jsonrpc: '2.0', id: 1, method: 'resources/list' }, {});
  assert.deepEqual(result.resources.map((r) => r.uri), [
    `loop://doop_design/${encodeURIComponent('doop://guide/instructions')}`,
    `loop://luma/${encodeURIComponent('luma://whoami')}`,
  ]);
});
