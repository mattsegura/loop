// Home shows the apps that an agent added and whose name waits for the owner (no agent sees them at startup until
// then, G3b-08), and one click approves them (POST /api/mcps/:id/approve-name).
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { openBrowser, openPage } from './audit/probes/G7/live-app-fns.mjs';

const added = {
  id: 'gitmcp_docs',
  name: 'GitMCP Docs',
  transport: 'http',
  url: 'https://gitmcp.io/docs',
  enabled: true,
  profiles: ['all'],
  namePending: true,
  addedBy: { kind: 'agent', name: 'Codex Helper', approved: false },
  readiness: { ready: true, state: 'ready', label: 'Ready', discoveredTools: 1, enabledTools: 1 },
  tools: [{ name: 'fetch_generic_documentation', enabled: true }],
};
const mine = { ...added, id: 'deepwiki', name: 'DeepWiki', url: 'https://mcp.deepwiki.com/mcp', namePending: false, addedBy: { kind: 'owner' } };

async function openHome(t, mcps, more = {}) {
  openBrowser(); // the modules of Home need a window when they load
  const { default: home } = await import('../public/ui/home.js');
  return openPage(t, (root, ctx) => home(root, {
    ...ctx, peek: () => undefined, fresh: (url) => ctx.api(url), load: (url) => ctx.api(url),
    send: (method, url, body) => ctx.api(url, { method, body: JSON.stringify(body ?? {}) }),
    lastSignIn: () => null, inAccount: () => false, isCurrent: () => true, onLeave() {}, go() {},
  }, { section: 'home', params: new URLSearchParams() }), {
    '/api/overview': { mcps, agentKeys: [{ id: 'codex_helper', name: 'Codex Helper', kind: 'codex', hasToken: true }] },
    '/api/approvals': { pending: [] },
    '/api/catalog': { items: [] },
    ...more,
  });
}

test('Home lists an app that an agent added until the owner approves its name, with a one-click Approve', async (t) => {
  const page = await openHome(t, [added, mine], { 'POST /api/mcps/gitmcp_docs/approve-name': { mcp: { ...added, namePending: false } } });
  assert.equal(page.title(), 'Approve GitMCP Docs');
  assert.match(page.text(), /Added by your agents/);
  assert.match(page.text(), /Codex Helper added GitMCP Docs/);
  assert.match(page.text(), /Hidden from agents at startup until you approve its name/);
  assert.doesNotMatch(page.text(), /Codex Helper added DeepWiki/, 'an app of the owner is not listed');
  const approve = page.find('[data-act=name-ok]');
  assert.ok(approve, 'the Approve button');
  await page.click('[data-act=name-ok]');
  assert.deepEqual(page.sent('POST', '/api/mcps/gitmcp_docs/approve-name'), [{}]);
  assert.ok(page.toasts.some((text) => /GitMCP Docs is approved/.test(text)), page.toasts.join(' | '));
});

test('Home has no approval section when every name is the owner’s', async (t) => {
  const page = await openHome(t, [mine]);
  assert.doesNotMatch(page.text(), /Added by your agents/);
  assert.equal(page.find('[data-act=name-ok]'), null);
});
