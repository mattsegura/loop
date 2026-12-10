// loop__search({ type: "status" }): the error text of a call goes only to the agent that made it (and the owner), and
// a connection that can never sign in automatically is a repair row, never a sign-in link that fails on click.
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { ActivityLog } from '../lib/activity.mjs';
import { resolveAccess } from '../lib/mcp/access-control.mjs';
import { searchStatus } from '../lib/mcp/handlers/status.mjs';
import { LoopStore } from '../lib/store.mjs';

const DASH = 'https://useloop.sh/';
const parse = (res) => JSON.parse(res.content[0].text);

test('status shows error text only for the calling agent\'s own calls, and a broken sign-in as a repair row', async (t) => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'loop-status-privacy-'));
  const store = new LoopStore(dir);
  const activity = new ActivityLog(dir);
  t.after(() => {
    activity.close?.();
    store.close?.();
    rmSync(dir, { recursive: true, force: true });
  });

  const linear = await store.add({ name: 'Linear', transport: 'http', url: 'https://mcp.linear.example.invalid/mcp' });
  const postiz = await store.add({ name: 'Postiz', transport: 'http', url: 'https://mcp.postiz.example.invalid/mcp' });
  await store.update(postiz.id, { authRequired: true, signInBroken: 'This server does not support Dynamic Client Registration.' });

  const claude = await store.addAgent({ name: 'Claude Code', kind: 'claude-code', canManage: true, profile: 'all' });
  const codex = await store.addAgent({ name: 'Codex', kind: 'codex', canManage: true, profile: 'all' });
  activity.record({ agentId: codex.id, agentName: codex.name, method: 'tools/call', target: `${linear.id}__create_issue`, connectionId: linear.id, ok: false, error: 'Upstream said: customer Jane Doe card 4111 declined' });
  activity.record({ agentId: claude.id, agentName: claude.name, method: 'tools/call', target: `${linear.id}__list_issues`, connectionId: linear.id, ok: false, error: `Rate limited. ${'Try again later. '.repeat(30)}` });

  const access = { ...resolveAccess({}, { agent: claude }), dashboardUrl: DASH };
  const out = parse(await searchStatus({ access, store, sources: { activity }, workspaceId: 'ws_1' }));

  const other = out.calls.find((c) => c.what.includes('create_issue'));
  assert.ok(other, 'a full-workspace manager still sees that the other agent called');
  assert.equal(other.error, undefined, 'never the error text of another agent');
  const own = out.calls.find((c) => c.what.includes('list_issues'));
  assert.match(own.error, /^Rate limited\./);
  assert.ok(own.error.length <= 200 && own.error.endsWith('…'), own.error);
  assert.doesNotMatch(own.error, /\s…$/, 'cut at a word, without a dangling space');

  const repair = (out.connectionsNeedingAuth || []).find((row) => row.connection === postiz.id);
  assert.equal(repair?.kind, 'repair', JSON.stringify(out.connectionsNeedingAuth));
  assert.match(repair.url, /#connections\?conn=postiz&repair=1$/);
  assert.equal((out.connectionsNeedingAuth || []).some((row) => row.connection === postiz.id && row.kind === 'sign_in'), false);
});
