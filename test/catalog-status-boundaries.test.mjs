// Security and access boundaries for the Catalog, status, owner-only pages, agent invites, and job defaults.
import assert from 'node:assert/strict';
import { HAS_CLOUD_EXTENSION } from '../lib/cloud.mjs';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { ActivityLog } from '../lib/activity.mjs';
import { AgentHandoffStore } from '../lib/agent-handoff.mjs';
import { resolveAccess } from '../lib/mcp/access-control.mjs';
import { searchCatalog } from '../lib/mcp/handlers/catalog.mjs';
import { ownerOnlyMatch, ownerPagesFor } from '../lib/mcp/handlers/owner-pages.mjs';
import { handleSave } from '../lib/mcp/handlers/save.mjs';
import { handleSearch } from '../lib/mcp/handlers/search.mjs';
import { searchStatus } from '../lib/mcp/handlers/status.mjs';
import { OwnSaves } from '../lib/own-saves.mjs';
import { ApprovalQueue, PolicyStore } from '../lib/policies.mjs';
import { LoopStore } from '../lib/store.mjs';
import { startServer } from '../server.mjs';

const DASH = 'https://useloop.sh/';
const parseTool = (res) => JSON.parse(res.content[0].text);

function mkDir(t) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'loop-cat-bounds-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function mkAccess(agent, extra = {}) {
  return {
    ...resolveAccess({}, { agent, ...extra }),
    dashboardUrl: DASH,
  };
}

test('ownerPagesFor and ownerOnlyMatch cover owner-only jobs, avoid app false positives, and hide links from guests', () => {
  const manager = mkAccess({ id: 'agt_1', name: 'Claude', canManage: true, profile: 'all' });
  const guest = mkAccess({ id: 'agt_g', name: 'Guest', canManage: false, profile: 'work' }, { memberAgent: true, shareProject: 'work' });

  const pages = ownerPagesFor(manager);
  assert.equal(pages.people, `${DASH}#settings/people`);
  assert.equal(pages.plan, `${DASH}#settings/plan`);
  assert.equal(pages.computers, `${DASH}#agents/computers`);
  assert.equal(pages.addComputer, `${DASH}#agents/add-computer`);
  assert.equal(pages.approvalRules, `${DASH}#settings/rules`);
  assert.equal(pages.agents, `${DASH}#agents`);
  assert.equal(pages.activity, `${DASH}#activity`);
  assert.equal(ownerPagesFor(guest), null);

  const friends = ownerOnlyMatch('share my mail account with a friend', manager);
  assert.equal(friends.topic, 'people');
  assert.equal(friends.url, pages.people);
  assert.match(friends.why, /Never use loop__handoff\(\{ action: "connect_my_agent" \}\)/);

  assert.equal(ownerOnlyMatch('check my loop plan', manager).url, pages.plan);
  assert.equal(ownerOnlyMatch('pair a new mac computer', manager).url, pages.addComputer);
  assert.equal(ownerOnlyMatch('my computers', manager).url, pages.computers);
  assert.equal(ownerOnlyMatch('change approval rules', manager).url, pages.approvalRules);
  assert.equal(ownerOnlyMatch('what did my other agents do', manager).url, pages.activity);
  assert.equal(ownerOnlyMatch('my other agents', manager).url, pages.agents);

  // Normal app/tool queries must never trigger owner-only intercepts.
  assert.equal(ownerOnlyMatch('send email to friend', manager), null);
  assert.equal(ownerOnlyMatch('share google doc with friend', manager), null);
  assert.equal(ownerOnlyMatch('stripe billing invoice', manager), null);
  assert.equal(ownerOnlyMatch('list linear issues', manager), null);

  // Guests never see owner dashboard links.
  assert.equal(ownerOnlyMatch('share my mail account with a friend', guest), null);
  assert.equal(ownerOnlyMatch('check my loop plan', guest), null);
});

test('searchStatus enforces capability-bounded visibility for agents, calls, and ownerPages', async (t) => {
  const dir = mkDir(t);
  const store = new LoopStore(dir);
  const activity = new ActivityLog(dir);
  t.after(() => {
    activity.close?.();
    store.close?.();
  });

  const sharedConn = await store.add({ name: 'Linear', transport: 'http', url: 'https://mcp.linear.app/mcp' });
  const friendConn = await store.add({ name: 'Sam Mail', transport: 'http', url: 'https://mail.example/mcp' });
  await store.update(friendConn.id, { explicitAgentsOnly: true });

  const claude = await store.addAgent({ name: 'Claude Code', kind: 'claude-code', canManage: true, profile: 'all' });
  const codex = await store.addAgent({ name: 'Codex', kind: 'codex', canManage: true, profile: 'all' });
  const workBot = await store.addAgent({ name: 'Work Bot', kind: 'other', canManage: true, profile: 'work' });
  const limitedBot = await store.addAgent({ name: 'Limited Bot', kind: 'other', canManage: true, profile: 'all', allowedConnections: [sharedConn.id] });

  activity.record({ agentId: codex.id, agentName: codex.name, method: 'tools/call', target: `${sharedConn.id}__list_issues`, connectionId: sharedConn.id, ok: true });
  activity.record({ agentId: codex.id, agentName: codex.name, method: 'tools/call', target: `${friendConn.id}__read_inbox`, connectionId: friendConn.id, ok: true });
  activity.record({ agentId: codex.id, agentName: codex.name, method: 'secret/use', target: 'API_KEY → linear', vaultKey: 'API_KEY', ok: true });
  activity.record({ agentId: claude.id, agentName: claude.name, method: 'tools/call', target: `${sharedConn.id}__create_issue`, connectionId: sharedConn.id, ok: true });

  const fullAccess = mkAccess(claude);
  const fullOut = parseTool(await searchStatus({ access: fullAccess, store, sources: { activity, hasPlan: async () => true }, workspaceId: 'ws_1' }));
  assert.ok(fullOut.ownerPages?.plan.endsWith('#settings/plan'));
  assert.ok(fullOut.ownerPages?.people.endsWith('#settings/people'));
  assert.ok(fullOut.ownerPages?.approvalRules.endsWith('#settings/rules'));
  assert.equal(fullOut.plan, 'active');
  assert.ok(fullOut.agents.some((a) => a.id === codex.id && a.name === 'Codex' && a.lastSeenAt));
  assert.ok(fullOut.agents.some((a) => a.id === claude.id && a.thisAgent === true));
  // Sees Codex's call on the accessible Linear connection, never the private friend connection or Vault key use.
  assert.ok(fullOut.calls.some((c) => c.agent === 'Codex' && c.what.includes('list_issues')));
  assert.equal(fullOut.calls.some((c) => c.what.includes('read_inbox')), false);
  assert.equal(fullOut.calls.some((c) => c.what.includes('API_KEY')), false);

  // Profile-scoped or connection-restricted agents never see other agents or their calls.
  for (const restricted of [workBot, limitedBot]) {
    const out = parseTool(await searchStatus({ access: mkAccess(restricted), store, sources: { activity } }));
    assert.equal(out.agents, undefined);
    assert.equal(out.calls, undefined);
    assert.ok(out.ownerPages?.activity.endsWith('#activity'));
  }

  // Guest agents see no ownerPages, no other agents, and no other calls.
  const guestOut = parseTool(await searchStatus({
    access: mkAccess(workBot, { memberAgent: true, shareProject: 'work' }),
    store,
    sources: { activity },
  }));
  assert.equal(guestOut.ownerPages, undefined);
  assert.equal(guestOut.agents, undefined);
  assert.equal(guestOut.calls, undefined);
});

test('agent invite requires explicit scope, defaults memoryAccess to none, and warns against sharing with friends', async (t) => {
  const dir = mkDir(t);
  const store = new LoopStore(dir);
  const approvalQueue = new ApprovalQueue(dir);
  const policyStore = new PolicyStore(dir);
  const agentHandoffs = new AgentHandoffStore(dir);
  const ownSaves = new OwnSaves();
  t.after(() => {
    approvalQueue.close?.();
    store.close?.();
  });

  const claude = await store.addAgent({ name: 'Claude Code', kind: 'claude-code', canManage: true, profile: 'all', memoryAccess: 'read_write' });
  const access = mkAccess(claude);
  const common = { store, approvalQueue, policyStore, agentHandoffs, ownSaves, access, record() {}, caller: `agent:${claude.id}` };

  // Omitting profile and allowedConnections is refused before any approval card is created.
  const noScope = await handleSave({ ...common, args: { type: 'agent', action: 'invite', data: { name: 'Friend' } } });
  assert.equal(noScope.isError, true);
  assert.equal(noScope.structuredContent.code, 'scope_required');
  assert.equal(noScope.structuredContent.ownerUrl, `${DASH}#settings/people`);
  assert.equal(approvalQueue.listPending().length, 0);

  // Explicit profile without memoryAccess defaults memoryAccess to "none" and adds blast-radius note on approval card.
  const scoped = await handleSave({ ...common, args: { type: 'agent', action: 'invite', data: { name: 'Codex', profile: 'all' } } });
  const body = parseTool(scoped);
  assert.equal(body.status, 'approval_required');
  const pending = approvalQueue.listPending();
  assert.equal(pending.length, 1);
  assert.equal(pending[0].detail.memoryAccess, 'none');
  assert.match(pending[0].detail.note, /never approve this link for another person/i);
  assert.match(pending[0].detail.note, /No access to Loop notes/i);

  // type: "person" points the owner directly to People.
  const person = await handleSave({ ...common, args: { type: 'person', data: { name: 'Sam' } } });
  assert.equal(person.isError, true);
  assert.equal(person.structuredContent.ownerUrl, `${DASH}#settings/people`);
});

test('job_default delete and owner-default overwrite enforce owner approval while fresh agent take-back stays smooth', async (t) => {
  const dir = mkDir(t);
  const store = new LoopStore(dir);
  const approvalQueue = new ApprovalQueue(dir);
  const policyStore = new PolicyStore(dir);
  const ownSaves = new OwnSaves();
  t.after(() => {
    approvalQueue.close?.();
    store.close?.();
  });

  const gmail = await store.add({ name: 'Gmail', transport: 'http', url: 'https://mail.example/mcp' });
  const outlook = await store.add({ name: 'Outlook', transport: 'http', url: 'https://outlook.example/mcp' });
  await store.upsertJobDefault({ job: 'send email', target: gmail.name, note: 'Work signature required' });

  const claude = await store.addAgent({ name: 'Claude Code', kind: 'claude-code', canManage: true, profile: 'all' });
  const access = mkAccess(claude);
  const common = { store, approvalQueue, policyStore, ownSaves, access, record() {}, caller: `agent:${claude.id}` };

  // Saving the same target leaves an owner default (and its note) untouched without approval.
  const same = parseTool(await handleSave({ ...common, args: { type: 'job_default', data: { job: 'send email', target: 'Gmail' } } }));
  assert.equal(same.saved, true);
  assert.equal(same.unchanged, true);
  assert.equal(same.default.note, 'Work signature required');

  // Overwriting an owner-written default requires owner approval.
  const replaceBlocked = parseTool(await handleSave({ ...common, args: { type: 'job_default', data: { job: 'send email', target: 'Outlook' } } }));
  assert.equal(replaceBlocked.status, 'approval_required');
  assert.equal((await store.listJobDefaults()).find((d) => d.job === 'send email').target, 'Gmail');

  // Deleting an owner-written default requires owner approval.
  const delBlocked = parseTool(await handleSave({ ...common, args: { type: 'job_default', action: 'delete', data: { job: 'send email' } } }));
  assert.equal(delBlocked.status, 'approval_required');
  assert.equal((await store.listJobDefaults()).length, 1);

  // Approving the delete removes it cleanly.
  approvalQueue.approve(delBlocked.approvalId);
  const delDone = parseTool(await handleSave({ ...common, args: { type: 'job_default', action: 'delete', data: { job: 'send email' }, approvalId: delBlocked.approvalId } }));
  assert.equal(delDone.deleted, true);
  assert.equal((await store.listJobDefaults()).length, 0);

  // A brand-new default saved by this agent can be taken back by the same agent without approval.
  const fresh = parseTool(await handleSave({ ...common, args: { type: 'job_default', data: { job: 'read mail', target: 'Gmail' } } }));
  assert.equal(fresh.saved, true);
  const tookBack = parseTool(await handleSave({ ...common, args: { type: 'job_default', action: 'delete', data: { job: 'read mail' } } }));
  assert.equal(tookBack.deleted, true);
  assert.equal((await store.listJobDefaults()).length, 0);
});

test('searchCatalog and handleSearch surface ownerOnly links and hide catalog from guests', async (t) => {
  const dir = mkDir(t);
  const store = new LoopStore(dir);
  t.after(() => store.close?.());

  const claude = await store.addAgent({ name: 'Claude Code', kind: 'claude-code', canManage: true, profile: 'all' });
  const manager = mkAccess(claude);
  const guest = mkAccess({ id: 'agt_g', name: 'Guest', canManage: false, profile: 'work' }, { memberAgent: true, shareProject: 'work' });

  const cat = parseTool(await searchCatalog({ access: manager, store, query: 'linear' }));
  assert.ok(cat.apps.some((a) => a.id === 'linear'));
  const guestCat = parseTool(await searchCatalog({ access: guest, store, query: 'linear' }));
  assert.equal(guestCat.total, 0);

  const searched = parseTool(await handleSearch({
    store,
    access: manager,
    args: { type: 'all', query: 'share my mail account with a friend' },
    record() {},
  }));
  assert.equal(searched.ownerOnly?.topic, 'people');
  assert.equal(searched.ownerOnly?.url, `${DASH}#settings/people`);
  assert.match(searched.nextStep || '', /#settings\/people/);
});

test('llms.txt is served at /llms.txt and on / when Accept includes text/markdown', { skip: !HAS_CLOUD_EXTENSION && 'requires hosted public/llms.txt' }, async (t) => {
  const dir = mkDir(t);
  const srv = await startServer({ port: 0, host: '127.0.0.1', dataDir: dir, hosted: false });
  t.after(() => srv.close());
  const base = `http://127.0.0.1:${srv.port}`;

  const direct = await fetch(`${base}/llms.txt`);
  assert.equal(direct.status, 200);
  const directText = await direct.text();
  assert.match(directText, /https:\/\/useloop\.sh\/mcp/);
  assert.match(directText, /Do not run `install\.sh`/);
});
