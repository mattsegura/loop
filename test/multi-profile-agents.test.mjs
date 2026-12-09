import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { LoopStore, isDuplicateEntry as storeIsDuplicate } from '../lib/store.mjs';
import { closeAllWorkspaceDbs } from '../lib/storage/workspace-db.mjs';
import { isDuplicateEntry as importerIsDuplicate } from '../lib/importers.mjs';
import {
  connectionAllowedByAccessSet,
  defaultAccountChoice,
  normalizeAccessSet,
  pinAgentsToDefaultAccount,
  serviceKeyOf,
  toolAllowedByAccessSet,
} from '../lib/services.mjs';
import { connectionAllowedForAccess, resolveAccess, toolVisibleForAccess } from '../lib/mcp/access-control.mjs';
import { AgentHandoffStore } from '../lib/agent-handoff.mjs';

async function tempDir() {
  return fs.mkdtemp(path.join(os.tmpdir(), 'loop-multi-profile-'));
}

test('defaultAccountChoice inherits explicit defaultAccount inside the agent profile without guessing', async () => {
  const dir = await tempDir();
  try {
    const store = new LoopStore(dir);
    const personalCal = await store.add({
      name: 'Calendar',
      accountLabel: 'Personal',
      transport: 'http',
      url: 'https://cal.example.test/mcp',
      profiles: ['personal'],
    });
    const workCal = await store.add({
      name: 'Calendar',
      accountLabel: 'Work',
      transport: 'http',
      url: 'https://cal.example.test/mcp',
      profiles: ['work'],
      defaultAccount: true,
    });
    const svcKey = serviceKeyOf(personalCal);

    // Explicitly marked defaultAccount inside the agent's profile is inherited automatically.
    const workAgent = await store.addAgent({ name: 'Work Bot', profile: 'work' });
    assert.equal(workAgent.accountChoice[svcKey], workCal.id);

    // Without a defaultAccount inside its profile, Loop refuses to guess across sibling accounts.
    const personalAgent = await store.addAgent({ name: 'Personal Bot', profile: 'personal' });
    assert.equal(personalAgent.accountChoice[svcKey], undefined);

    const allAgent = await store.addAgent({ name: 'All Bot', profile: 'all' });
    assert.equal(allAgent.accountChoice[svcKey], workCal.id);

    // An agent on a profile with zero accounts for this service is not pinned to another profile's account.
    const emptyChoice = defaultAccountChoice([personalCal, workCal], {}, { profile: 'other' });
    assert.equal(emptyChoice[svcKey], undefined);

    // Access check confirms Work Bot actually sees Work Calendar (not empty!).
    const access = resolveAccess({}, { agent: workAgent });
    assert.equal(connectionAllowedForAccess(workCal, access), true);
    assert.equal(connectionAllowedForAccess(personalCal, access), false);
  } finally {
    closeAllWorkspaceDbs();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('pinAgentsToDefaultAccount respects each agent profile when a new sibling account is added', () => {
  const personal = { id: 'c_p', transport: 'http', url: 'https://mail.example.test/mcp', profiles: ['personal'] };
  const work = { id: 'c_w', transport: 'http', url: 'https://mail.example.test/mcp', profiles: ['work'] };
  const key = serviceKeyOf(personal);

  const agents = [
    { id: 'a_all', profile: 'all', accountChoice: {} },
    { id: 'a_work', profile: 'work', accountChoice: {} },
    { id: 'a_other', profile: 'other', accountChoice: {} },
  ];

  pinAgentsToDefaultAccount(agents, key, personal.id, { connections: [personal, work] });
  assert.equal(agents[0].accountChoice[key], personal.id);
  assert.equal(agents[1].accountChoice[key], work.id);
  assert.equal(agents[2].accountChoice[key], undefined);
});

test('custom Access Set supports serviceKey rules that work across Personal and Work sibling accounts', () => {
  const svcKey = serviceKeyOf({ transport: 'hub', hubProvider: 'composio', hubApp: 'googlecalendar' });
  assert.equal(svcKey, 'hub:composio:googlecalendar');

  const set = normalizeAccessSet({
    name: 'Calendar Readers',
    services: { [svcKey]: ['list_events'] },
  });
  const setRecord = { ...set, builtin: false, kind: 'custom' };

  const calPersonal = {
    id: 'cal_personal',
    transport: 'hub',
    hubProvider: 'composio',
    hubApp: 'googlecalendar',
    accountLabel: 'Personal',
    enabled: true,
    tools: [
      { name: 'list_events', annotations: { readOnlyHint: true } },
      { name: 'delete_event', annotations: { destructiveHint: true } },
    ],
  };
  const calWork = {
    ...calPersonal,
    id: 'cal_work',
    accountLabel: 'Work',
  };

  assert.equal(connectionAllowedByAccessSet(setRecord, calPersonal), true);
  assert.equal(connectionAllowedByAccessSet(setRecord, calWork), true);
  assert.equal(toolAllowedByAccessSet(setRecord, calWork.id, calWork.tools[0], calWork).allowed, true);
  assert.equal(toolAllowedByAccessSet(setRecord, calWork.id, calWork.tools[1], calWork).allowed, false);

  const workAccess = resolveAccess(
    { accessSets: [set] },
    { agent: { id: 'ag_work', profile: 'all', accessSet: set.id, accountChoice: { [svcKey]: calWork.id } } },
  );
  assert.equal(connectionAllowedForAccess(calWork, workAccess), true);
  assert.equal(connectionAllowedForAccess(calPersonal, workAccess), false);
  assert.equal(toolVisibleForAccess(calWork, calWork.tools[0], workAccess), true);
  assert.equal(toolVisibleForAccess(calWork, calWork.tools[1], workAccess), false);
});

test('isDuplicateEntry distinguishes sibling accounts by accountLabel and distinguishes hub accounts', () => {
  const existing = [
    { id: 'c1', transport: 'http', url: 'https://mcp.notion.com/mcp', accountLabel: 'Personal', headers: {} },
    { id: 'h1', transport: 'hub', parentConnectionId: 'composio', hubProvider: 'composio', hubApp: 'googlecalendar', hubAccountId: 'ca_1', accountLabel: 'Personal' },
  ];

  // Different account label on same URL is NOT a duplicate.
  const workSibling = { transport: 'http', url: 'https://mcp.notion.com/mcp', accountLabel: 'Work', headers: {} };
  assert.equal(storeIsDuplicate(workSibling, existing), false);
  assert.equal(importerIsDuplicate(workSibling, existing), false);

  // Same account label IS a duplicate.
  const dupPersonal = { transport: 'http', url: 'https://mcp.notion.com/mcp', accountLabel: 'Personal', headers: {} };
  assert.equal(storeIsDuplicate(dupPersonal, existing), true);
  assert.equal(importerIsDuplicate(dupPersonal, existing), true);

  // Hub account with different hubAccountId / label is NOT a duplicate.
  const workHub = { transport: 'hub', parentConnectionId: 'composio', hubProvider: 'composio', hubApp: 'googlecalendar', hubAccountId: 'ca_2', accountLabel: 'Work' };
  assert.equal(storeIsDuplicate(workHub, existing), false);
  assert.equal(importerIsDuplicate(workHub, existing), false);
  assert.equal(storeIsDuplicate(existing[1], existing), true);
});

test('AgentHandoffStore preserves accountChoice, accessSet, approvalMode, and allowedConnections on claim', () => {
  const handoffs = new AgentHandoffStore();
  const created = handoffs.create({
    name: 'Work Codex',
    agentKind: 'codex',
    profile: 'work',
    canManage: false,
    memoryAccess: 'read',
    accountChoice: { 'hub:composio:googlecalendar': 'cal_work' },
    accessSet: 'calendar-readers',
    approvalMode: 'ask',
    allowedConnections: ['cal_work'],
  });
  const claimed = handoffs.claim({ id: created.id, claimCode: created.claimCode });
  assert.equal(claimed.profile, 'work');
  assert.deepEqual(claimed.accountChoice, { 'hub:composio:googlecalendar': 'cal_work' });
  assert.equal(claimed.accessSet, 'calendar-readers');
  assert.equal(claimed.approvalMode, 'ask');
  assert.deepEqual(claimed.allowedConnections, ['cal_work']);
});
