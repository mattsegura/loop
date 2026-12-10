// The words of a search (lib/search-terms.mjs): one stemmer and one alias table for every Loop ranker.
// Regressions from benchmarks/suite-discovery: "file a bug ticket" did not find create_issue, and the profiles
// search "engineering ops incidents" found nothing although the description says "Incident response".
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { searchNotes } from '../lib/memory.mjs';
import { SearchIndex, splitIdentifiers, tokenizeQuery } from '../lib/search-index.mjs';
import { aliasesOf, rankProfiles, stemToken, withoutPossessives } from '../lib/search-terms.mjs';

test('stemToken gives one stem to the forms of a word', () => {
  assert.equal(stemToken('incidents'), stemToken('incident'));
  assert.equal(stemToken('messaging'), stemToken('message'));
  assert.equal(stemToken('messages'), stemToken('message'));
  assert.equal(stemToken('deployment'), stemToken('deploys'));
  assert.equal(stemToken('scheduled'), stemToken('schedule'));
  assert.equal(stemToken('reimbursable'), stemToken('reimbursement'));
  // Short words and doubled stems stay apart.
  assert.equal(stemToken('dm'), 'dm');
  assert.notEqual(stemToken('planning'), stemToken('plan'));
  assert.equal(withoutPossessives("a customer's payment"), 'a customer payment');
  assert.deepEqual(tokenizeQuery("refund a customer's payment"), ['refund', 'customer', 'payment']);
});

test('aliases bridge the words of users and the words of tools', () => {
  assert.ok(aliasesOf(stemToken('file')).includes(stemToken('create')));
  assert.ok(aliasesOf(stemToken('bug')).includes(stemToken('issue')));
  assert.ok(aliasesOf(stemToken('defect')).includes(stemToken('ticket')));
  // One way only: "create" does not reach every tool that says "file".
  assert.ok(!aliasesOf(stemToken('create')).includes(stemToken('file')));
  assert.deepEqual(aliasesOf('zzzz-unknown'), []);
});

test('"file a bug ticket" finds create_issue first', async () => {
  const tool = (name, description) => ({
    connId: 'issuetracker',
    connName: 'IssueTracker',
    connReady: true,
    toolName: name,
    fullToolName: `issuetracker__${name}`,
    description,
    paramKeys: ['key'],
    paramText: 'key Issue key',
  });
  const candidates = [
    tool('create_issue', 'Create a new issue or bug ticket in a project'),
    tool('search_issues', 'Search issues and tickets by text, status, or assignee'),
    tool('assign_issue', 'Assign an issue to a teammate'),
    tool('link_issues', 'Link two issues as blocking or duplicate'),
    tool('update_issue', 'Update the fields of an existing issue'),
    tool('list_my_issues', 'List the open issues assigned to me'),
  ];
  const index = new SearchIndex(null);
  for (const query of ['file a bug ticket', 'open an issue', 'report a defect']) {
    const ranked = await index.searchTools(candidates, query);
    assert.equal(ranked.items[0]?.fullToolName, 'issuetracker__create_issue', query);
  }
});

test('a profile is found by the words of its description, in any form', () => {
  const profiles = [
    { id: 'marketing-launch', name: 'Marketing Launch', description: 'Campaign planning, launch emails, and press docs' },
    { id: 'engineering-ops', name: 'Engineering Ops', description: 'Incident response, deploys, and sprint tracking' },
  ];
  const rank = (query) => rankProfiles(profiles, query, { queryWords: tokenizeQuery, splitWords: splitIdentifiers }).map((p) => p.id);
  assert.deepEqual(rank('engineering ops incidents'), ['engineering-ops']);
  assert.equal(rank('the profile for incident response')[0], 'engineering-ops');
  assert.equal(rank('campaign planning profile')[0], 'marketing-launch');
  assert.deepEqual(rank('profile'), []);
  assert.deepEqual(rank('payroll'), []);
});

test('memory search uses the same stems and aliases', () => {
  const now = '2026-01-01T00:00:00.000Z';
  const notes = [
    { id: 'm1', key: 'deploy-process', title: 'Deploy process', content: 'Deploys go to staging first, then production.', updatedAt: now },
    { id: 'm2', key: 'dietary-restrictions', title: 'Dietary restrictions', content: 'Vegetarian, allergic to peanuts.', updatedAt: now },
    { id: 'm3', key: 'coffee-order', title: 'Coffee order', content: 'Oat milk flat white.', updatedAt: now },
  ];
  assert.equal(searchNotes(notes, 'deployment steps')[0]?.key, 'deploy-process');
  assert.equal(searchNotes(notes, 'food allergies')[0]?.key, 'dietary-restrictions');
});
