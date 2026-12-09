// The rights of an agent link (lib/agent-handoff.mjs: linkRightsFor). The link of an Agent gives at most what that
// Agent has: no fewer approvals, no other Access Set, and no connection that it cannot use. Found in the merge of
// arch-v2 with the agent links of home-at-scale (2026-12-04): before, an Agent could ask for a link with approval
// mode "allow" and any connections, and the approval of the Owner did not show them.
import test from 'node:test';
import assert from 'node:assert/strict';
import { linkRightsFor } from '../lib/agent-handoff.mjs';

const agentAccess = (extra = {}) => ({
  agent: { id: 'agent_a', name: 'A' },
  approvalMode: null,
  accessSetRecord: null,
  allowedConnections: null,
  ...extra,
});
const NONE = { approvalMode: null, accessSet: null, allowedConnections: null };

test('the Owner gives any rights, and a link without rights gives no limits', () => {
  assert.deepEqual(
    linkRightsFor({ agent: null }, { approvalMode: 'allow', accessSet: ' Everything ', allowedConnections: ['b', 'a', 'a', ' ', 7] }),
    { approvalMode: 'allow', accessSet: 'everything', allowedConnections: ['b', 'a'] },
  );
  assert.deepEqual(linkRightsFor({ agent: null }, {}), NONE);
  assert.deepEqual(linkRightsFor(null, undefined), NONE);
  assert.deepEqual(linkRightsFor(agentAccess(), {}), NONE);
  assert.deepEqual(linkRightsFor(agentAccess(), { approvalMode: 'nonsense', accessSet: '  ' }), NONE);
  assert.deepEqual(linkRightsFor(agentAccess(), { approvalMode: 'toString' }), NONE, 'only the three modes');
});

test('an Agent gives no fewer approvals than it has; without a mode, the new Agent gets its mode', () => {
  const ask = agentAccess({ approvalMode: 'ask' });
  assert.match(linkRightsFor(ask, { approvalMode: 'allow' }).error, /fewer approvals.*"ask"/);
  assert.equal(linkRightsFor(ask, { approvalMode: 'ask' }).approvalMode, 'ask');
  assert.equal(linkRightsFor(ask, { approvalMode: 'guard' }).approvalMode, 'guard');
  assert.equal(linkRightsFor(ask, {}).approvalMode, 'ask');
  const guard = agentAccess({ approvalMode: 'guard' });
  assert.match(linkRightsFor(guard, { approvalMode: 'ask' }).error, /fewer approvals.*"guard"/);
  assert.match(linkRightsFor(guard, { approvalMode: 'allow' }).error, /fewer approvals/);
  assert.equal(linkRightsFor(guard, {}).approvalMode, 'guard');
  assert.equal(linkRightsFor(agentAccess({ approvalMode: 'allow' }), { approvalMode: 'allow' }).approvalMode, 'allow');
  assert.equal(linkRightsFor(agentAccess({ approvalMode: 'allow' }), {}).approvalMode, null);
});

test('an Agent with an Access Set gives only that set; with Everything, it gives any set', () => {
  const readOnly = agentAccess({ accessSetRecord: { id: 'read-only', kind: 'read_only' } });
  assert.match(linkRightsFor(readOnly, { accessSet: 'everything' }).error, /another Access Set.*"read-only"/);
  assert.equal(linkRightsFor(readOnly, { accessSet: 'Read-Only' }).accessSet, 'read-only');
  assert.equal(linkRightsFor(readOnly, {}).accessSet, 'read-only');
  const custom = agentAccess({ accessSetRecord: { id: 'sales', kind: 'custom' } });
  assert.match(linkRightsFor(custom, { accessSet: 'read-only' }).error, /another Access Set.*"sales"/);
  assert.equal(linkRightsFor(custom, {}).accessSet, 'sales');
  const missing = agentAccess({ accessSetRecord: { id: 'gone', kind: 'missing' } });
  assert.equal(linkRightsFor(missing, {}).accessSet, 'gone', 'a set that is gone still limits');
  const everything = agentAccess({ accessSetRecord: { id: 'everything', kind: 'all' } });
  assert.equal(linkRightsFor(everything, { accessSet: 'sales' }).accessSet, 'sales');
  assert.equal(linkRightsFor(everything, {}).accessSet, null);
});

test('an Agent with a list of connections gives only connections of its list; without a list, it gives its list', () => {
  const listed = agentAccess({ allowedConnections: new Set(['gmail', 'notion']) });
  assert.match(linkRightsFor(listed, { allowedConnections: ['gmail', 'slack'] }).error, /cannot use: slack\.$/);
  assert.deepEqual(linkRightsFor(listed, { allowedConnections: ['notion'] }).allowedConnections, ['notion']);
  assert.deepEqual(linkRightsFor(listed, { allowedConnections: [] }).allowedConnections, []);
  assert.deepEqual(linkRightsFor(listed, {}).allowedConnections.sort(), ['gmail', 'notion']);
  assert.deepEqual(linkRightsFor(agentAccess(), { allowedConnections: ['slack'] }).allowedConnections, ['slack']);
  const many = linkRightsFor(listed, { allowedConnections: ['a', 'b', 'c', 'd', 'e', 'f', 'gmail'] });
  assert.match(many.error, /cannot use: a, b, c, d, e, \.\.\.\.$/);
  assert.deepEqual(linkRightsFor(agentAccess({ allowedConnections: new Set() }), {}).allowedConnections, [], 'an empty list limits too');
});
