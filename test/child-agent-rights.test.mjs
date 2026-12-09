// A child agent never gets more rights than the agent that makes it (lib/mcp/child-agents.mjs).
import assert from 'node:assert/strict';
import test from 'node:test';

import { resolveAccess } from '../lib/mcp/access-control.mjs';
import { createChildAgent } from '../lib/mcp/child-agents.mjs';

function agentStore() {
  const agents = [];
  return {
    agents,
    listAgents: async () => agents,
    list: async () => [],
    addAgent: async (input) => {
      const agent = { id: `child_${agents.length + 1}`, ...input };
      agents.push(agent);
      return agent;
    },
    removeAgent: async () => {},
  };
}

async function makeChild(parent) {
  const store = agentStore();
  const access = resolveAccess({}, { agent: { id: 'parent', name: 'Parent', profile: 'all', canManage: true, ...parent } });
  const res = await createChildAgent({ store, vault: null, access, reach: 'all', id: null, data: { name: 'Helper' } });
  return { res, store };
}

test('a child agent keeps the limits of the agent that makes it', async () => {
  // An agent that may not use a Personal credential: neither may its child.
  const limited = await makeChild({ noPersonalCredentials: true });
  assert.equal(limited.res.isError, false, limited.res.content[0].text);
  assert.equal(limited.store.agents[0].noPersonalCredentials, true);

  // An agent that may run only selected actions makes no child: the child would get every tool of the connection.
  const actionsOnly = await makeChild({ toolGrants: { notes: ['create_note'] }, allowedConnections: ['notes'] });
  assert.equal(actionsOnly.res.isError, true);
  assert.match(actionsOnly.res.content[0].text, /selected actions/);
  assert.equal(actionsOnly.store.agents.length, 0);
});
