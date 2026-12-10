// The consent page (public/ui/getin-agent.js): the name of an agent changes nothing, and an agent that has only some
// actions of one connection keeps just these.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { connectAgent, webAgentOf } from '../public/ui/getin-agent.js';
import { consentAnswers, openPage } from './audit/probes/G7/live-app-fns.mjs';

const APPROVE = '/api/oauth/requests/tx1/approve';
const mcps = [
  { id: 'work', name: 'Files', accountLabel: 'Work', profiles: ['work'], enabled: true, tools: [{ name: 'list_files', enabled: true }, { name: 'upload_file', enabled: true }, { name: 'archive', enabled: false }] },
  { id: 'home', name: 'Files', accountLabel: 'Personal', profiles: ['all'], enabled: true, tools: [{ name: 'search' }] },
  { id: 'off', name: 'Archived', enabled: false },
];
const openConsent = (t, data) => openPage(t, (view, ctx) => connectAgent(view, ctx, 'tx1'), consentAnswers({
  profileRecords: [{ id: 'all', name: 'General' }, { id: 'work', name: 'Work' }], ...data,
}, { '/api/overview?schemas=0': { mcps, agentKeys: [] } }));

test('a bot name never changes the consent page: Muse gets the same as any agent', async (t) => {
  let first = null;
  for (const name of ['Claude Code', 'Muse', 'Meta Muse', 'Grok Bot', 'OpenMausBot']) {
    const page = await openConsent(t, { request: { clientName: name } });
    assert.equal(page.title(), `Connect ${name} to your Loop?`);
    const said = page.all('.KV, .Q, .B').map((part) => part.textContent.trim());
    first ||= said;
    assert.deepEqual(said, first, name);
    assert.ok(said.includes('Connect') && said.includes('It can useGeneral, every app'), said.join(' / '));
    // The owner's own agent in General: no list, so it gets later apps too.
    await page.yes();
    assert.deepEqual(page.sent('POST', APPROVE), [{ profile: 'all' }], name);
  }
  // Only the exact address of its site makes a name known. Any other address gets "not verified".
  assert.equal(webAgentOf('https://chatgpt.com/cb'), 'ChatGPT');
  for (const address of ['https://chatgpt.com.evil.example/cb', 'https://evil.example/chatgpt.com', 'https://chatgpt.com@evil.example/cb', 'https://chatgpt.com:8443/cb', 'http://chatgpt.com/cb']) {
    assert.equal(webAgentOf(address), '', address);
  }
});

test('a returning host that has only some actions connects again unchanged', async (t) => {
  const page = await openConsent(t, {
    request: { clientName: 'Muse Code', requestedProfile: 'all' }, // it asks for more than it has
    agent: { canManage: false, memoryAccess: 'none' },
    agentAccess: { profile: 'work', toolGrants: { work: ['list_files'] }, allowedConnections: ['work'], allowedSkills: [], secrets: [] },
  });
  assert.equal(page.title(), 'Connect Muse Code again?');
  assert.match(page.text(), /It keeps what you chose for it\. .*It can use Work, 1 tool of 1 app .*Memory Does not see your notes/);
  // Nothing on the page gives it more: no other profile, no Memory.
  assert.equal(page.find('[data-act=open]'), null);
  assert.equal(page.find('[data-act=memory]'), null);
  await page.yes();
  assert.deepEqual(page.sent('POST', APPROVE), [{ profile: 'work' }]);
});

test('a new sign-in of a known app offers to reconnect its agent, and a new agent stays one click away', async (t) => {
  const existingAgents = [{ id: 'agent_pi', name: 'Pi', kind: 'pi', profile: 'work', canManage: false, memoryAccess: 'read', secretsCount: 2, toolGrants: false }];
  const page = await openConsent(t, { request: { clientName: 'Pi Coding Agent' }, existingAgents });
  assert.match(page.text(), /Reconnect existing Pi Keeps its Vault keys and permissions/);
  assert.match(page.text(), /Connect as a new agent/);
  assert.equal(page.find('[data-act=reconnect][data-value=agent_pi]').getAttribute('aria-checked'), 'true');
  assert.match(page.text(), /It can use Work/);
  await page.yes();
  assert.deepEqual(page.sent('POST', APPROVE), [{ profile: 'work', existingAgentId: 'agent_pi' }]);

  // "Connect as a new agent": the same page and request body as an app with nothing to reconnect.
  const fresh = await openConsent(t, { request: { clientName: 'Pi Coding Agent' }, existingAgents });
  await fresh.click('[data-act=reconnect][data-value=new]');
  assert.equal(fresh.find('[data-act=reconnect][data-value=new]').getAttribute('aria-checked'), 'true');
  await fresh.yes();
  assert.deepEqual(fresh.sent('POST', APPROVE), [{ profile: 'all' }]);

  // An agent with chosen tools reconnects unchanged.
  const tools = await openConsent(t, { request: { clientName: 'Pi Coding Agent' }, existingAgents: [{ ...existingAgents[0], toolGrants: true }] });
  assert.equal(tools.find('[data-act=open]'), null);
  assert.equal(tools.find('[data-act=memory]'), null);
  await tools.yes();
  assert.deepEqual(tools.sent('POST', APPROVE), [{ profile: 'work', existingAgentId: 'agent_pi' }]);

  // No agent to reconnect: no choice on the page.
  const none = await openConsent(t, { request: { clientName: 'Pi Coding Agent' }, existingAgents: [] });
  assert.equal(none.find('[data-act=reconnect]'), null);
});
