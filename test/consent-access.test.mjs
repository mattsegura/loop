// The consent pages show and set the Library access, the parts of Loop (`modules`, as presets) and the mounts of an
// app (docs/arch-v2/PLAN.md 2.6d): the checks of the two fields, the OAuth and device approvals end to end, and the
// picker of the pages.
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { parseHTML } from 'linkedom';

import { MAX_AGENT_MOUNTS, modulesRefusal, mountsRefusal, storedModules, storedMounts } from '../lib/access-fields.mjs';
import { MOUNT_MODES } from '../lib/mcp/surface-compiler.mjs';
import { AGENT_MODULE_KEYS } from '../lib/store.mjs';
import { MODULE_PRESETS, mountOAuthConsentPicker, presetOfModules } from '../public/oauth-consent-view.js';
import { localLoop, request } from './fixtures/loop-test-server.mjs';

test('the checks of modules and mounts take only the known parts and mount modes', () => {
  assert.deepEqual(AGENT_MODULE_KEYS, ['connections', 'vault', 'memory', 'skills']);
  assert.deepEqual(MOUNT_MODES, ['mount', 'yield', 'coexist']);
  for (const good of [undefined, null, {}, { vault: false }, { connections: true, memory: false }]) assert.equal(modulesRefusal(good), null);
  for (const bad of ['all', [], { web: false }, { vault: 'no' }, { vault: 0 }]) assert.match(modulesRefusal(bad), /modules must map/);
  assert.deepEqual(storedModules({ vault: false, memory: true }), { vault: false, memory: true });
  assert.equal(storedModules({}), null);
  assert.equal(storedModules(null), null);
  // builtinWeb turned off the built-in Web Feeds connection, which Loop no longer has: it is taken and dropped.
  assert.equal(modulesRefusal({ builtinWeb: false, vault: false }), null);
  assert.deepEqual(storedModules({ builtinWeb: false, vault: false }), { vault: false });
  assert.equal(storedModules({ builtinWeb: false }), null);

  for (const good of [undefined, null, {}, { github: 'yield', linear: 'coexist', notion: 'mount' }]) assert.equal(mountsRefusal(good), null);
  const many = Object.fromEntries(Array.from({ length: MAX_AGENT_MOUNTS + 1 }, (_, i) => [`c${i}`, 'yield']));
  for (const bad of ['yield', [], { github: 'hide' }, { ' ': 'yield' }, { ['a'.repeat(121)]: 'yield' }, { 'a\nb': 'yield' }, { constructor: 'yield' }, many]) {
    assert.match(mountsRefusal(bad), /mounts must map/);
  }
  assert.equal(mountsRefusal(Object.fromEntries(Array.from({ length: MAX_AGENT_MOUNTS }, (_, i) => [`c${i}`, 'yield']))), null);
  assert.deepEqual(storedMounts({ github: 'yield', linear: 'coexist', notion: 'mount' }), { github: 'yield', linear: 'coexist' });
  assert.equal(storedMounts({ notion: 'mount' }), null);
});

test('the presets of the consent pages name each value of modules', () => {
  assert.deepEqual(MODULE_PRESETS.map((p) => p.id), ['all', 'library', 'tools']);
  assert.equal(presetOfModules(null), 'all');
  assert.equal(presetOfModules({}), 'all');
  assert.equal(presetOfModules({ vault: true }), 'all');
  assert.equal(presetOfModules({ skills: false, vault: false, connections: false }), 'library');
  assert.equal(presetOfModules({ memory: false, vault: true }), 'tools');
  assert.equal(presetOfModules({ vault: false }), 'custom');
  assert.equal(presetOfModules({ connections: false, skills: false, vault: false, memory: false }), 'custom');
  for (const preset of MODULE_PRESETS) {
    // The server takes each preset, and a preset only turns parts off.
    assert.equal(modulesRefusal(preset.modules), null);
    assert.ok(Object.values(preset.modules || {}).every((on) => on === false));
  }
});

function makePkce() {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier, 'ascii').digest('base64url') };
}

/** An OAuth client of a local Loop: `start()` opens a consent request, `finish()` changes its code for a token. */
async function oauthClient(port, name) {
  const base = `http://127.0.0.1:${port}`;
  const redirectUri = 'http://localhost:54321/oauth-cb';
  const reg = await request(port, '/oauth/register', { method: 'POST', body: { client_name: name, redirect_uris: [redirectUri] } });
  assert.equal(reg.status, 201, reg.text);
  const clientId = reg.json.client_id;
  return {
    async start() {
      const pkce = makePkce();
      const query = new URLSearchParams({
        response_type: 'code', client_id: clientId, redirect_uri: redirectUri,
        code_challenge: pkce.challenge, code_challenge_method: 'S256', resource: `${base}/mcp`,
      });
      const auth = await request(port, `/oauth/authorize?${query}`);
      assert.equal(auth.status, 302, auth.text);
      return { txId: new URL(auth.headers.location, base).searchParams.get('loop-oauth'), pkce };
    },
    async finish(approved, pkce) {
      const code = new URL(approved.json.redirectUrl).searchParams.get('code');
      const tok = await request(port, '/oauth/token', {
        method: 'POST',
        body: { grant_type: 'authorization_code', code, code_verifier: pkce.verifier, redirect_uri: redirectUri, client_id: clientId },
      });
      assert.equal(tok.status, 200, tok.text);
      return tok.json.access_token;
    },
  };
}

test('the OAuth consent page sets the parts of Loop and the mounts, and shows them at the next sign-in', async (t) => {
  const { port, owner } = await localLoop(t);
  const client = await oauthClient(port, 'Hermes Agent');
  const approve = (txId, access) => owner(`/api/oauth/requests/${encodeURIComponent(txId)}/approve`, { method: 'POST', body: { access } });
  const agentNow = async () => (await owner('/api/agents')).json.agents.find((a) => a.name === 'Hermes Agent');

  const first = await client.start();
  const page = await owner(`/api/oauth/requests/${encodeURIComponent(first.txId)}`);
  assert.equal(page.status, 200);
  assert.equal(page.json.agentAccess, undefined);
  // A wrong value stops the approval, and the request stays open.
  const badModules = await approve(first.txId, { modules: { web: false } });
  assert.equal(badModules.status, 400);
  assert.match(badModules.json.error, /modules must map/);
  const badMounts = await approve(first.txId, { mounts: { github: 'hide' } });
  assert.equal(badMounts.status, 400);
  assert.match(badMounts.json.error, /mounts must map/);

  const libraryOnly = { connections: false, skills: false, vault: false };
  const ok = await approve(first.txId, { memoryAccess: 'read_write', modules: libraryOnly, mounts: { github: 'yield', notion: 'mount' } });
  assert.equal(ok.status, 200, ok.text);
  await client.finish(ok, first.pkce);
  let agent = await agentNow();
  assert.equal(agent.kind, 'hermes');
  assert.equal(agent.memoryAccess, 'read_write');
  assert.deepEqual(agent.modules, libraryOnly);
  assert.deepEqual(agent.mounts, { github: 'yield' });

  // The next sign-in shows what the Owner set. An approval without the two fields keeps them.
  const second = await client.start();
  const again = await owner(`/api/oauth/requests/${encodeURIComponent(second.txId)}`);
  assert.equal(again.json.agent.memoryAccess, 'read_write');
  assert.deepEqual(again.json.agentAccess.modules, libraryOnly);
  assert.deepEqual(again.json.agentAccess.mounts, { github: 'yield' });
  const keep = await approve(second.txId, { memoryAccess: 'read' });
  assert.equal(keep.status, 200, keep.text);
  await client.finish(keep, second.pkce);
  agent = await agentNow();
  assert.equal(agent.memoryAccess, 'read');
  assert.deepEqual(agent.modules, libraryOnly);
  assert.deepEqual(agent.mounts, { github: 'yield' });

  // "All" and no mounts clear both fields.
  const third = await client.start();
  const clear = await approve(third.txId, { modules: null, mounts: null });
  assert.equal(clear.status, 200, clear.text);
  await client.finish(clear, third.pkce);
  agent = await agentNow();
  assert.equal(agent.modules ?? null, null);
  assert.equal(agent.mounts ?? null, null);
  const fourth = await client.start();
  const empty = await owner(`/api/oauth/requests/${encodeURIComponent(fourth.txId)}`);
  assert.equal(empty.json.agentAccess.modules, null);
  assert.deepEqual(empty.json.agentAccess.mounts, {});
});

test('the device sign-in page sets the parts of Loop and the mounts of the apps that the Owner picks', async (t) => {
  const { port, owner } = await localLoop(t);
  const started = await request(port, '/oauth/device/code', {
    method: 'POST',
    body: { client_name: 'Loop CLI', agents: [{ id: 'hermes', name: 'Hermes' }, { id: 'codex', name: 'Codex' }] },
  });
  assert.equal(started.status, 200, started.text);
  const userCode = started.json.user_code;
  const page = await owner(`/api/oauth/device/${encodeURIComponent(userCode)}`);
  assert.equal(page.status, 200, page.text);
  assert.deepEqual(page.json.request.agents.map((a) => a.id), ['hermes', 'codex']);

  const approve = (access) => owner(`/api/oauth/device/${encodeURIComponent(userCode)}/approve`, { method: 'POST', body: { access, agents: ['hermes'] } });
  const bad = await approve({ mounts: { github: 'hide' } });
  assert.equal(bad.status, 400);
  assert.match(bad.json.error, /mounts must map/);
  assert.equal((await approve({ modules: { vault: 'off' } })).status, 400);
  const toolsOnly = { memory: false };
  const ok = await approve({ modules: toolsOnly, mounts: { github: 'coexist' } });
  assert.equal(ok.status, 200, ok.text);

  const token = await request(port, '/oauth/device/token', {
    method: 'POST',
    body: { grant_type: 'urn:ietf:params:oauth:grant-type:device_code', device_code: started.json.device_code },
  });
  assert.equal(token.status, 200, token.text);
  assert.deepEqual(token.json.agents.map((a) => [a.id, a.kind]), [['hermes', 'hermes']]);
  const agent = (await owner('/api/agents')).json.agents.find((a) => a.kind === 'hermes');
  assert.deepEqual(agent.modules, toolsOnly);
  assert.deepEqual(agent.mounts, { github: 'coexist' });
});

// In the app, each skill comes from a category of /api/overview.
const CATEGORIES = [{ id: 'dev', label: 'Developer', skills: [{ id: 'code-review', name: 'Code review', description: 'Review a pull request' }] }];
const MCPS = [
  { id: 'github', name: 'GitHub', serviceKey: 'github', enabled: true, tools: [{ name: 'list_repos' }] },
  { id: 'github_work', name: 'GitHub', serviceKey: 'github', accountLabel: 'Work', enabled: true, tools: [] },
  { id: 'notion', name: 'Notion', serviceKey: 'notion', enabled: true, tools: [] },
];

async function openPicker(t, currentAgent, { panel = false } = {}) {
  const { document, Event } = parseHTML('<html><body><button id="oauth-allow"></button><button id="oauth-expand"></button><div id="oc-drawer"><div id="oc-picker"></div></div></body></html>');
  const previousDocument = globalThis.document;
  globalThis.document = document;
  t.after(() => {
    if (previousDocument === undefined) delete globalThis.document;
    else globalThis.document = previousDocument;
  });
  const picker = mountOAuthConsentPicker(document.body, {
    esc: (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`),
    api: async (route) => (route === '/api/overview' ? { mcps: MCPS, categories: CATEGORIES } : { secrets: [{ key: 'API_KEY' }] }),
    renderConnLogo: () => '',
    groupConnectionsByCategory: (list) => (list.length ? [{ id: 'dev', label: 'Developer', mcps: list }] : []),
    clientName: 'Hermes',
    currentAgent,
    offerOneConnection: true,
    panel,
  });
  await new Promise((resolve) => setImmediate(resolve));
  const $ = (selector) => document.querySelector(selector);
  const groups = () => [...document.querySelectorAll('[data-oc-group]')].map((el) => el.getAttribute('data-oc-group'));
  const pressed = (attr) => [...document.querySelectorAll(`[${attr}]`)].filter((el) => el.getAttribute('aria-pressed') === 'true').map((el) => el.getAttribute(attr));
  const chooseMount = (service, value) => {
    const select = [...document.querySelectorAll('[data-oc-mount]')].find((el) => el.getAttribute('data-oc-mount') === service);
    // The attribute, not the `selected` property: linkedom loses the value of a select when a third option is cleared.
    for (const option of select.querySelectorAll('option')) option.toggleAttribute('selected', option.value === value);
    select.dispatchEvent(new Event('change'));
  };
  const mountOf = (service) => [...document.querySelectorAll('[data-oc-mount]')].find((el) => el.getAttribute('data-oc-mount') === service)?.value;
  return { picker, $, groups, pressed, chooseMount, mountOf };
}

test('the consent picker shows the parts of Loop, the app tools and the Library access, and sends only what changed', async (t) => {
  const { picker, $, groups, pressed, chooseMount, mountOf } = await openPicker(t, null);
  assert.deepEqual(groups(), ['sec:modules', 'cat:dev', 'sec:mounts', 'sec:memory', 'sec:manage', 'sec:future', 'sec:vault']);
  assert.deepEqual(pressed('data-oc-preset'), ['all']);
  assert.equal($('[data-oc-preset="custom"]'), null);
  assert.match($('[data-oc-group="sec:memory"] .hm-head-l').textContent, /^Memory$/);
  assert.deepEqual([...document.querySelectorAll('[data-oc-mem]')].map((b) => b.getAttribute('data-oc-mem')), ['none', 'read', 'read_write']);
  // App tools stays closed while each service goes through Loop, as in the Agent pop-up.
  assert.equal($('[data-oc-mount]'), null);
  assert.match($('[data-oc-group="sec:mounts"] .hm-head-n').textContent, /Through Loop/);
  $('[data-oc-toggle-group="sec:mounts"]').click();
  // One row for each service: the two accounts of GitHub share one mount.
  assert.deepEqual([...document.querySelectorAll('[data-oc-mount]')].map((el) => el.getAttribute('data-oc-mount')), ['github', 'notion']);
  let access = picker.getApprovalPayload().access;
  assert.equal(access.modules, undefined);
  assert.equal(access.mounts, undefined);
  assert.equal(access.memoryAccess, undefined);

  $('[data-oc-preset="library"]').click();
  assert.deepEqual(groups(), ['sec:modules', 'sec:memory']);
  assert.deepEqual(pressed('data-oc-preset'), ['library']);
  assert.deepEqual(picker.getApprovalPayload().access.modules, { connections: false, skills: false, vault: false });
  $('[data-oc-preset="tools"]').click();
  assert.deepEqual(groups(), ['sec:modules', 'cat:dev', 'sec:mounts', 'sec:manage', 'sec:future', 'sec:vault']);
  assert.deepEqual(picker.getApprovalPayload().access.modules, { memory: false });
  $('[data-oc-preset="all"]').click();
  assert.equal(picker.getApprovalPayload().access.modules, null);

  // Coexist is removed from the UI: only Through Loop (mount) and App's own (yield) appear.
  assert.deepEqual([...$('[data-oc-mount="github"]').querySelectorAll('option')].map((o) => o.value), ['mount', 'yield']);
  chooseMount('github', 'yield');
  assert.equal(mountOf('github'), 'yield');
  assert.match($('[data-oc-group="sec:mounts"]').textContent, /Loop hides it from the app/);
  assert.match($('[data-oc-group="sec:mounts"] .hm-head-n').textContent, /1 changed/);
  assert.deepEqual(picker.getApprovalPayload().access.mounts, { github: 'yield', github_work: 'yield' });
  chooseMount('notion', 'yield');
  chooseMount('github', 'mount');
  assert.deepEqual(picker.getApprovalPayload().access.mounts, { notion: 'yield' });
  chooseMount('notion', 'mount');
  assert.equal(picker.getApprovalPayload().access.mounts, null);

  $('[data-oc-mem="read"]').click();
  access = picker.getApprovalPayload().access;
  assert.equal(access.memoryAccess, 'read');
  assert.match($('[data-oc-group="sec:memory"]').textContent, /Reads Memory, cannot save/);
});

test('the consent picker starts from the parts and mounts of an app that signs in again', async (t) => {
  const currentAgent = {
    profile: 'all', memoryAccess: 'read', canManage: false, allowedConnections: ['github', 'notion'], allowedSkills: [], secrets: [],
    modules: { vault: false }, mounts: { notion: 'yield' },
  };
  const { picker, $, groups, pressed, chooseMount, mountOf } = await openPicker(t, currentAgent);
  // A value that is no preset is "Custom", and it names the parts that are off. The Vault is one of them.
  assert.deepEqual(pressed('data-oc-preset'), ['custom']);
  assert.match($('[data-oc-group="sec:modules"]').textContent, /Off: Vault\./);
  assert.ok(!groups().includes('sec:vault'));
  assert.equal(mountOf('notion'), 'yield');
  assert.equal(mountOf('github'), 'mount');
  // Nothing changed, so the approval keeps what the app has.
  const access = picker.getApprovalPayload().access || {};
  assert.equal(access.modules, undefined);
  assert.equal(access.mounts, undefined);
  $('[data-oc-preset="all"]').click();
  assert.equal(picker.getApprovalPayload().access.modules, null);
  $('[data-oc-preset="custom"]').click();
  assert.deepEqual(picker.getApprovalPayload().access.modules, { vault: false });
  // The app gets one account of GitHub, so the mount names only that Connection.
  chooseMount('github', 'yield');
  assert.deepEqual(picker.getApprovalPayload().access.mounts, { notion: 'yield', github: 'yield' });
});

test('the add-agent panel has no parts of Loop and no app tools, and offers Memory modes', async (t) => {
  const { $, groups } = await openPicker(t, null, { panel: true });
  assert.ok(!groups().includes('sec:modules'));
  assert.ok(!groups().includes('sec:mounts'));
  assert.equal($('[data-oc-preset]'), null);
  assert.deepEqual([...document.querySelectorAll('[data-oc-mem]')].map((b) => b.textContent), ['Off', 'Read', 'Read and save']);
});
