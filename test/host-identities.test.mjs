// One Loop identity for each bot of Orca and for each sender of OpenClaw (docs/agent-identities.md;
// lib/agents/host-identities.mjs; public/host-setup.js). Each test uses temporary folders only.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { formatAgentHandoff, normalizeAgentKind } from '../lib/agent-handoff.mjs';
import { INSTALLABLE_HARNESSES } from '../lib/agent-installer.mjs';
import {
  checkGatewayPublicOrigin,
  newOAuthAgentDefaults,
  normalizeSenderMap,
  openclawSetupPlan,
  orcaBotPlan,
  planSenderIdentities,
  resolveSenderIdentity,
} from '../lib/agents/host-identities.mjs';
import { AGENT_MANIFEST_BY_ID, getAgentSkillPaths, resolveAgentConfigDir } from '../lib/agents/manifest.mjs';
import { inferAgentKind } from '../lib/mcp-oauth.mjs';
import { AGENT_KINDS } from '../lib/store.mjs';
import { INSTALL_KINDS, kindLabel } from '../public/agent-mark.js';
import {
  HOST_KINDS,
  LOCAL_HOST_KINDS,
  hostNeedsCloud,
  hostSetup,
  hostSetupHtml,
  localMcpEndpoint,
  openclawServerConfig,
  openclawSetCommand,
} from '../public/host-setup.js';
import { runHostIdentities } from '../scripts/host-identities.mjs';
import { startServer } from '../server.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLOUD = 'https://loop.example.org/mcp';
const LOCAL = 'http://127.0.0.1:8799/mcp';
const KEY = `loop_live_${'k'.repeat(32)}`;

// No output of this feature holds a key: only a reference to a variable.
function assertNoSecret(value, label) {
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  assert.doesNotMatch(text, /loop_(?:live|test|enr)_[A-Za-z0-9_-]{16,}/, `${label}: no key of Loop`);
  assert.doesNotMatch(text, /Bearer (?!\$\{?LOOP_TOKEN\}?|<key>)[A-Za-z0-9._-]{12,}/, `${label}: no literal Bearer value`);
}

test('Orca and OpenClaw are kinds of agent, with a label, an alias and a manifest entry', () => {
  for (const kind of ['orca', 'openclaw']) {
    assert.ok(AGENT_KINDS.includes(kind), kind);
    assert.ok(HOST_KINDS.includes(kind) && LOCAL_HOST_KINDS.includes(kind), kind);
    assert.equal(hostNeedsCloud(kind), false, `${kind} works with a Loop on the same computer`);
    assert.ok(!INSTALL_KINDS.includes(kind) && !INSTALLABLE_HARNESSES.includes(kind), `Loop writes no config file of ${kind}`);
    assert.equal(normalizeAgentKind(kind), kind);
  }
  assert.deepEqual([kindLabel('orca'), kindLabel('openclaw')], ['Orca', 'OpenClaw']);
  assert.deepEqual(['grok-bot', 'claude-duet'].map(hostNeedsCloud), [true, true]);
  assert.equal(hostNeedsCloud('cursor'), false, 'not a host');
  assert.deepEqual(
    ['OpenClaw', 'openclaw-gateway', 'Open Claw', 'open_claw 2', 'Orca', 'orca bot', 'ORCA'].map(inferAgentKind),
    ['openclaw', 'openclaw', 'openclaw', 'openclaw', 'orca', 'orca', 'orca'],
  );
  // A name that only holds the letters is another app.
  assert.deepEqual(['Orcastrate', 'Claude Code', 'Hermes', 'Some App'].map(inferAgentKind), ['other', 'claude-code', 'hermes', 'other']);
  assert.deepEqual([normalizeAgentKind('', 'OpenClaw'), normalizeAgentKind('', 'Open Claw gateway'), normalizeAgentKind('', 'Orca')], ['openclaw', 'openclaw', 'orca']);

  // The manifest: OpenClaw is set up with its own command line, Orca in its app. Loop edits no file of them.
  const claw = AGENT_MANIFEST_BY_ID.openclaw;
  assert.deepEqual(
    [claw.label, claw.format, claw.serverKey, claw.setCommand, claw.loginCommand, claw.supportsHooks, claw.supportsSkillLink],
    ['OpenClaw', 'cli', 'mcp.servers', 'openclaw mcp set', 'openclaw mcp login', false, true],
  );
  assert.equal(resolveAgentConfigDir('openclaw', { home: '/h', env: {} }), '/h/.openclaw');
  assert.equal(getAgentSkillPaths('openclaw', { home: '/h', env: {} }).globalDir, '/h/.openclaw/skills');
  const orca = AGENT_MANIFEST_BY_ID.orca;
  assert.deepEqual([orca.label, orca.format, orca.supportsHooks, orca.supportsSkillLink], ['Orca', 'host', false, false]);
  assert.equal(resolveAgentConfigDir('orca', { home: '/h', env: {} }), null, 'Orca has no config folder that Loop uses');
});

test('Add agent: the Orca host gives each bot its own server and its own key', () => {
  for (const endpoint of [CLOUD, LOCAL, 'http://localhost:8799/mcp', 'https://loop.example.org/w/work/mcp?project=design']) {
    const own = hostSetup('orca', endpoint);
    const invite = hostSetup('orca', endpoint, true);
    assert.equal(own.url, endpoint);
    assert.equal(invite.url, endpoint);
    assert.match(own.steps, /MCP server that only it gets/);
    assert.match(own.steps, /Do not add Loop under Settings → MCP servers/);
    assert.match(own.steps, /shares one identity/);
    assert.match(own.auth, /its own identity/);
    assert.match(invite.auth, /Authorization/);
    assert.match(invite.auth, /Use one key for one bot/);
    assert.match(invite.auth, /Do not paste it in the chat/);
    assert.deepEqual([invite.prompt, invite.open, invite.command, invite.rawKey], ['', '', '', false], 'Orca gets the Authorization value, in its own field');
    const html = hostSetupHtml(invite, String);
    assert.doesNotMatch(html, /connect\.mjs|Terminal|Register automatically/);
    assert.match(html, /data-host-copy="url"/);
    assert.doesNotMatch(html, /data-host-copy="command"/);
  }
  // An invite for a host is a link, not a terminal command.
  const handoff = formatAgentHandoff({ id: 'fake', agentKind: 'orca', expiresAt: Date.now() }, 'FIXTURE', 'https://loop.example.org');
  assert.deepEqual([handoff.cliCommand, handoff.onePrompt, handoff.inviteUrl], [null, null, 'https://loop.example.org/a/fake#FIXTURE']);
});

test('a local address is right only for the hosts that run on your computer, and only for loopback', () => {
  assert.equal(localMcpEndpoint(LOCAL), LOCAL);
  assert.equal(localMcpEndpoint('http://[::1]:8799/mcp'), 'http://[::1]:8799/mcp');
  assert.equal(localMcpEndpoint('http://127.0.0.1:8799/w/work/mcp?profile=sales'), 'http://127.0.0.1:8799/w/work/mcp?profile=sales');
  for (const bad of [
    'http://192.168.0.4:8799/mcp', 'http://server.local/mcp', 'http://loop.example.org/mcp', 'http://127.0.0.1.example.org/mcp',
    'http://user:secret@127.0.0.1:8799/mcp', 'http://127.0.0.1:8799/mcp?token=x', 'http://127.0.0.1:8799/api', 'ftp://127.0.0.1/mcp',
    'http://127.0.0.1:8799/mcp#x', 'not a url', '',
  ]) {
    assert.equal(localMcpEndpoint(bad), '', bad);
    assert.equal(hostSetup('orca', bad), null, bad);
    assert.equal(hostSetup('openclaw', bad, true), null, bad);
  }
  // The hosts in a cloud still need a public HTTPS Loop.
  for (const kind of ['grok-bot', 'claude-duet', 'meta-muse', 'openmausbot', 'openbot']) assert.equal(hostSetup(kind, LOCAL), null, kind);
  assert.equal(hostSetupHtml(null, String).includes('publicly reachable HTTPS'), true);
});

test('Add agent: the OpenClaw host gives the set command, the login command and the per-requester setting', () => {
  const own = hostSetup('openclaw', CLOUD);
  assert.equal(own.command, `openclaw mcp set loop '{"url":"${CLOUD}","transport":"streamable-http","auth":"oauth"}'`);
  assert.match(own.steps, /all senders are one agent/);
  assert.match(own.auth, /openclaw mcp login loop/);
  assert.match(own.auth, /oauth\.identity to "per-requester"/);
  assert.match(own.auth, /gateway\.publicOrigin to the HTTPS address/);
  const html = hostSetupHtml(own, (text) => String(text).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;'));
  assert.match(html, /data-host-copy="command"/);
  assert.match(html, /openclaw mcp set loop/);

  // With a key: the command holds a reference to a variable, and the copy button gives the key alone.
  const invite = hostSetup('openclaw', CLOUD, true);
  assert.equal(invite.command, `openclaw mcp set loop '{"url":"${CLOUD}","transport":"streamable-http","headers":{"Authorization":"Bearer \${LOOP_TOKEN}"}}'`);
  assert.equal(invite.rawKey, true);
  assert.match(invite.auth, /environment of the Gateway as LOOP_TOKEN/);
  assert.match(invite.auth, /All senders then use this one grant/);
  assert.doesNotMatch(invite.prompt, /authorize|sign in/i);
  assert.doesNotMatch(hostSetupHtml(invite, String), /connect\.mjs|Terminal|Register automatically/);
  assertNoSecret([own, invite], 'the host setup');

  assert.deepEqual(openclawServerConfig(CLOUD), { url: CLOUD, transport: 'streamable-http', auth: 'oauth' });
  assert.deepEqual(openclawServerConfig(CLOUD, 'per-requester'), { url: CLOUD, transport: 'streamable-http', auth: 'oauth', oauth: { identity: 'per-requester' } });
  assert.deepEqual(openclawServerConfig(CLOUD, 'key'), { url: CLOUD, transport: 'streamable-http', headers: { Authorization: 'Bearer ${LOOP_TOKEN}' } });
  // The argument is one shell word: the JSON goes back out of the quotes as it went in.
  const command = openclawSetCommand(LOCAL, 'per-requester', 'loop-dev');
  const echoed = spawnSync('sh', ['-c', command.replace(/^openclaw mcp set loop-dev /, 'printf %s ')], { encoding: 'utf8' });
  assert.deepEqual(JSON.parse(echoed.stdout), openclawServerConfig(LOCAL, 'per-requester'));
});

test('gateway.publicOrigin: HTTPS, or HTTP for a literal loopback host only', () => {
  assert.deepEqual(checkGatewayPublicOrigin('https://gateway.example.com'), {
    ok: true, origin: 'https://gateway.example.com', callback: 'https://gateway.example.com/oauth/mcp/callback', loopback: false,
  });
  assert.deepEqual(checkGatewayPublicOrigin(' https://gateway.example.com:8443/ ').origin, 'https://gateway.example.com:8443');
  for (const loopback of ['http://localhost:18789', 'http://127.0.0.1:18789', 'http://[::1]:18789']) {
    const res = checkGatewayPublicOrigin(loopback);
    assert.deepEqual([res.ok, res.loopback, res.callback], [true, true, `${loopback}/oauth/mcp/callback`], loopback);
  }
  for (const [bad, why] of [
    ['', /Set gateway\.publicOrigin/],
    [undefined, /Set gateway\.publicOrigin/],
    ['gateway.example.com', /not an address/],
    ['http://gateway.example.com', /must use https/],
    ['http://192.168.1.20:18789', /must use https/],
    ['http://127.0.0.1.example.com', /must use https/],
    ['https://gateway.example.com/openclaw', /with no path/],
    ['https://gateway.example.com/?x=1', /with no path/],
    ['https://user:pass@gateway.example.com', /no user name/],
    ['ftp://gateway.example.com', /must use https/],
  ]) {
    const res = checkGatewayPublicOrigin(bad);
    assert.equal(res.ok, false, String(bad));
    assert.match(res.reason, why, String(bad));
  }
});

test('the OpenClaw plan: shared, per-requester and key', () => {
  const shared = openclawSetupPlan({ url: CLOUD });
  assert.deepEqual([shared.ok, shared.identity, shared.perSender, shared.gatewayConfig, shared.env], [true, 'shared', false, null, []]);
  assert.deepEqual(shared.commands, [openclawSetCommand(CLOUD, 'shared'), 'openclaw mcp login loop']);
  assert.match(shared.notes.join(' '), /they are one Agent in Loop/);

  const each = openclawSetupPlan({ url: CLOUD, identity: 'per-requester', publicOrigin: 'https://gateway.example.com/' });
  assert.deepEqual([each.ok, each.perSender, each.problems], [true, true, []]);
  assert.deepEqual(each.gatewayConfig, { gateway: { publicOrigin: 'https://gateway.example.com' } });
  assert.deepEqual(each.serverConfig.oauth, { identity: 'per-requester' });
  assert.deepEqual(each.commands, [openclawSetCommand(CLOUD, 'per-requester')], 'no login command: it makes only the shared sign-in');
  const notes = each.notes.join(' ');
  assert.match(notes, /https:\/\/gateway\.example\.com\/oauth\/mcp\/callback/);
  assert.match(notes, /Do not run "openclaw mcp login"/);
  assert.match(notes, /works one time/);
  assert.match(notes, /read-only Agent in Loop without management rights/);

  // Per-requester with no public origin, or with plain HTTP, cannot work: the plan says why.
  for (const [publicOrigin, why] of [['', /Set gateway\.publicOrigin/], ['http://gateway.example.com', /must use https/]]) {
    const broken = openclawSetupPlan({ url: CLOUD, identity: 'per-requester', publicOrigin });
    assert.deepEqual([broken.ok, broken.gatewayConfig], [false, null]);
    assert.match(broken.problems[0], why);
  }
  const dev = openclawSetupPlan({ url: LOCAL, identity: 'per-requester', publicOrigin: 'http://127.0.0.1:18789' });
  assert.equal(dev.ok, true);
  assert.match(dev.notes.join(' '), /loopback address/);

  const keyed = openclawSetupPlan({ url: CLOUD, identity: 'key', name: 'loop-team' });
  assert.deepEqual([keyed.ok, keyed.env, keyed.serverName], [true, ['LOOP_TOKEN'], 'loop-team']);
  assert.deepEqual(keyed.commands, [openclawSetCommand(CLOUD, 'key', 'loop-team')]);
  assert.match(keyed.notes.join(' '), /they are one Agent in Loop/);
  assertNoSecret([shared, each, keyed], 'the OpenClaw plan');

  for (const [input, code] of [
    [{ url: CLOUD, identity: 'everyone' }, 'HOST_IDENTITY_MODE'],
    [{ url: CLOUD, name: 'Loop Server' }, 'HOST_IDENTITY_NAME'],
    [{ url: CLOUD, name: "x'; rm -rf ~" }, 'HOST_IDENTITY_NAME'],
    [{ url: 'http://loop.example.org/mcp' }, 'HOST_IDENTITY_URL'],
    [{ url: `https://loop.example.org/mcp?token=${KEY}` }, 'HOST_IDENTITY_URL'],
    [{ url: `https://x:${KEY}@loop.example.org/mcp` }, 'HOST_IDENTITY_URL'],
    [{}, 'HOST_IDENTITY_URL'],
  ]) {
    assert.throws(() => openclawSetupPlan(input), { code }, JSON.stringify(input));
  }
});

test('the Orca plan: one key for each bot', () => {
  const keyed = orcaBotPlan({ url: LOCAL, bots: ['Sales Bot', ' Support  Bot '] });
  assert.deepEqual([keyed.ok, keyed.mode, keyed.url, keyed.env], [true, 'key', LOCAL, []]);
  assert.deepEqual(keyed.bots.map((b) => [b.name, b.agentName]), [['Sales Bot', 'Sales Bot'], ['Support Bot', 'Support Bot']]);
  assert.match(keyed.bots[0].steps[0], /Agents → Add agent → Orca.*"Sales Bot"/);
  assert.match(keyed.bots[0].steps[1], /MCP server that only it gets/);
  assert.match(keyed.bots[0].steps[2], /Authorization header.*encrypted/);
  assert.match(keyed.notes[0], /Do not add Loop under Settings → MCP servers/);
  assert.match(keyed.notes[1], /One key is for one bot/);
  assertNoSecret(keyed, 'the Orca plan');

  for (const [input, code] of [
    [{ url: LOCAL, bots: [] }, 'HOST_IDENTITY_BOTS'],
    [{ url: LOCAL, bots: ['  '] }, 'HOST_IDENTITY_BOTS'],
    [{ url: LOCAL, bots: ['Sales Bot', 'sales bot'] }, 'HOST_IDENTITY_DUPLICATE'],
    [{ url: LOCAL, bots: [KEY] }, 'HOST_IDENTITY_SECRET'],
    [{ url: LOCAL, bots: ['x'], mode: 'shared' }, 'HOST_IDENTITY_MODE'],
    [{ url: 'http://192.168.0.4/mcp', bots: ['x'] }, 'HOST_IDENTITY_URL'],
  ]) {
    assert.throws(() => orcaBotPlan(input), { code }, JSON.stringify(input));
  }
});

test('the sender map: each sender gets scoped memoryAccess and optional profile', () => {
  assert.deepEqual(normalizeSenderMap(undefined), { default: { memoryAccess: 'read' }, senders: {} });
  assert.deepEqual(normalizeSenderMap({}), { default: { memoryAccess: 'read' }, senders: {} });
  const map = {
    default: { memoryAccess: 'read' },
    senders: {
      '+15550100': { name: 'Ana', memoryAccess: 'read', profile: 'support' },
      U04ABCDEF: { name: 'Ben', memoryAccess: 'none' },
      'carol@example.org': 'Carol',
      '+15550199': {},
    },
  };
  const clean = normalizeSenderMap(map);
  assert.deepEqual(clean.senders, {
    '+15550100': { memoryAccess: 'read', name: 'Ana', profile: 'support' },
    u04abcdef: { memoryAccess: 'none', name: 'Ben' },
    'carol@example.org': { memoryAccess: 'read', name: 'Carol' },
    '+15550199': { memoryAccess: 'read' },
  });
  assert.deepEqual(normalizeSenderMap(clean), clean, 'a checked map stays the same');

  assert.deepEqual(resolveSenderIdentity(map, ' +15550100 '), {
    sender: '+15550100', known: true, memoryAccess: 'read', profile: 'support', agentName: 'OpenClaw: Ana',
  });
  assert.deepEqual(resolveSenderIdentity(map, 'u04ABCdef'), {
    sender: 'u04abcdef', known: true, memoryAccess: 'none', agentName: 'OpenClaw: Ben',
  });
  assert.deepEqual(resolveSenderIdentity(map, '+15550199'), {
    sender: '+15550199', known: true, memoryAccess: 'read', agentName: 'OpenClaw: +15550199',
  });
  // A sender with no row gets the default. A part of an id is not a match.
  for (const stranger of ['+1555010', '+155501000', 'ana', '']) {
    const res = resolveSenderIdentity(map, stranger);
    assert.deepEqual([res.known, res.memoryAccess], [false, 'read'], stranger);
  }
  assert.deepEqual(resolveSenderIdentity(null, 'anybody'), { sender: 'anybody', known: false, memoryAccess: 'read', agentName: 'OpenClaw: anybody' });
  assert.equal(resolveSenderIdentity({ default: { memoryAccess: 'none' } }, 'x').memoryAccess, 'none');
  assert.equal(resolveSenderIdentity(map, '+15550100', { host: 'Orca' }).agentName, 'Orca: Ana');

  for (const [bad, code] of [
    [{ senders: { a: { memoryAccess: 'read_write' } } }, 'SENDER_MAP_INVALID'],
    [{ senders: { a: { canManage: true } } }, 'SENDER_MAP_INVALID'],
    [{ senders: { a: { trust: 'high' } } }, 'SENDER_MAP_INVALID'],
    [{ senders: { a: null } }, 'SENDER_MAP_INVALID'],
    [{ senders: { ' ': {} } }, 'SENDER_MAP_INVALID'],
    [{ senders: { A: {}, 'a ': {} } }, 'SENDER_MAP_INVALID'],
    [{ senders: [] }, 'SENDER_MAP_INVALID'],
    [{ default: { name: 'Everybody' } }, 'SENDER_MAP_INVALID'],
    [[], 'SENDER_MAP_INVALID'],
    ['guest', 'SENDER_MAP_INVALID'],
    [{ senders: { a: { name: KEY } } }, 'HOST_IDENTITY_SECRET'],
    [{ senders: { [KEY]: {} } }, 'HOST_IDENTITY_SECRET'],
    [{ senders: Object.fromEntries(Array.from({ length: 501 }, (_, i) => [`s${i}`, {}])) }, 'SENDER_MAP_INVALID'],
  ]) {
    assert.throws(() => normalizeSenderMap(bad), { code }, JSON.stringify(bad).slice(0, 80));
  }

  const plan = planSenderIdentities(map);
  assert.deepEqual(plan.map((p) => [p.sender, p.memoryAccess]), [['+15550100', 'read'], ['u04abcdef', 'none'], ['carol@example.org', 'read'], ['+15550199', 'read']]);
  assert.match(plan[0].steps.join(' '), /approve it in Loop as the Owner.*"OpenClaw: Ana".*Keep management off/);
  assert.match(plan[1].steps.join(' '), /set Memory to "none"/);
});

test('the command line script prints the setup, reads a sender map, and never prints a key', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-host-identities-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(path.join(dir, 'senders.json'), JSON.stringify({ senders: { '+15550100': { name: 'Ana', memoryAccess: 'read' }, ben: { name: 'Ben', memoryAccess: 'none' } } }));
  await writeFile(path.join(dir, 'bad.json'), JSON.stringify({ senders: { x: { trust: 'high' } } }));
  const run = async (argv) => {
    const out = [];
    const res = await runHostIdentities(argv, { log: (line) => out.push(line), cwd: dir });
    return { ...res, text: out.join('\n') };
  };

  const each = await run(['openclaw', '--url', CLOUD, '--identity', 'per-requester', '--public-origin', 'https://gateway.example.com', '--senders', 'senders.json']);
  assert.equal(each.exitCode, 0, each.text);
  assert.match(each.text, /one Loop identity for each sender/);
  assert.match(each.text, /gateway\.publicOrigin: "https:\/\/gateway\.example\.com"/);
  assert.match(each.text, /openclaw mcp set loop '\{"url":"https:\/\/loop\.example\.org\/mcp".*"identity":"per-requester"\}\}'/);
  assert.match(each.text, /\+15550100.*"OpenClaw: Ana"/);
  assert.match(each.text, /ben.*"OpenClaw: Ben"/);

  const missing = await run(['openclaw', '--url', CLOUD, '--identity', 'per-requester']);
  assert.equal(missing.exitCode, 1);
  assert.match(missing.text, /PROBLEM: Set gateway\.publicOrigin/);
  const asJson = await run(['openclaw', '--url', CLOUD, '--identity', 'key', '--json']);
  assert.deepEqual([asJson.exitCode, JSON.parse(asJson.text).env], [0, ['LOOP_TOKEN']]);

  const orca = await run(['orca', '--url', LOCAL, '--bot', 'Sales Bot 1', '--bot', 'Sales Bot 2']);
  assert.equal(orca.exitCode, 0, orca.text);
  assert.match(orca.text, /Sales Bot 1/);
  assert.match(orca.text, /Sales Bot 2/);
  for (const result of [each, missing, asJson, orca]) assertNoSecret(result.text, 'the script output');

  for (const argv of [
    [], ['slack'], ['openclaw'], ['openclaw', '--url'], ['openclaw', '--url', CLOUD, '--senders', 'bad.json'],
    ['openclaw', '--url', CLOUD, '--senders', 'nothing.json'], ['orca', '--url', LOCAL], ['orca', '--url', LOCAL, '--bot', KEY], ['orca', '--what'],
  ]) {
    const res = await run(argv);
    assert.equal(res.exitCode, 2, argv.join(' '));
    assertNoSecret(res.text, argv.join(' '));
  }
  assert.equal((await run(['--help'])).exitCode, 0);

  // As a command.
  const cli = spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'host-identities.mjs'), 'orca', '--url', CLOUD, '--bot', 'Helper'], { encoding: 'utf8' });
  assert.equal(cli.status, 0, cli.stderr);
  assert.match(cli.stdout, /one key for each bot/);
  assert.equal(spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'host-identities.mjs'), 'openclaw', '--url', CLOUD, '--identity', 'per-requester'], { encoding: 'utf8' }).status, 1);
});

/* ---------------- A running Loop ---------------- */

async function oauthSignIn({ base, cookie, clientId, redirectUri }) {
  const verifier = randomBytes(32).toString('base64url');
  const authUrl = new URL(`${base}/oauth/authorize`);
  for (const [key, value] of Object.entries({
    response_type: 'code', client_id: clientId, redirect_uri: redirectUri, code_challenge_method: 'S256',
    code_challenge: createHash('sha256').update(verifier, 'ascii').digest('base64url'), resource: `${base}/mcp`,
  })) authUrl.searchParams.set(key, value);
  const authRes = await fetch(authUrl, { redirect: 'manual' });
  assert.equal(authRes.status, 302);
  const txId = new URL(authRes.headers.get('location'), base).searchParams.get('loop-oauth');
  const approve = await fetch(`${base}/api/oauth/requests/${txId}/approve`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie }, body: '{}',
  });
  assert.equal(approve.status, 200, await approve.clone().text());
  const redirect = new URL((await approve.json()).redirectUrl);
  assert.equal(`${redirect.origin}${redirect.pathname}`, redirectUri, 'Loop sends the browser back to the callback of the gateway');
  const tokenRes = await fetch(`${base}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code: redirect.searchParams.get('code'), redirect_uri: redirectUri, code_verifier: verifier, client_id: clientId }),
  });
  assert.equal(tokenRes.status, 200);
  return (await tokenRes.json()).access_token;
}

test('a running Loop: each OpenClaw sender that signs in is its own restricted Agent, which the Owner can adjust', async (t) => {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'loop-openclaw-'));
  const srv = await startServer({ port: 0, dataDir, authMode: 'local-test', detectLocalAgents: false });
  t.after(async () => {
    await srv.close().catch(() => {});
    await rm(dataDir, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${srv.port}`;
  const setup = await fetch(`${base}/api/auth/setup`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: 'owner-pass-for-openclaw' }) });
  assert.equal(setup.status, 200);
  const cookie = (setup.headers.get('set-cookie') || '').split(';')[0];
  const owner = async (route, options = {}) => {
    const res = await fetch(`${base}${route}`, { ...options, headers: { Cookie: cookie, 'Content-Type': 'application/json', ...(options.headers || {}) } });
    return { status: res.status, json: await res.json().catch(() => null) };
  };
  const register = async (clientName, redirectUri) => {
    const res = await fetch(`${base}/oauth/register`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ client_name: clientName, redirect_uris: [redirectUri] }) });
    assert.equal(res.status, 201, await res.clone().text());
    return (await res.json()).client_id;
  };
  const agents = async () => (await owner('/api/agents')).json.agents;

  // The callback of a Gateway with an HTTPS gateway.publicOrigin, as checkGatewayPublicOrigin gives it.
  const { callback } = checkGatewayPublicOrigin('https://gateway.example.com');
  // Two senders: with per-requester sign-in each of them registers and signs in.
  const first = await register('OpenClaw', callback);
  const second = await register('OpenClaw', callback);
  const firstToken = await oauthSignIn({ base, cookie, clientId: first, redirectUri: callback });
  const secondToken = await oauthSignIn({ base, cookie, clientId: second, redirectUri: callback });
  assert.notEqual(firstToken, secondToken);

  let claws = (await agents()).filter((a) => a.kind === 'openclaw');
  assert.equal(claws.length, 2, 'one Agent for each sender');
  assert.notEqual(claws[0].id, claws[1].id);
  assert.deepEqual(claws.map((a) => a.name).sort(), ['OpenClaw', 'OpenClaw (2)']);
  assert.deepEqual(newOAuthAgentDefaults('openclaw'), { canManage: false, memoryAccess: 'read', noPersonalCredentials: true });
  for (const claw of claws) {
    assert.equal(claw.canManage, false);
    assert.equal(claw.memoryAccess, 'read');
    assert.equal(claw.noPersonalCredentials, true);
  }

  // Each of them is the Agent that its own key says.
  const whoami = async (token) => (await fetch(`${base}/mcp/whoami`, { headers: { Authorization: `Bearer ${token}` } })).json();
  const [me1, me2] = [await whoami(firstToken), await whoami(secondToken)];
  assert.notEqual(me1.agent.id, me2.agent.id);
  assert.deepEqual([me1.agent.kind, me2.agent.kind], ['openclaw', 'openclaw']);

  // Another app that signs in keeps the usual default.
  for (const kind of ['claude-code', 'codex', 'orca', 'hermes', 'other']) assert.equal(newOAuthAgentDefaults(kind), null, kind);
  const claudeId = await register('Claude Code', 'http://127.0.0.1:54111/cb');
  await oauthSignIn({ base, cookie, clientId: claudeId, redirectUri: 'http://127.0.0.1:54111/cb' });
  const claude = (await agents()).find((a) => a.kind === 'claude-code');
  assert.ok(claude);

  // The Owner applies a row of the sender map: a name and memoryAccess for the first sender.
  const row = resolveSenderIdentity({ senders: { '+15550100': { name: 'Ana', memoryAccess: 'none' } } }, '+15550100');
  const firstAgent = claws.find((a) => a.id === me1.agent.id);
  const patched = await owner(`/api/agents/${firstAgent.id}`, { method: 'PATCH', body: JSON.stringify({ name: row.agentName, memoryAccess: row.memoryAccess }) });
  assert.equal(patched.status, 200, JSON.stringify(patched.json));
  // The same sender signs in again: Loop keeps the choice of the Owner.
  await oauthSignIn({ base, cookie, clientId: first, redirectUri: callback });
  claws = (await agents()).filter((a) => a.kind === 'openclaw');
  assert.equal(claws.length, 2, 'a second sign-in of one sender makes no new Agent');
  assert.deepEqual(
    claws.map((a) => [a.name, a.memoryAccess]).sort(),
    [['OpenClaw (2)', 'read'], ['OpenClaw: Ana', 'none']],
  );
});

test('the documents say how to give each bot and each sender its own identity', async () => {
  const doc = await readFile(path.join(ROOT, 'docs', 'agent-identities.md'), 'utf8');
  for (const needed of [
    'oauth.identity', '"per-requester"', 'gateway.publicOrigin', 'must use HTTPS', '/oauth/mcp/callback',
    'openclaw mcp set loop', 'openclaw mcp login loop', 'newOAuthAgentDefaults',
    'an MCP server that only it gets', 'Settings → MCP servers', 'scripts/host-identities.mjs',
  ]) {
    assert.ok(doc.includes(needed), `the document has: ${needed}`);
  }
  // Each command of the document is what the code makes.
  assert.ok(doc.includes(openclawSetCommand('https://useloop.sh/mcp', 'shared')));
  assert.ok(doc.includes(openclawSetCommand('https://useloop.sh/mcp', 'key')));
  // The sender map of the document is a map that Loop accepts.
  const example = /```json\n(\{\n {2}"default"[\s\S]*?)\n```/.exec(doc)[1];
  assert.deepEqual(Object.keys(normalizeSenderMap(JSON.parse(example)).senders), ['+15550100', 'u04abcdef']);
  assertNoSecret(doc, 'the document');
  const readme = await readFile(path.join(ROOT, 'README.md'), 'utf8');
  assert.match(readme, /docs\/agent-identities\.md/);
});
