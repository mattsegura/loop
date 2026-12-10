// The seven High faults of the review of the new design (pull requests 64 and 65), each with the test that shows it:
//   H1  "Always" for one agent opens no block and takes nothing off Guard
//   H2  a Vault PIN that is off comes back only with a fresh sign-in, and the Guard requests that wait end
//   H3  the limit of a card for each day: the amount in the arguments, and a limit that changes during a wait
//   H4  the archive of a skill link has a limit for its files and for the letters of their paths
//   H5  the file of "Your data" has no secret in bytes that are no text, and brings none back
//   H6  a version of a skill never has a key in it
//   H7  the apps of the agents of another computer are added on that computer (#add/found?device=…)
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { parseHTML } from 'linkedom';

import { centsOf } from '../lib/card-limit.mjs';
import { MemoryStore } from '../lib/memory.mjs';
import { OwnerAuth } from '../lib/owner.mjs';
import { PolicyStore } from '../lib/policies.mjs';
import { readSkillLink } from '../lib/skill-link.mjs';
import { SkillStore } from '../lib/skills.mjs';
import { closeWorkspaceDb, workspaceDbPath } from '../lib/storage/workspace-db.mjs';
import { LoopStore } from '../lib/store.mjs';
import { packData, unpackData } from '../lib/your-data.mjs';
import { startServer } from '../server.mjs';
import { addStubConnection, startStubTools } from './fixtures/stub-tools.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const KEY = `sk_live_${'51Habcdefghijklmnopqrstuv'}`; // one that Loop sees by its look
const PASSWORD = 'blue-harbor-9'; // one that only the Vault knows
const OWNER_PASSWORD = 'owner-password-1234';

async function tempDir(t, prefix = 'loop-high-') {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(async () => {
    closeWorkspaceDb(workspaceDbPath(dir));
    await rm(dir, { recursive: true, force: true });
  });
  return dir;
}

/** A Loop with a password and a Vault PIN (2468), a stub Connection, and what the owner sends. */
async function aServer(t) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'loop-high-srv-'));
  const srv = await startServer({ port: 0, dataDir, authMode: 'local-test', detectLocalAgents: false });
  t.after(async () => {
    await srv.close();
    await rm(dataDir, { recursive: true, force: true });
  });
  const base = `http://127.0.0.1:${srv.port}`;
  const setup = await fetch(`${base}/api/auth/setup`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: OWNER_PASSWORD }) });
  assert.equal(setup.status, 200);
  const headers = { 'Content-Type': 'application/json', Cookie: (setup.headers.get('set-cookie') || '').split(';')[0] };
  const owner = async (method, route, body) => {
    const res = await fetch(`${base}${route}`, { method, headers, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    return { status: res.status, json: await res.json().catch(() => null) };
  };
  assert.equal((await owner('POST', '/api/auth/vault-pin', { next: '2468' })).status, 200);
  return { base, dataDir, headers, owner };
}

const run = (base, token, id, args) => fetch(`${base}/mcp`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
  body: JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'loop__run', arguments: args } }),
}).then((res) => res.json());

/** Waits for the one request that waits for the owner. */
async function pendingApproval(owner) {
  for (let i = 0; i < 100; i += 1) {
    const { json } = await owner('GET', '/api/approvals');
    const pending = (json?.approvals || json?.pending || []).filter((a) => !a.status || a.status === 'pending');
    if (pending.length) return pending[0];
    await new Promise((done) => { setTimeout(done, 50); });
  }
  throw new Error('No request waits for the owner.');
}

/* ---------- H1 ---------- */

test('H1: "Always" for one agent takes nothing off Guard and opens no block, also when the lock comes later', async (t) => {
  const CRM = { id: 'crm', name: 'CRM', tools: [{ name: 'add_note', annotations: { readOnlyHint: false, destructiveHint: false } }] };
  const ALWAYS = { agentTools: { 'codex/crm__add_note': 'auto' } };
  const modeOf = (res) => (res.guard ? 'guard' : res.decision);
  const aStore = async (...patches) => {
    const store = new PolicyStore(await tempDir(t));
    for (const patch of patches) await store.update(patch, { ownerConfirmed: true });
    return store;
  };
  const evaluate = async (store, call = {}) => store.evaluateRun({ conn: CRM, toolName: 'add_note', agentId: 'codex', ...call });

  // The owner said "Always" for this agent, and puts the tool, its connection or everything on Guard later.
  for (const lock of [{ tools: { crm__add_note: 'guard' } }, { connections: { crm: 'guard' } }, { default: 'guard' }]) {
    const res = await evaluate(await aStore({ default: 'always_ask' }, ALWAYS, lock));
    assert.equal(modeOf(res), 'guard', JSON.stringify(lock));
    assert.ok(!res.matched.some((rule) => rule.source.startsWith('agentTool:')), 'the rule of the agent takes no part');
  }
  // A block is an argument rule: no place (a tool, a connection, the default) can hold 'deny', so no "Always" can
  // be under one. Loop keeps nothing of such a change.
  const store = await aStore(ALWAYS, { tools: { crm__add_note: 'deny' }, connections: { crm: 'deny' }, default: 'deny' });
  const kept = await store.get();
  assert.deepEqual([kept.tools, kept.connections, kept.default], [{}, {}, 'auto']);
  // The block that Loop has wins over "Always", with each place rule.
  const block = { argRules: [{ tool: 'crm__add_note', path: 'to', op: 'eq', value: 'x', decision: 'deny' }] };
  for (const place of [{}, { tools: { crm__add_note: 'always_ask' } }, { connections: { crm: 'always_ask' } }, { default: 'always_ask' }]) {
    const blocked = await aStore(ALWAYS, place, block);
    assert.equal((await evaluate(blocked, { args: { to: 'x' } })).decision, 'deny', JSON.stringify(place));
    assert.equal(modeOf(await evaluate(blocked, { args: { to: 'y' } })), 'auto', 'the block is for that argument only');
  }
  // "Always" still does its work where nothing is blocked and nothing is on Guard, for that agent only.
  for (const place of [{ tools: { crm__add_note: 'always_ask' } }, { connections: { crm: 'always_ask' } }, { default: 'always_ask' }]) {
    const open = await aStore(ALWAYS, place);
    assert.equal(modeOf(await evaluate(open)), 'auto', JSON.stringify(place));
    assert.equal(modeOf(await evaluate(open, { agentId: 'claude' })), 'always_ask');
  }
});

/* ---------- H2 ---------- */

test('H2: OwnerAuth.setPin() refuses when the PIN is off, and only resetPin() brings it back', async (t) => {
  const owner = new OwnerAuth(await tempDir(t));
  await owner.setPin('', '2468'); // the first PIN needs a session only
  assert.equal(await owner.turnPinOff('0000'), false);
  assert.equal(await owner.turnPinOff('2468'), true);
  assert.deepEqual([await owner.hasPin(), await owner.pinOff()], [false, true]);
  for (const current of ['', '2468']) {
    await assert.rejects(() => owner.setPin(current, '1111'), (err) => err.status === 403 && err.code === 'fresh_sign_in');
  }
  assert.deepEqual([await owner.hasPin(), await owner.pinOff()], [false, true], 'it stays off');
  assert.equal(await owner.verifyVault('1111'), false);
  await owner.resetPin('1357');
  assert.deepEqual([await owner.hasPin(), await owner.pinOff(), await owner.verifyVault('1357')], [true, false, true]);
});

test('H2: with the PIN off, a session alone cannot choose a new PIN; the password can, and the Guard requests that wait end', async (t) => {
  const { base, headers, owner } = await aServer(t);
  const notes = await startStubTools(t, { tools: ['send_note'] });
  const notesId = await addStubConnection(base, { Cookie: headers.Cookie }, { name: 'Notes', url: notes.url });
  const sendNote = `${notesId}__send_note`;
  assert.equal((await owner('PATCH', '/api/policies', { tools: { [sendNote]: 'guard' }, password: '2468' })).status, 200);
  const agent = await owner('POST', '/api/agents', { name: 'Helper', kind: 'codex' });
  assert.equal(agent.status, 201);

  // A request on Guard waits for the owner.
  const asked = await run(base, agent.json.token, 1, { tool: sendNote, arguments: { message: 'hello' }, waitMode: 'async' });
  const { approvalId, guard } = JSON.parse(asked.result.content[0].text);
  assert.equal(guard, true);

  assert.equal((await owner('POST', '/api/auth/vault-pin/off', { password: '2468' })).status, 200);
  // The session cookie alone: no new PIN, with or without the old one.
  for (const body of [{ next: '1111' }, { current: '2468', next: '1111' }, { next: '1111', password: 'not-the-password' }]) {
    const refused = await owner('POST', '/api/auth/vault-pin', body);
    assert.deepEqual([refused.status, refused.json?.code], [403, 'fresh_sign_in'], JSON.stringify(body));
  }
  // Guard stays closed: the yes needs a PIN, and there is none.
  assert.equal((await owner('POST', `/api/approvals/${approvalId}/approve`, { password: '1111' })).status, 409);
  assert.equal((await owner('GET', '/api/auth/status')).json.vaultPinOff, true);

  // The fresh sign-in of this Loop is its password, typed again.
  const wrong = await owner('POST', '/api/auth/vault-pin/reset', { next: '1111', password: 'not-the-password' });
  assert.deepEqual([wrong.status, wrong.json?.code], [403, 'fresh_sign_in']);
  const back = await owner('POST', '/api/auth/vault-pin/reset', { next: '1111', password: OWNER_PASSWORD });
  assert.equal(back.status, 200);
  assert.deepEqual([back.json.vaultPinSet, back.json.cancelledGuardRequests], [true, 1]);
  // The request that waited is over: the new PIN says yes to nothing from before.
  assert.notEqual((await owner('POST', `/api/approvals/${approvalId}/approve`, { password: '1111' })).status, 200);
  assert.equal(notes.calls.filter((call) => call.name === 'send_note').length, 0);
});

test('H2: the pages send a PIN that is off to Settings, and Settings asks for the fresh sign-in', async () => {
  const pin = await readFile(path.join(ROOT, 'public/ui/pin.js'), 'utf8');
  assert.match(pin, /if \(ui\.auth\.vaultPinOff\) \{\s*ui\.go\('#settings\/pin'\);/);
  const settings = await readFile(path.join(ROOT, 'public/ui/settings-security.js'), 'utf8');
  assert.match(settings, /'pin-make': async \(\) => \{\s*if \(ui\.auth\.vaultPinOff\) \{ fresh\(\); return; \}/);
  assert.match(settings, /'pin-forgot': fresh,/);
  assert.match(settings, /step\.forgot\s*\? await ui\.send\('POST', '\/api\/auth\/vault-pin\/reset'/);
});

/* ---------- H3 ---------- */

test('H3: centsOf() reads all the arguments, and knows an amount only when it is sure of it', () => {
  const cents = (args) => centsOf('create_charge', args);
  // One clear amount in dollars of the United States.
  for (const [args, want] of [
    [{ amount: '$12' }, 1200],
    [{ amount: '$12.50' }, 1250],
    [{ amount: '$1,000.50' }, 100050],
    [{ amount: 'USD 12.50' }, 1250],
    [{ amount: '12.50 USD' }, 1250],
    [{ amount: '48.00', currency: 'usd' }, 4800],
    [{ amount: 48.5, currency: 'USD' }, 4850],
    [{ amount: { value: '48.00', currency: 'USD' } }, 4800],
    [{ amount_cents: 1250, currency: 'USD' }, 1250],
    [{ payload: { order: [{ total_amount: '$7.00' }] } }, 700],
    [{ price: '$10', quantity: 1, total: '$10.00' }, 1000],
    [{ amount: '$5', tip: 0, card: '{{vault:CARD}}', payment_method: 'pm_1' }, 500],
    [{ amount: '$5', tip: false, fee: '$0.00', shipping: '0 USD' }, 500],
    [{ currency: 'USD', order: { amount: '48.00' } }, 4800],
  ]) assert.equal(cents(args), want, JSON.stringify(args));

  // Each of these asks the owner.
  for (const args of [
    // An amount with another name, beside the one that Loop reads first.
    { price: '$0.01', total_amount: '$500.00' },
    { price: '$10', quantity: 50, total: '$500' },
    { amount: '$5', tip: '$500' },
    { amount: '$5', fee_cents: 100 },
    { amount: '$5', unit_amount: 50000 },
    { amount: '$5', qty: '3' },
    // P1-21: truthy booleans, non-finite numbers, and non-zero words on money/quantity keys fail closed.
    { amount: '$5', tip: true },
    { amount: '$5', quantity: true },
    { amount: '$5', quantity: 'two' },
    { amount: '$5', tip: 'fifty dollars' },
    { amount: '$5', shipping: 'express' },
    { amount: '$5', fee: Number.NaN },
    { amount: '$5', fee: Number.POSITIVE_INFINITY },
    { amount: '$5', fee: Number.NEGATIVE_INFINITY },
    // In objects and lists, and in a text of JSON.
    { amount: '$3', body: { amount: '$900' } },
    { amount: '$3', body: { amount: '$3' } },
    { items: [{ price: '$5' }, { price: '$5' }] },
    { items: [{ price: '$5' }, { sku: 'x' }] },
    { arguments: '{"amount":"$3","total":"$900"}' },
    { tools: [{ arguments: { amount: '$3' } }, { arguments: { amount: '$900' } }] },
    // No clear form in dollars of the United States.
    { amount: '$1.000,50' },
    { amount: '$1.000' },
    { amount: '$1,00' },
    { amount: '1.000,50 USD' },
    { amount: 'CA$12.00' },
    { amount: '€12.00' },
    { amount: '$10', currency: 'CAD' },
    // P1-21: case-insensitive, conflicting, and ancestor non-USD currency keys fail closed.
    { amount: '$10', Currency: 'EUR' },
    { amount: '$10', currency_iso: 'GBP' },
    { amount: '$10', currency: 'USD', currency_code: 'EUR' },
    { currency: 'EUR', amount: { value: '48.00', currency: 'USD' } },
    { currency: 'EUR', order: { amount: '$10.00' } },
    { amount: '-$5' },
    { amount: 2000, currency: 'usd' },
    { amount: 2000 },
    { amount_cents: 1250 },
    { amount_cents: 12.5, currency: 'USD' },
    { unit_amount: 2000, currency: 'usd' },
    { amount: { id: 'price_1' } },
    { amount: ['$5'] },
    // No amount.
    {},
    null,
    { message: 'pay $5' },
    { amount: '$0.00' },
  ]) assert.equal(cents(args), null, JSON.stringify(args));

  // An object that is too deep says nothing that Loop can be sure of.
  let deep = { amount: '$5' };
  for (let i = 0; i < 12; i += 1) deep = { data: deep };
  assert.equal(cents(deep), null);
});

test('H3: a limit that the owner makes smaller during the wait for a yes counts for that call', async (t) => {
  const { base, headers, owner } = await aServer(t);
  const notes = await startStubTools(t, { tools: ['send_note'] });
  const notesId = await addStubConnection(base, { Cookie: headers.Cookie }, { name: 'Notes', url: notes.url });
  const sendNote = `${notesId}__send_note`;
  assert.equal((await owner('POST', '/api/vault', { key: 'CORP_CARD', value: '4242-secret-card', type: 'payment', dayLimit: 100 })).status, 201);
  const agent = await owner('POST', '/api/agents', { name: 'Buyer', kind: 'codex', secrets: ['CORP_CARD'] });
  assert.equal(agent.status, 201);
  const pay = (id, amount) => run(base, agent.json.token, id, { tool: sendNote, arguments: { message: 'Card {{vault:CORP_CARD}}', amount }, waitForApproval: true });

  // $60 is in the limit of $100. The call waits for the owner (a card asks).
  const waits = pay(1, '$60.00');
  const approval = await pendingApproval(owner);
  // During the wait the owner makes the limit $50.
  const smaller = await owner('PATCH', '/api/vault/CORP_CARD', { dayLimit: 50, password: '2468' });
  assert.equal(smaller.status, 200, JSON.stringify(smaller.json));
  assert.equal((await owner('POST', `/api/approvals/${approval.id}/approve`, {})).status, 200);
  const answer = await waits;
  assert.equal(answer.result.isError, true, JSON.stringify(answer.result));
  assert.match(JSON.stringify(answer.result), /pays up to \$50 each day/);
  assert.equal(notes.calls.filter((call) => call.name === 'send_note').length, 0, 'the tool did not run');
});

/* ---------- H4 ---------- */

/** One file of a tar archive. */
function tarFile(name, data = Buffer.alloc(0), kind = '0') {
  const head = Buffer.alloc(512);
  head.write(name.slice(0, 100), 0, 'utf8');
  head.write(`${data.length.toString(8).padStart(11, '0')}\0`, 124, 'ascii');
  head.write(kind, 156, 'ascii');
  const body = Buffer.alloc(Math.ceil(data.length / 512) * 512);
  data.copy(body);
  return Buffer.concat([head, body]);
}
/** GitHub, for readSkillLink(): the archive of the repository, and SKILL.md alone. */
const gitHub = (archive, skill) => ({
  createFetchForUrl: () => async (url) => {
    if (url.startsWith('https://codeload.github.com/')) return new Response(gzipSync(archive), { status: 200 });
    if (url.startsWith('https://raw.githubusercontent.com/') && url.endsWith('/SKILL.md')) return new Response(skill, { status: 200 });
    return new Response('', { status: 404 });
  },
});
const LINK = 'https://github.com/acme/skills/tree/main/skills/pdf';
const SKILL = `---\nname: pdf\ndescription: Reads a PDF file\n---\n# PDF\n${'Read the file, then say what is in it.\n'.repeat(1200)}Run scripts/run.sh at the end.\n`;

test('H4: the archive of a skill link: the skill and its files come out as before', async () => {
  const archive = Buffer.concat([
    tarFile('skills-main/README.md', Buffer.from('# Skills')),
    tarFile('skills-main/skills/pdf/scripts/run.sh', Buffer.from('echo done\n')),
    tarFile('skills-main/skills/pdf/SKILL.md', Buffer.from(SKILL)), // longer than one part of the stream
    tarFile('skills-main/skills/pdf/assets/large.bin', Buffer.alloc(70 * 1024, 1)), // too large to keep: it counts as left
    tarFile('skills-main/skills/pdf/references/more.md', Buffer.from('More.\n')),
    tarFile('skills-main/skills/other/SKILL.md', Buffer.from('---\nname: other\ndescription: Another one\n---\n# Other\n')),
    Buffer.alloc(1024),
  ]);
  const { skill } = await readSkillLink(LINK, { policy: gitHub(archive, 'not this one') });
  assert.equal(skill.called, 'pdf');
  assert.equal(skill.content, SKILL);
  assert.deepEqual(skill.files.map((file) => [file.path, file.text]), [['scripts/run.sh', 'echo done\n'], ['references/more.md', 'More.\n']]);
  assert.equal(skill.left, 1);
});

test('H4: an archive with too many files, or with paths that are too long, is not kept in memory: SKILL.md alone', async () => {
  // 60,000 empty files: under 1 MB as it comes, 30 MB of heads.
  const many = Buffer.alloc(512 * 60_001);
  for (let i = 0; i < 60_000; i += 1) {
    many.write(`skills-main/skills/pdf/f/${i}`, i * 512, 'utf8');
    many.write('00000000000\0', i * 512 + 124, 'ascii');
    many.write('0', i * 512 + 156, 'ascii');
  }
  const bomb = Buffer.concat([tarFile('skills-main/skills/pdf/SKILL.md', Buffer.from(SKILL)), many]);
  assert.ok(gzipSync(bomb).length < 1024 * 1024);
  const one = await readSkillLink(LINK, { policy: gitHub(bomb, SKILL) });
  assert.equal(one.skill.content, SKILL);
  assert.deepEqual([one.skill.files, one.skill.left], [[], null], 'null: Loop could not look in the folder');

  // 300 files, each with a path of 10,000 letters (a "pax" head gives the long path).
  const long = [];
  for (let i = 0; i < 300; i += 1) {
    const record = ` path=skills-main/skills/pdf/${'a'.repeat(10_000)}${i}\n`;
    long.push(tarFile('PaxHeader', Buffer.from(`${record.length + 5}${record}`), 'x'), tarFile('short', Buffer.alloc(70 * 1024)));
  }
  const two = await readSkillLink(LINK, { policy: gitHub(Buffer.concat([tarFile('skills-main/skills/pdf/SKILL.md', Buffer.from(SKILL)), ...long]), SKILL) });
  assert.equal(two.skill.left, null);
});

/* ---------- H5 ---------- */

async function aLoop(t) {
  const dir = await tempDir(t, 'loop-high-data-');
  const vault = { list: async () => [{ key: 'DOOR' }], known: async () => PASSWORD };
  return { dir, store: new LoopStore(dir), skillStore: new SkillStore(dir), memoryStore: new MemoryStore(dir), vault };
}

test('H5: the file of your data has no secret in bytes that are no text', async (t) => {
  const one = await aLoop(t);
  const nul = Buffer.from([0]);
  const notUtf8 = Buffer.from([0xff, 0xfe]);
  await one.skillStore.saveSkillFiles('clean', [{ path: 'SKILL.md', content: '# Clean' }, { path: 'a/pic.png', content: Buffer.from([0x89, 0, 1, 2, 3]) }]);
  await one.skillStore.saveSkillFiles('key', [{ path: 'SKILL.md', content: '# Key' }, { path: 'a/notes.bin', content: Buffer.concat([Buffer.from(`token ${KEY} `), nul]) }]);
  await one.skillStore.saveSkillFiles('door', [{ path: 'SKILL.md', content: '# Door' }, { path: 'a/door.dat', content: Buffer.concat([notUtf8, Buffer.from(`the door opens with ${PASSWORD}`)]) }]);
  await one.skillStore.saveSkillFiles('wide', [{ path: 'SKILL.md', content: '# Wide' }, { path: 'a/wide.txt', content: Buffer.from(`key: ${KEY}`, 'utf16le') }]);

  const packed = await packData(one);
  const text = JSON.stringify(packed);
  assert.deepEqual(packed.skills.map((skill) => skill.id), ['clean']);
  assert.deepEqual([...packed.leftOut].sort(), ['door', 'key', 'wide']);
  for (const secret of [KEY, PASSWORD]) {
    for (const form of [secret, Buffer.from(secret).toString('base64').replace(/=+$/, '').slice(0, -2), Buffer.from(secret, 'utf16le').toString('base64').replace(/=+$/, '').slice(0, -2)]) {
      assert.ok(!text.includes(form), `the file has ${secret} in it`);
    }
  }
  assert.deepEqual([...Buffer.from(packed.skills[0].files.find((file) => file.path === 'a/pic.png').data, 'base64')], [0x89, 0, 1, 2, 3]);
});

test('H5: a file that comes back brings no secret: not in `data`, not in a profile', async (t) => {
  const two = await aLoop(t);
  const b64 = (buffer) => Buffer.from(buffer).toString('base64');
  const came = await unpackData({
    profiles: [
      { id: 'ops', name: 'Ops', instructions: `Sign in with ${KEY}` },
      { id: 'sales', name: 'Sales', description: `The key is ${KEY}` },
      { id: 'legal', name: `Legal ${KEY}` },
      { id: 'good', name: 'Good', description: 'No secret here', instructions: 'Use {{vault:STRIPE_KEY}} for payments.' },
    ],
    skills: [
      { id: 'in-skill-md', files: [{ path: 'SKILL.md', data: b64(`# One\n${KEY}`) }] },
      { id: 'in-a-file', files: [{ path: 'SKILL.md', text: '# Two' }, { path: 'scripts/run.sh', data: b64(`curl -H "Authorization: Bearer ${KEY}"`) }] },
      { id: 'after-a-nul', files: [{ path: 'SKILL.md', text: '# Three' }, { path: 'a/notes.bin', data: b64(Buffer.concat([Buffer.from([0]), Buffer.from(KEY)])) }] },
      { id: 'text-and-data', files: [{ path: 'SKILL.md', text: `# Four\n${KEY}`, data: b64('# Four') }] },
      { id: 'good', files: [{ path: 'SKILL.md', data: b64('# Good') }, { path: 'a/pic.png', data: b64([0x89, 0, 1]) }] },
    ],
  }, two);
  assert.deepEqual([came.profiles, came.skills], [1, 1]);
  assert.deepEqual(came.skipped.map((one) => one.name).sort(), ['Ops', 'Sales', '[secret]', 'after-a-nul', 'in-a-file', 'in-skill-md', 'text-and-data'].sort());
  assert.deepEqual((await two.store.listProfileRecords()).map((profile) => profile.id).filter((id) => id !== 'all').sort(), ['good']);
  assert.deepEqual((await two.skillStore.list()).filter((skill) => skill.namespace !== 'system').map((skill) => skill.id), ['good']);
  assert.deepEqual([...await readFile(path.join(two.dir, 'skills/good/a/pic.png'))], [0x89, 0, 1]);
});

/* ---------- H6 ---------- */

test('H6: a skill with a key in it is never a version, old versions with a key go, and none comes back', async (t) => {
  const dir = await tempDir(t, 'loop-high-versions-');
  const skills = new SkillStore(dir);
  const inDb = () => JSON.stringify(skills.versions.packed('call').map((row) => JSON.parse(row.files).map((file) => Buffer.from(file.data, 'base64').toString('utf8'))));
  await skills.saveSkillMarkdown('call', { name: 'call', description: 'Calls a customer', content: '# Call\nSay hello.' });
  assert.equal((await skills.listVersions('call')).length, 1);

  // From a time before Loop looked for keys: the key is in the file, and an old version has it too.
  await writeFile(path.join(dir, 'skills/call/SKILL.md'), `---\nname: call\ndescription: Calls a customer\n---\n# Call\nUse ${KEY}`);
  skills.versions.add('call', { at: Date.now(), who: 'You', hash: 'old-hash', whole: true, files: [{ path: 'SKILL.md', data: Buffer.from(`# Call\nUse ${KEY}`).toString('base64') }] });
  const old = skills.versions.newest('call').id;
  assert.ok(inDb().includes(KEY));
  // The version with the key does not come back.
  await assert.rejects(() => skills.restoreVersion('call', old), (err) => err.status === 422 && err.code === 'SECRET_IN_SKILL');
  assert.match(await readFile(path.join(dir, 'skills/call/SKILL.md'), 'utf8'), new RegExp(KEY));

  // The list shows no version with the key, and keeps none.
  const listed = await skills.listVersions('call');
  assert.ok(!JSON.stringify(listed).includes(KEY));
  assert.ok(!inDb().includes(KEY));
  assert.equal(listed.some((version) => version.current), false, 'the skill as it is now has a key: it is no version');
  assert.equal(await skills.restoreVersion('call', old), null);

  // The key goes to the Vault, and the skill is saved with its name: no version has the key after that.
  skills.versions.add('call', { at: Date.now(), who: 'You', hash: 'old-hash-2', whole: true, files: [{ path: 'SKILL.md', data: Buffer.from(`# Call\nUse ${KEY}`).toString('base64') }] });
  await skills.saveSkillMarkdown('call', { name: 'call', description: 'Calls a customer', content: '# Call\nUse {{vault:STRIPE_KEY}}' });
  assert.ok(!inDb().includes(KEY));
  const now = await skills.listVersions('call');
  assert.equal(now[0].current, true);
  assert.match(now[0].content, /\{\{vault:STRIPE_KEY\}\}/);
  assert.ok(now.length >= 2 && now.every((version) => !version.content.includes(KEY)));
  // A version without a key comes back as before.
  const first = now.at(-1);
  assert.equal((await skills.restoreVersion('call', first.id)).id, 'call');
  assert.match(await readFile(path.join(dir, 'skills/call/SKILL.md'), 'utf8'), /Say hello\./);
});

test('H6: GET /api/skills/:id/versions covers a secret of the Vault, and the restore of a version with a key answers 422', async (t) => {
  const { dataDir, owner } = await aServer(t);
  assert.equal((await owner('POST', '/api/vault', { key: 'DOOR', value: PASSWORD })).status, 201);
  const made = await owner('POST', '/api/skills', { name: 'door', description: 'Opens the door', content: `# Door\nThe door opens with ${PASSWORD}.` });
  assert.ok(made.status === 200 || made.status === 201, JSON.stringify(made.json));
  const id = made.json.skill.id;
  const { status, json } = await owner('GET', `/api/skills/${id}/versions`);
  assert.equal(status, 200);
  assert.equal(json.versions.length, 1);
  assert.ok(!JSON.stringify(json).includes(PASSWORD));
  assert.match(json.versions[0].content, /The door opens with \[secret\]\./);

  // A version with a key, from before: it is in the database of this Loop.
  const skills = new SkillStore(dataDir);
  skills.versions.add(id, { at: Date.now() - 1000, who: 'You', hash: 'old-hash', whole: true, files: [{ path: 'SKILL.md', data: Buffer.from(`# Door\nUse ${KEY}`).toString('base64') }] });
  const old = skills.versions.withHash(id, 'old-hash');
  const refused = await owner('POST', `/api/skills/${id}/versions/${old}/restore`, {});
  assert.deepEqual([refused.status, refused.json?.code], [422, 'SECRET_IN_SKILL']);
  // A version holding a workspace Vault secret (even one not matching a key pattern) is also refused on restore.
  const vaultVer = json.versions[0].id;
  const refusedVault = await owner('POST', `/api/skills/${id}/versions/${vaultVer}/restore`, {});
  assert.deepEqual([refusedVault.status, refusedVault.json?.code], [422, 'SECRET_IN_SKILL']);
  // Undo putBack skips secret-bearing rows.
  skills.versions.putBack(id, [
    { id: 'ver_secret_row', at: Date.now(), who: 'You', hash: 'h-sec', whole: 1, bytes: 32, files: JSON.stringify([{ path: 'SKILL.md', data: Buffer.from(`Use ${KEY}`).toString('base64') }]) },
    { id: 'ver_clean_row', at: Date.now(), who: 'You', hash: 'h-ok', whole: 1, bytes: 32, files: JSON.stringify([{ path: 'SKILL.md', data: Buffer.from('# Clean').toString('base64') }]) },
  ]);
  assert.deepEqual(skills.versions.list(id).map((v) => v.id), ['ver_clean_row']);
  assert.ok(!JSON.stringify((await owner('GET', `/api/skills/${id}/versions`)).json).includes(KEY));
});

/* ---------- H7 ---------- */

test('H7: the apps of the agents of another computer: the link has the computer, and the page reads and adds there', async () => {
  const DEVICE = 'dev_0123456789abcdef';
  const THERE = `/api/connect/devices/${DEVICE}/import`;
  const { window, document } = parseHTML('<!doctype html><html><body><main></main></body></html>');
  const globals = { window, document, Element: window.Element, HTMLElement: window.HTMLElement };
  const saved = Object.keys(globals).map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]);
  for (const [name, value] of Object.entries(globals)) Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
  try {
    const { default: found, deviceOf, sourcesOf } = await import('../public/ui/add-found.js');
    const routeOf = (query) => ({ sub: 'found', path: ['found'], params: new URLSearchParams(query) });
    // Only the id of a computer of Loop makes an address.
    assert.equal(sourcesOf(DEVICE), THERE);
    assert.equal(deviceOf(routeOf(`device=${DEVICE}`)), DEVICE);
    for (const bad of ['', 'dev_123', 'dev_0123456789ABCDEF', `${DEVICE}/../x`, '../../auth/status', `${DEVICE}0`]) {
      assert.equal(deviceOf(routeOf(`device=${encodeURIComponent(bad)}`)), '', bad);
      assert.equal(sourcesOf(bad), '/api/import/sources', bad);
    }

    const answers = {
      '/api/overview': { connectDevices: [{ id: DEVICE, name: 'Studio Mac', online: true }], mcps: [] },
      // What a computer says: `kind`, and no command and no address.
      [THERE]: { sources: [{ id: 'codex', label: 'Codex', found: true, servers: [
        { key: 'codex:playwright', name: 'playwright', status: 'new', kind: 'program', agent: 'Codex' },
        { key: 'codex:linear', name: 'linear', status: 'new', kind: 'mcp', agent: 'Codex' },
      ] }] },
    };
    const loaded = [];
    const sent = [];
    const went = [];
    const said = [];
    let title = '';
    const ui = {
      auth: { signedIn: true },
      peek: (url) => answers[url],
      load: async (url, fn = () => {}) => { loaded.push(url); if (!answers[url]) throw Object.assign(new Error('This operation is only available in the local device workspace.'), { status: 403 }); fn(answers[url]); return answers[url]; },
      fresh: async (url) => answers[url],
      send: async (method, url, body) => { sent.push({ method, url, body }); return { added: [{ id: 'playwright', name: 'playwright' }, { id: 'linear', name: 'linear' }], updated: [], skipped: [] }; },
      isCurrent: () => true,
      go: (hash) => went.push(hash),
      lastPlace: () => '#agents',
      title: (text) => { title = text; },
      toast: (text, opts) => said.push([text, opts?.kind || '']),
    };

    const root = document.querySelector('main');
    await found(root, ui, routeOf(`device=${DEVICE}`));
    assert.ok(loaded.includes(THERE) && !loaded.includes('/api/import/sources'), JSON.stringify(loaded));
    assert.equal(title, 'Apps on Studio Mac');
    assert.match(root.textContent, /Two apps on Studio Mac/);
    assert.match(root.textContent, /Runs on Studio Mac\./);
    assert.ok(!/This Mac|This computer|only on your own computer/.test(root.textContent), root.textContent);

    root.querySelector('[data-act="add"]').click();
    await new Promise((done) => { setTimeout(done, 20); });
    assert.deepEqual(sent, [{ method: 'POST', url: THERE, body: { keys: ['codex:playwright', 'codex:linear'] } }], 'the computer adds them, and Loop renames nothing by their ids');
    assert.deepEqual(went, ['#agents']);
    assert.deepEqual(said, [['Two apps are in the Loop of Studio Mac now', '']]);

    // With no computer in the address, the page is of this computer, as before.
    loaded.length = 0;
    const here = document.createElement('div');
    await found(here, ui, routeOf(''));
    assert.deepEqual(loaded.filter((url) => url !== '/api/overview'), ['/api/import/sources']);
    assert.match(here.textContent, /Loop sees these only on your own computer/);
  } finally {
    for (const [name, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete globalThis[name];
    }
  }
  // The panel of a computer sends the person there with the id of that computer.
  const panel = await readFile(path.join(ROOT, 'public/ui/agents-computers.js'), 'utf8');
  assert.match(panel, /href="#add\/found\?device=\$\{encodeURIComponent\(id\)\}"/);
  assert.ok(!/href="#add\/found"/.test(panel));
});
