// R3-B: pick paths with quoted keys, picks that match nothing, pick on a text spill, an unknown spill handle,
// and how masked credentials look.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { SpillStore } from '../lib/mcp/spill-store.mjs';
import { handleMcpRequest } from '../lib/mcp-server.mjs';
import { SPILL_META, createResultSpill, readSpilledResult, scrubCredentials } from '../lib/mcp/result-spill.mjs';
import {
  applyBatchPickDetailed, applyPickToToolResult, parseBatchFieldPath, readBatchPath, summarizeBatchItem,
} from '../lib/mcp/tool-naming.mjs';
import { MASK } from '../lib/secret-refs.mjs';
import { storeAndPool, tempDir, textOf } from './fixtures/mcp-safety-upstream.mjs';

const textResult = (text, extra = {}) => ({ content: [{ type: 'text', text }], ...extra });

// An npm registry document: version numbers are keys with dots.
function registryDoc() {
  const versions = {};
  for (let i = 0; i < 40; i += 1) {
    versions[`5.${i}.0`] = { _id: `express@5.${i}.0`, dependencies: { 'body-parser': `^2.${i}.0` }, readme: 'x'.repeat(200) };
  }
  return { name: 'express', 'dist-tags': { latest: '5.39.0' }, versions };
}

async function spillOne(t, result) {
  const spillStore = new SpillStore(await tempDir(t));
  const spiller = createResultSpill({ spillStore, env: {}, thresholdBytes: 1024, previewBytes: 256 });
  const spilled = await spiller.spill(result, { caller: 'owner', connectionId: 'npm', tool: 'fetch' });
  const info = spilled._meta[SPILL_META];
  assert.ok(info?.handle, 'the result was stored');
  return { spillStore, info, spilled };
}

const summarize = (res, pick) => summarizeBatchItem(0, 'npm__fetch', res, [], () => 0, pick);

/* ---------------- P1-2: keys with dots ---------------- */

test('parseBatchFieldPath reads quoted bracket keys and says what is wrong with a bad path', () => {
  const want = ['versions', '5.3.0', 'dependencies'];
  for (const path of ['versions["5.3.0"].dependencies', '["versions"]["5.3.0"].dependencies', "versions['5.3.0'].dependencies"]) {
    assert.deepEqual(parseBatchFieldPath(path), { ok: true, parts: want }, path);
  }
  assert.deepEqual(parseBatchFieldPath("['a.b']").parts, ['a.b']);
  assert.deepEqual(parseBatchFieldPath('rows[0].n').parts, ['rows', '0', 'n']);
  assert.deepEqual(parseBatchFieldPath('rows.0.n').parts, ['rows', '0', 'n']);
  assert.deepEqual(parseBatchFieldPath('[0].id').parts, ['0', 'id']);
  assert.deepEqual(parseBatchFieldPath('a["say \\"hi\\""]').parts, ['a', 'say "hi"']);
  for (const [path, why] of [['a[x]', /brackets hold an index/], ['a["b', /no closing "/], ['a..b', /empty/], ['a["b"]c', /expected \. or \[/], ['a.__proto__', /not allowed/]]) {
    const parsed = parseBatchFieldPath(path);
    assert.equal(parsed.ok, false, path);
    assert.match(parsed.error, why, path);
  }
  assert.match(parseBatchFieldPath('a[x]').error, /Accepted forms: .*versions\["5\.3\.0"\]/);
});

test('the path that grep prints is a path that pick takes', async (t) => {
  const { spillStore, info } = await spillOne(t, textResult(JSON.stringify(registryDoc())));
  const grepped = await readSpilledResult(spillStore, info.handle, { caller: 'owner', grep: 'express@5.3.0' });
  const printed = /^--- (.+) ---$/m.exec(grepped.text)[1];
  assert.equal(printed, 'versions["5.3.0"]._id');
  const picked = await readSpilledResult(spillStore, info.handle, { caller: 'owner', pick: [printed] });
  assert.equal(picked.unmatchedPick, undefined);
  assert.deepEqual(JSON.parse(picked.text), { [printed]: 'express@5.3.0' });
  for (const path of ['versions["5.3.0"].dependencies', "versions['5.3.0'].dependencies", '["versions"]["5.3.0"].dependencies']) {
    const page = await readSpilledResult(spillStore, info.handle, { caller: 'owner', pick: [path] });
    assert.deepEqual(JSON.parse(page.text), { [path]: { 'body-parser': '^2.3.0' } }, path);
  }
});

test('$from and batch pick accept quoted keys', () => {
  const doc = registryDoc();
  const ref = { ok: true, output: doc };
  assert.equal(readBatchPath([ref], 'calls[0].output.versions["5.3.0"]._id').value, 'express@5.3.0');
  assert.equal(readBatchPath([ref], "calls[0].output['dist-tags'].latest").value, '5.39.0');
  const bad = readBatchPath([ref], 'calls[0].output.versions[5.3.0]');
  assert.equal(bad.ok, false);
  assert.match(bad.error, /brackets hold an index/);
  const { entry } = summarize(textResult(JSON.stringify(doc)), ['versions["5.3.0"].dependencies']);
  assert.deepEqual(entry.output, { 'versions["5.3.0"].dependencies': { 'body-parser': '^2.3.0' } });
});

/* ---------------- P1-2: picks that match nothing ---------------- */

test('a spill pick that matches nothing gives no page, the fields at the deepest step and a next step', async (t) => {
  const { spillStore, info } = await spillOne(t, textResult(JSON.stringify(registryDoc())));
  const miss = await readSpilledResult(spillStore, info.handle, { caller: 'owner', pick: ['versions.5.3.0.dependencies'] });
  assert.deepEqual(miss.unmatchedPick, ['versions.5.3.0.dependencies']);
  assert.equal(miss.availableAt, 'versions');
  assert.ok(miss.availableFields.includes('["5.3.0"]'), 'the key in the form pick takes');
  assert.equal(miss.text, undefined, 'no unprojected body');
  assert.equal(miss.bytes, undefined);
  assert.match(miss.nextStep, /No pick path matched/);
  assert.match(miss.nextStep, new RegExp(`id: "${info.handle}", offset: 0`));

  // A path that does not parse gives its parse error.
  const broken = await readSpilledResult(spillStore, info.handle, { caller: 'owner', pick: ['versions[5.3.0]'] });
  assert.equal(broken.text, undefined);
  assert.match(broken.pickErrors[0], /brackets hold an index.*Accepted forms/);

  // One path matches and one does not: the match, plus unmatchedPick.
  const half = await readSpilledResult(spillStore, info.handle, { caller: 'owner', pick: ['name', 'nope'] });
  assert.deepEqual(JSON.parse(half.text), { name: 'express' });
  assert.deepEqual(half.unmatchedPick, ['nope']);
});

test('a single run pick that matches nothing returns no body', () => {
  const doc = registryDoc();
  const res = applyPickToToolResult(textResult(JSON.stringify(doc), { structuredContent: doc }), ['versions.9.9.9']);
  assert.equal(res.structuredContent, undefined);
  assert.equal(res.content.length, 1);
  assert.match(res.content[0].text, /^Note from Loop: /);
  assert.ok(Buffer.byteLength(res.content[0].text) < 1024, 'no 16 KB of document');
  assert.deepEqual(res._meta.unmatchedPick, ['versions.9.9.9']);
  assert.equal(res._meta.availableAt, 'versions');
  assert.match(res._meta.nextStep, /run the tool again/);

  const half = applyPickToToolResult(textResult(JSON.stringify(doc)), ['name', 'nope']);
  assert.deepEqual(JSON.parse(half.content[0].text), { name: 'express' });
  assert.deepEqual(half._meta.unmatchedPick, ['nope']);

  // Text has no fields: the text stays and the answer says pick did nothing.
  const text = applyPickToToolResult(textResult('plain words'), ['title']);
  assert.equal(text.content[0].text, 'plain words');
  assert.match(text._meta.pickIgnored, /text/);
});

test('a batch pick that matches nothing gives no body', () => {
  const doc = registryDoc();
  const { entry } = summarize(textResult(JSON.stringify(doc)), ['versions.5.3.0']);
  assert.equal(entry.output, undefined);
  assert.deepEqual(entry.unmatchedPick, ['versions.5.3.0']);
  assert.equal(entry.availableAt, 'versions');
  assert.match(entry.nextStep, /No pick path matched/);
  const half = summarize(textResult(JSON.stringify(doc)), ['name', 'nope']).entry;
  assert.deepEqual(half.output, { name: 'express' });
  assert.deepEqual(half.unmatchedPick, ['nope']);
  const parseError = summarize(textResult(JSON.stringify(doc)), ['a[x]']).entry;
  assert.match(parseError.pickErrors[0], /brackets hold an index/);
});

test('applyBatchPickDetailed gives no value when nothing matched', () => {
  const picked = applyBatchPickDetailed({ rows: [{ id: 1, title: 'a' }] }, ['rows.nope']);
  assert.equal(picked.noMatch, true);
  assert.equal(picked.value, undefined);
  assert.equal(picked.availableAt, 'rows');
  assert.deepEqual(picked.availableFields, ['[0..0]', 'id', 'title']);
});

/* ---------------- P2-1: pick on a text spill ---------------- */

test('pick on a text spill gives no page and says the result is text', async (t) => {
  const md = Array.from({ length: 400 }, (_, i) => `Paragraph ${i} ${'words '.repeat(8)}`).join('\n');
  const { spillStore, info } = await spillOne(t, textResult(md));
  const page = await readSpilledResult(spillStore, info.handle, { caller: 'owner', pick: ['x'] });
  assert.equal(page.pickIgnored, 'this result is text: use grep, or offset and limit');
  assert.equal(page.text, undefined);
  assert.match(page.nextStep, /grep/);
});

/* ---------------- P2-8: unknown handle ---------------- */

test('an unknown handle of the right form says it expired or was never made', async (t) => {
  const { store, pool, vault, dir } = await storeAndPool(t);
  const spillStore = new SpillStore(dir);
  const call = async (args) => (await handleMcpRequest(store, vault, pool, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'loop__inspect', arguments: args } }, { spillStore })).result;
  const unknown = await call({ type: 'result', id: 'spill_deadbeef' });
  assert.equal(unknown.isError, true);
  assert.match(textOf(unknown), /No stored result spill_deadbeef\. It expired or was never made; run the tool again\./);
  const wrongForm = await call({ type: 'result', id: 'file_123' });
  assert.equal(wrongForm.isError, true);
  assert.match(textOf(wrongForm), /starts with "spill_"/);
});

/* ---------------- P2-10: masks ---------------- */

test('a masked quoted value keeps its quotes, and the header names the marker', async (t) => {
  assert.equal(scrubCredentials("privateKey: 'abcdefghijklmnopqrstuv'").text, `privateKey: '${MASK}'`);
  assert.equal(scrubCredentials('password: "abcdefghijklmnop!x"').text, `password: "${MASK}"`, 'masked whole, not up to the "!"');
  assert.equal(scrubCredentials('apiKey: `abcdefghijklmnopqrst`').text, `apiKey: \`${MASK}\``);
  assert.equal(scrubCredentials(JSON.stringify({ doc: 'client_secret: "abcdefghijklmnopq"' })).text, JSON.stringify({ doc: `client_secret: "${MASK}"` }));
  assert.equal(scrubCredentials('api_key=abcdefghijklmnopqrs&x=1').text, `api_key=${MASK}&x=1`);
  assert.equal(scrubCredentials("password: 'short'").text, "password: 'short'", 'a short sample stays');

  const big = `${'filler line\n'.repeat(200)}const cfg = { privateKey: 'abcdefghijklmnopqrstuv' };\n`;
  const { spilled } = await spillOne(t, textResult(big));
  assert.match(spilled.content[0].text, new RegExp(`1 value that looked like a credential is masked as ${MASK} \\(grep for ${MASK}`));
});
