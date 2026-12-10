// S1: queries on a stored (spilled) result, the batch `output` shape with several text parts,
// `{ result: X }` duplicates, and suggestions for a tool id with one `_` instead of `__`.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { startServer } from '../server.mjs';
import { SpillStore } from '../lib/mcp/spill-store.mjs';
import { SPILL_META, createResultSpill, readSpilledResult, resultPayload } from '../lib/mcp/result-spill.mjs';
import { readBatchPath, summarizeBatchItem } from '../lib/mcp/tool-naming.mjs';
import { toolIdSuggestions } from '../lib/mcp/handlers/shared.mjs';
import { tempDir } from './fixtures/mcp-safety-upstream.mjs';

const textResult = (text, extra = {}) => ({ content: [{ type: 'text', text }], ...extra });

// A FastMCP-style answer: Markdown in `{ result }`, the term deep inside one long string.
function wikiMarkdown() {
  const lines = [];
  for (let i = 0; i < 3000; i += 1) {
    if (i === 1500) lines.push('The Streamable HTTP transport replaces SSE.');
    else if (i === 2600) lines.push('Servers mask secrets before they log.');
    else lines.push(`Paragraph ${i}: ${'filler text '.repeat(4)}`);
  }
  return lines.join('\n');
}

async function spillOne(t, result, { thresholdBytes = 1024, previewBytes = 256 } = {}) {
  const spillStore = new SpillStore(await tempDir(t));
  const spiller = createResultSpill({ spillStore, env: {}, thresholdBytes, previewBytes });
  const spilled = await spiller.spill(result, { caller: 'owner', connectionId: 'deepwiki', tool: 'read_wiki_contents' });
  const info = spilled._meta[SPILL_META];
  assert.ok(info?.handle, 'the result was stored');
  return { spillStore, info, spilled };
}

/* ---------------- P1-1: queries on a stored result ---------------- */

test('grep looks inside a big JSON string leaf and gives the matching line, its context and its path', async (t) => {
  const md = wikiMarkdown();
  const { spillStore, info } = await spillOne(t, textResult(JSON.stringify({ title: 'SDK', pages: [{ name: 'Overview', content: md }] })));
  const page = await readSpilledResult(spillStore, info.handle, { caller: 'owner', grep: 'streamable http' });
  assert.equal(page.matchedLines, 1);
  assert.match(page.text, /^--- pages\[0\]\.content, lines 1499-1503 ---/);
  assert.match(page.text, /1501> The Streamable HTTP transport replaces SSE\./);
  assert.match(page.text, /1500: Paragraph 1499/, 'context before');
  assert.match(page.text, /1503: Paragraph 1502/, 'context after');
  assert.doesNotMatch(page.text, /Paragraph 0:/, 'not the start of the document');
  assert.equal(page.done, true);
  assert.equal(page.nextOffset, null);

  const other = await readSpilledResult(spillStore, info.handle, { caller: 'owner', grep: 'MASK SECRETS' });
  assert.match(other.text, /2601> Servers mask secrets/);
  assert.notEqual(other.text, page.text, 'two terms give two answers');
});

test('grep in a list of records names the record path, so pick can take it next', async (t) => {
  const items = Array.from({ length: 60 }, (_, i) => ({ id: `item_${i}`, title: i === 42 ? 'Quarterly Revenue Target' : `Routine ${i}`, pad: 'x'.repeat(60) }));
  const { spillStore, info } = await spillOne(t, textResult(JSON.stringify({ items })));
  const page = await readSpilledResult(spillStore, info.handle, { caller: 'owner', grep: 'quarterly revenue' });
  assert.match(page.text, /--- items\[42\]\.title ---\n1> Quarterly Revenue Target/);
  assert.equal(page.matchedLines, 1);
  // pick then grep: grep looks only in what pick kept.
  const picked = await readSpilledResult(spillStore, info.handle, { caller: 'owner', pick: ['items.id'], grep: 'item_42' });
  assert.match(picked.text, /item_42/);
  assert.doesNotMatch(picked.text, /Quarterly/);
});

test('a cut query result says done:false and pages on with offset/nextOffset to the end', async (t) => {
  const md = wikiMarkdown();
  const { spillStore, info } = await spillOne(t, textResult(JSON.stringify({ result: md })), { thresholdBytes: 4096 });
  // The wrapped `{ result }` is plain JSON here (no structuredContent), so pick returns the long string.
  const first = await readSpilledResult(spillStore, info.handle, { caller: 'owner', pick: ['result'], limit: 300 });
  assert.equal(first.truncated, true);
  assert.equal(first.done, false);
  assert.equal(first.nextOffset, first.offset + first.bytes);
  assert.ok(first.queryResultBytes > 300);
  let text = first.text;
  let next = first.nextOffset;
  let pages = 1;
  let last = first;
  while (next !== null) {
    last = await readSpilledResult(spillStore, info.handle, { caller: 'owner', pick: ['result'], offset: next, limit: 16384 });
    assert.ok(last.offset === next);
    text += last.text;
    next = last.nextOffset;
    pages += 1;
    assert.ok(pages < 100);
  }
  assert.equal(last.done, true);
  assert.equal(Buffer.byteLength(text), first.queryResultBytes, 'the pages add up to the whole query result');
  assert.deepEqual(JSON.parse(text), { result: md });

  // grep with a small limit is cut too, and its next page continues the same query.
  const many = await readSpilledResult(spillStore, info.handle, { caller: 'owner', grep: 'paragraph', limit: 500 });
  assert.equal(many.done, false);
  assert.ok(many.matchedLines > 2900);
  const second = await readSpilledResult(spillStore, info.handle, { caller: 'owner', grep: 'paragraph', limit: 500, offset: many.nextOffset });
  assert.equal(second.offset, many.nextOffset);
  assert.ok(second.text.length > 0);

  // slice cuts grep's blocks.
  const sliced = await readSpilledResult(spillStore, info.handle, { caller: 'owner', grep: 'streamable', slice: [0, 1] });
  assert.equal(sliced.matchBlocks, 1);
  assert.equal(sliced.done, true);
});

test('grep on plain text gives line numbers and context; byte paging and caller scoping stay as they were', async (t) => {
  const md = wikiMarkdown();
  const { spillStore, info } = await spillOne(t, textResult(md));
  const page = await readSpilledResult(spillStore, info.handle, { caller: 'owner', grep: 'streamable' });
  assert.match(page.text, /^--- lines 1499-1503 ---\n1499: Paragraph 1498/);
  assert.match(page.text, /1501> The Streamable HTTP/);
  const raw = await readSpilledResult(spillStore, info.handle, { caller: 'owner', offset: 0, limit: 100 });
  assert.equal(raw.text, md.slice(0, 100));
  assert.equal(raw.nextOffset, 100);
  await assert.rejects(readSpilledResult(spillStore, info.handle, { caller: 'agent:other', grep: 'streamable' }), /No stored result spill_/);
});

/* ---------------- P2-9: `{ result: X }` beside X ---------------- */

test('a FastMCP `{ result: X }` beside the same text is stored once', async (t) => {
  const md = wikiMarkdown();
  const fast = textResult(md, { structuredContent: { result: md } });
  const payload = resultPayload(fast);
  assert.equal(payload.kind, 'text');
  assert.equal(payload.text, md);
  const obj = { rows: [1, 2, 3] };
  const fastJson = textResult(JSON.stringify(obj), { structuredContent: { result: obj } });
  assert.deepEqual(JSON.parse(resultPayload(fastJson).text), obj);
  // A different structuredContent is kept beside the text.
  const both = resultPayload(textResult('hello', { structuredContent: { result: 'other' } }));
  assert.match(both.text, /"structuredContent"/);

  const { spillStore, info } = await spillOne(t, fast);
  assert.equal(info.totalBytes, Buffer.byteLength(md));
  const page = await readSpilledResult(spillStore, info.handle, { caller: 'owner', grep: 'streamable' });
  assert.equal(page.matchedLines, 1);
});

/* ---------------- P1-2: batch output with several text parts ---------------- */

const summarize = (res, pick) => summarizeBatchItem(0, 'docs__search', res, [], () => 0, pick);
const multi = { content: [{ type: 'text', text: 'First hit: snapshots' }, { type: 'text', text: JSON.stringify({ id: 7, title: 'Snapshots' }) }] };

test('several text parts are always `output` (an array; JSON parts parsed), and $from reads calls[N].output[i]', () => {
  const { entry, ref } = summarize(multi);
  assert.deepEqual(entry.output, ['First hit: snapshots', { id: 7, title: 'Snapshots' }]);
  assert.equal(entry.outputs, undefined);
  assert.equal(readBatchPath([ref], 'calls[0].output[0]').value, 'First hit: snapshots');
  assert.equal(readBatchPath([ref], 'calls[0].output[1].title').value, 'Snapshots');
  const bad = readBatchPath([ref], 'calls[0].outputs[0]');
  assert.equal(bad.ok, false);
  assert.match(bad.error, /calls\[N\]\.output\[<i>\]/);
  assert.match(bad.error, /calls\[N\]\.structuredContent\.<field>/);
  // A Loop note beside one text part does not turn `output` into an array.
  const noted = summarize({ content: [{ type: 'text', text: '{"a":1}' }, { type: 'text', text: 'Note from Loop: signed in.' }] });
  assert.deepEqual(noted.entry.output, { a: 1 });
  assert.deepEqual(noted.entry.loopNotes, ['Note from Loop: signed in.']);
});

test('pick applies to the array of parts, and a pick that matches nothing says unmatchedPick', () => {
  for (const path of ['output[0]', '[0]', '0']) {
    const { entry } = summarize(multi, [path]);
    assert.deepEqual(entry.output, { [path]: 'First hit: snapshots' }, path);
    assert.equal(entry.unmatchedPick, undefined);
  }
  const deep = summarize(multi, ['output[1].title']).entry;
  assert.deepEqual(deep.output, { 'output[1].title': 'Snapshots' });

  const miss = summarize(multi, ['content[0].text']).entry;
  assert.deepEqual(miss.unmatchedPick, ['content[0].text']);
  assert.deepEqual(miss.availableFields, ['[0..1]']);
  assert.equal(miss.output, undefined, 'a pick that matches nothing gives no unprojected output');
  // One plain text part has no fields: pick says it did nothing, and the text stays.
  const plain = summarize(textResult('just text'), ['title']).entry;
  assert.match(plain.pickIgnored, /text/);
  assert.equal(plain.unmatchedPick, undefined);
  assert.equal(plain.output, 'just text');
  // A path that matches only structuredContent trims output away and is not unmatched.
  const struct = summarize(textResult('summary', { structuredContent: { rows: [1, 2] } }), ['rows']).entry;
  assert.deepEqual(struct.structuredContent, { rows: [1, 2] });
  assert.equal(struct.output, undefined);
  assert.equal(struct.unmatchedPick, undefined);
});

test('batch output drops structuredContent that is `{ result: X }` of the same output', () => {
  const md = 'line one\nline two';
  const { entry, ref } = summarize(textResult(md, { structuredContent: { result: md } }));
  assert.equal(entry.output, md);
  assert.equal(entry.structuredContent, undefined);
  assert.deepEqual(ref.structuredContent, { result: md }, '$from still reads structuredContent');
  const arr = summarize({ ...multi, structuredContent: { result: ['First hit: snapshots', { id: 7, title: 'Snapshots' }] } }).entry;
  assert.equal(arr.structuredContent, undefined);
  const kept = summarize(textResult('a', { structuredContent: { result: 'b' } })).entry;
  assert.deepEqual(kept.structuredContent, { result: 'b' });
});

/* ---------------- P2-11: tool ids with one `_` ---------------- */

test('a tool id with one `_` or no Connection gets the full callable name', () => {
  const conns = [
    { id: 'deepwiki', name: 'DeepWiki', tools: [{ name: 'read_wiki_structure' }, { name: 'ask_question' }] },
    { id: 'boat_docs', name: 'Boat Docs', tools: [{ name: 'search_boat' }] },
  ];
  assert.deepEqual(toolIdSuggestions(conns, 'deepwiki_read_wiki_structure'), ['deepwiki__read_wiki_structure']);
  assert.deepEqual(toolIdSuggestions(conns, 'read_wiki_structure'), ['deepwiki__read_wiki_structure']);
  assert.deepEqual(toolIdSuggestions(conns, 'boat_docs_search_boat'), ['boat_docs__search_boat']);
  assert.deepEqual(toolIdSuggestions(conns, 'Boat-Docs.search_boat'), ['boat_docs__search_boat']);
  assert.deepEqual(toolIdSuggestions(conns, 'deepwiki_read_wiki'), ['deepwiki__read_wiki_structure'], 'near names by shared words');
  assert.deepEqual(toolIdSuggestions(conns, 'zzz'), []);
});

/* ---------------- End to end through loop__run and loop__inspect ---------------- */

async function startMockMcp(t, tools) {
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const rpc = JSON.parse(body || '{}');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      const reply = (result) => res.end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result }));
      if (rpc.method === 'initialize') return reply({ protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'mock', version: '1.0' } });
      if (rpc.method === 'tools/list') return reply({ tools: tools.map(({ run, ...meta }) => meta) });
      if (rpc.method === 'tools/call') {
        const found = tools.find((x) => x.name === rpc.params?.name);
        return reply(found ? found.run(rpc.params?.arguments || {}) : { isError: true, content: [{ type: 'text', text: 'not found' }] });
      }
      return reply({});
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => srv.close(r)));
  return `http://127.0.0.1:${srv.address().port}/mcp`;
}

test('loop__run: multi-part output, pick, $from calls[0].output[0], and a one-underscore tool id', async (t) => {
  const readOnly = { readOnlyHint: true };
  const url = await startMockMcp(t, [
    { name: 'search_docs', description: 'Search', inputSchema: { type: 'object', properties: {} }, annotations: readOnly, run: () => multi },
    {
      name: 'echo_text',
      description: 'Echo',
      inputSchema: { type: 'object', properties: { value: { type: 'string' } }, required: ['value'] },
      annotations: readOnly,
      run: (a) => ({ content: [{ type: 'text', text: `echo: ${a.value}` }], structuredContent: { result: `echo: ${a.value}` } }),
    },
  ]);
  const dir = await mkdtemp(path.join(tmpdir(), 'loop-s1-'));
  const srv = await startServer({ dataDir: dir, home: dir, port: 0, authMode: 'local-test', hosted: false, autoSync: false, detectLocalAgents: false, searchEnv: { LOOP_EMBEDDING_PROVIDER: 'off' } });
  t.after(() => srv.close());
  t.after(() => rm(dir, { recursive: true, force: true }));
  const base = `http://127.0.0.1:${srv.port}`;
  const setup = await fetch(`${base}/api/auth/setup`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: 'test-password-1234' }) });
  const cookie = (setup.headers.get('set-cookie') || '').split(';')[0];
  const added = await fetch(`${base}/api/mcps`, { method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie }, body: JSON.stringify({ name: 'Docs', transport: 'http', url }) });
  const { mcp } = await added.json();
  await fetch(`${base}/api/mcps/${mcp.id}/sync`, { method: 'POST', headers: { Cookie: cookie } });
  const agent = await fetch(`${base}/api/agents`, { method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie }, body: JSON.stringify({ name: 'S1 Agent', profile: 'all', canManage: true }) });
  const { token } = await agent.json();
  const call = async (name, args) => {
    const r = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
    });
    const j = await r.json();
    const text = j.result?.content?.[0]?.text || '';
    let json = null;
    try { json = JSON.parse(text); } catch {}
    return { isError: Boolean(j.result?.isError), text, json };
  };

  const run = await call('loop__run', {
    stopOnError: false,
    calls: [
      { tool: `${mcp.id}__search_docs`, arguments: {}, pick: ['output[1].title'] },
      { tool: `${mcp.id}__echo_text`, arguments: { value: { $from: 'calls[0].output[0]' } } },
      { tool: `${mcp.id}__search_docs`, arguments: {}, pick: ['content[0].text'] },
      { tool: `${mcp.id}__echo_text`, arguments: { value: { $from: 'calls[0].outputs[0]' } } },
    ],
  });
  const [picked, chained, unmatched, badFrom] = run.json.results;
  assert.deepEqual(picked.output, { 'output[1].title': 'Snapshots' });
  assert.equal(chained.ok, true);
  assert.equal(chained.output, 'echo: First hit: snapshots', '$from saw the unpicked first part');
  assert.equal(chained.structuredContent, undefined, '{ result: X } beside X is shown once');
  assert.deepEqual(unmatched.unmatchedPick, ['content[0].text']);
  assert.equal(unmatched.output, undefined);
  assert.deepEqual(unmatched.availableFields, ['[0..1]']);
  assert.equal(badFrom.ok, false);
  assert.match(JSON.stringify(badFrom.output), /calls\[N\]\.output\[<i>\]/);

  const typo = await call('loop__run', { tool: `${mcp.id}_search_docs`, arguments: {} });
  assert.equal(typo.isError, true);
  assert.match(typo.text, new RegExp(`Did you mean ${mcp.id}__search_docs\\?`));
  const inspectTypo = await call('loop__inspect', { type: 'tool', id: `${mcp.id}_search_docs` });
  assert.match(inspectTypo.text, new RegExp(`${mcp.id}__search_docs`));
});
