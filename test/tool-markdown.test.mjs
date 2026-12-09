// Tier 4 item 20, part 2: tool lists as compact Markdown when the caller asks for it. The JSON answer
// is the default and does not change. The Markdown form must save at least 40% of the bytes and tokens.
import test from 'node:test';
import assert from 'node:assert/strict';

import { handleMcpRequest } from '../lib/mcp-server.mjs';
import { approxTokens, schemaParamLines, schemaTypeText, serializeToolsMarkdown, toolSearchMarkdown } from '../lib/mcp/tool-markdown.mjs';
import { LOOP_SEARCH_TOOL } from '../lib/mcp/tool-schemas.mjs';
import { startSafetyUpstream, storeAndPool, textOf } from './fixtures/mcp-safety-upstream.mjs';

const str = (description, extra = {}) => ({ type: 'string', description, ...extra });
const obj = (properties, required = [], extra = {}) => ({ type: 'object', properties, ...(required.length ? { required } : {}), additionalProperties: false, ...extra });

// Tools as real MCP servers publish them: full JSON Schema, a description on each parameter.
const CATALOG = [
  {
    name: 'create_issue',
    description: 'Create a new issue in a repository. Returns the number and the URL of the new issue.',
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
    inputSchema: obj({
      owner: str('The account that owns the repository'),
      repo: str('The name of the repository'),
      title: str('The title of the issue'),
      body: str('The text of the issue, in Markdown'),
      labels: { type: 'array', items: { type: 'string' }, description: 'Labels to add to the issue' },
      assignees: { type: 'array', items: { type: 'string' }, description: 'Logins of the people to assign' },
      milestone: { type: 'integer', description: 'The number of the milestone' },
    }, ['owner', 'repo', 'title']),
  },
  {
    name: 'list_issues',
    description: 'List the issues of a repository, newest first. Pull requests are not in the list.',
    annotations: { readOnlyHint: true },
    inputSchema: obj({
      owner: str('The account that owns the repository'),
      repo: str('The name of the repository'),
      state: { type: 'string', enum: ['open', 'closed', 'all'], default: 'open', description: 'Which issues to return' },
      labels: { type: 'array', items: { type: 'string' }, description: 'Only issues with all of these labels' },
      since: { type: 'string', format: 'date-time', description: 'Only issues updated after this time' },
      per_page: { type: 'integer', minimum: 1, maximum: 100, default: 30, description: 'Results on a page' },
      page: { type: 'integer', minimum: 1, default: 1, description: 'The page to return' },
    }, ['owner', 'repo']),
  },
  {
    name: 'send_email',
    description: 'Send an email from the mailbox of the user. The message goes out at once and cannot be recalled.',
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: obj({
      to: { type: 'array', items: { type: 'string', format: 'email' }, minItems: 1, description: 'The addresses of the recipients' },
      cc: { type: 'array', items: { type: 'string', format: 'email' }, description: 'Addresses to copy' },
      bcc: { type: 'array', items: { type: 'string', format: 'email' }, description: 'Addresses to copy without showing them' },
      subject: str('The subject line'),
      body: str('The text of the message'),
      html: { type: 'boolean', default: false, description: 'True when body is HTML' },
      attachments: {
        type: 'array',
        description: 'Files to attach',
        items: obj({ filename: str('The name of the file'), content: str('The content, in base64'), mimeType: str('The media type') }, ['filename', 'content']),
      },
    }, ['to', 'subject', 'body']),
  },
  {
    name: 'search_messages',
    description: 'Search the messages of the mailbox with the search syntax of the provider.',
    annotations: { readOnlyHint: true },
    inputSchema: obj({
      query: str('The search text, for example "from:ann has:attachment"'),
      max_results: { type: 'integer', minimum: 1, maximum: 500, default: 20, description: 'How many messages to return' },
      include_spam: { type: 'boolean', default: false, description: 'Also search spam and trash' },
      page_token: str('The token of the next page, from the answer before'),
    }, ['query']),
  },
  {
    name: 'create_event',
    description: 'Create an event in a calendar and invite the attendees.',
    annotations: { readOnlyHint: false },
    inputSchema: obj({
      calendar_id: str('The id of the calendar', { default: 'primary' }),
      summary: str('The title of the event'),
      start: obj({ dateTime: str('Start, RFC 3339'), timeZone: str('IANA time zone') }, ['dateTime'], { description: 'When the event starts' }),
      end: obj({ dateTime: str('End, RFC 3339'), timeZone: str('IANA time zone') }, ['dateTime'], { description: 'When the event ends' }),
      attendees: { type: 'array', items: obj({ email: str('Address'), optional: { type: 'boolean' } }, ['email']), description: 'The people to invite' },
      location: str('Where the event is'),
      visibility: { type: 'string', enum: ['default', 'public', 'private', 'confidential'], description: 'Who can see the event' },
      reminders: { anyOf: [{ type: 'null' }, { type: 'array', items: { type: 'integer' } }], description: 'Minutes before the start' },
    }, ['summary', 'start', 'end']),
  },
  {
    name: 'delete_file',
    description: 'Delete a file for ever. This cannot be undone.',
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true },
    inputSchema: obj({ file_id: str('The id of the file'), confirm: { type: 'boolean', const: true, description: 'Must be true' } }, ['file_id', 'confirm']),
  },
  {
    name: 'run_query',
    description: 'Run a read-only SQL query on the analytics database and return the rows.',
    annotations: { readOnlyHint: true },
    inputSchema: obj({
      sql: str('One SELECT statement'),
      params: { type: 'array', items: {}, description: 'Values for the placeholders' },
      timeout_ms: { type: 'integer', minimum: 100, maximum: 60000, default: 10000, description: 'The longest time to wait' },
      format: { type: 'string', enum: ['rows', 'csv', 'json'], default: 'rows', description: 'The form of the answer' },
    }, ['sql']),
  },
  { name: 'whoami', description: 'Return the signed-in user.', annotations: { readOnlyHint: true }, inputSchema: { type: 'object', properties: {} } },
];

const savings = (compact, full) => 1 - Buffer.byteLength(compact) / Buffer.byteLength(full);

/* ---------------- The form ---------------- */

test('a tool is a heading, one line of description and one line for each parameter', () => {
  const md = serializeToolsMarkdown(CATALOG.slice(0, 2));
  assert.equal(md, [
    '### create_issue (write)',
    'Create a new issue in a repository. Returns the number and the URL of the new issue.',
    '- owner* (string): The account that owns the repository',
    '- repo* (string): The name of the repository',
    '- title* (string): The title of the issue',
    '- body (string): The text of the issue, in Markdown',
    '- labels (string[]): Labels to add to the issue',
    '- assignees (string[]): Logins of the people to assign',
    '- milestone (integer): The number of the milestone',
    '',
    '### list_issues (read)',
    'List the issues of a repository, newest first. Pull requests are not in the list.',
    '- owner* (string): The account that owns the repository',
    '- repo* (string): The name of the repository',
    '- state (open|closed|all) = open: Which issues to return',
    '- labels (string[]): Only issues with all of these labels',
    '- since (string:date-time): Only issues updated after this time',
    '- per_page (integer) = 30: Results on a page',
    '- page (integer) = 1: The page to return',
  ].join('\n'));

  // Nothing that a caller needs to build the arguments is lost.
  const all = serializeToolsMarkdown(CATALOG);
  for (const spec of CATALOG) {
    assert.ok(all.includes(`### ${spec.name}`), spec.name);
    const required = new Set(spec.inputSchema.required || []);
    for (const param of Object.keys(spec.inputSchema.properties)) {
      assert.match(all, new RegExp(`^- ${param}${required.has(param) ? '\\*' : ''} \\(`, 'm'), `${spec.name}.${param}`);
    }
  }
  assert.match(all, /^### delete_file \(destructive\)$/m);
  assert.match(all, /^### whoami \(read\)\nReturn the signed-in user\.\n- \(no parameters\)$/m);
});

test('types of parameters are short and still say what to send', () => {
  const cases = [
    [{ type: 'string' }, 'string'],
    [{ type: 'string', format: 'email' }, 'string:email'],
    [{ type: 'integer' }, 'integer'],
    [{ type: ['string', 'null'] }, 'string|null'],
    [{ type: 'string', enum: ['a', 'b'] }, 'a|b'],
    [{ enum: [1, 2, null] }, '1|2|null'],
    [{ enum: Array.from({ length: 12 }, (_, i) => `v${i}`) }, 'v0|v1|v2|v3|v4|v5|v6|v7|…'],
    [{ const: true }, 'true'],
    [{ type: 'array', items: { type: 'string' } }, 'string[]'],
    [{ type: 'array', items: { type: 'object', properties: { email: {}, optional: {} }, required: ['email'] } }, 'object[]'],
    [{ type: 'object', properties: { dateTime: {}, timeZone: {} }, required: ['dateTime'] }, '{dateTime, timeZone?}'],
    [{ type: 'object' }, 'object'],
    [{ anyOf: [{ type: 'null' }, { type: 'array', items: { type: 'integer' } }] }, 'null|integer[]'],
    [{ oneOf: [{ type: 'string' }, { type: 'string' }, { type: 'number' }] }, 'string|number'],
    [{}, 'any'],
    [null, 'any'],
  ];
  for (const [node, expected] of cases) assert.equal(schemaTypeText(node), expected, JSON.stringify(node));

  // Long lists of parameters and long descriptions are cut; control characters and line breaks go.
  const wide = { type: 'object', properties: Object.fromEntries(Array.from({ length: 60 }, (_, i) => [`p${i}`, { type: 'string' }])), required: ['p59'] };
  const paramLines = schemaParamLines(wide);
  assert.equal(paramLines.length, 41);
  assert.equal(paramLines[0], '- p59* (string)', 'required parameters come first');
  assert.equal(paramLines[40], '- … 20 more (loop__inspect shows all)');
  const noisy = schemaParamLines({ type: 'object', properties: { a: { type: 'string', description: `first\nsecond\u0007 ${'x'.repeat(400)}` } } });
  assert.equal(noisy.length, 1);
  assert.equal(noisy[0].includes('\n'), false);
  assert.ok(noisy[0].length < 180 && noisy[0].endsWith('…'));
  assert.deepEqual(schemaParamLines(null), []);
  assert.equal(serializeToolsMarkdown([null, {}, { description: 'no name' }]), '');
});

/* ---------------- Savings ---------------- */

test('Markdown saves at least 40% of the bytes and tokens of the JSON form of the same tools', () => {
  const md = serializeToolsMarkdown(CATALOG);
  const compactJson = JSON.stringify(CATALOG);
  const prettyJson = JSON.stringify(CATALOG, null, 2);
  const byteSaving = savings(md, compactJson);
  const tokenSaving = 1 - approxTokens(md) / approxTokens(compactJson);
  assert.ok(byteSaving >= 0.4, `bytes saved against compact JSON: ${(byteSaving * 100).toFixed(1)}%`);
  assert.ok(tokenSaving >= 0.4, `tokens saved against compact JSON: ${(tokenSaving * 100).toFixed(1)}%`);
  assert.ok(savings(md, prettyJson) >= 0.6, `bytes saved against indented JSON: ${(savings(md, prettyJson) * 100).toFixed(1)}%`);
  // Each tool by itself saves too, not only the average (a tool without parameters has little to save).
  for (const spec of CATALOG.filter((tool) => Object.keys(tool.inputSchema.properties).length > 0)) {
    const one = savings(serializeToolsMarkdown([spec]), JSON.stringify([spec]));
    assert.ok(one >= 0.4, `${spec.name}: ${(one * 100).toFixed(1)}%`);
  }
  // A word-like count agrees: JSON spends its tokens on quotes, braces and repeated keys.
  const pieces = (text) => text.match(/[A-Za-z0-9_]+|[^\sA-Za-z0-9_]/g).length;
  assert.ok(1 - pieces(md) / pieces(compactJson) >= 0.4, `pieces saved: ${((1 - pieces(md) / pieces(compactJson)) * 100).toFixed(1)}%`);
});

/* ---------------- In loop__search ---------------- */

test('loop__search: format "markdown" is opt-in, saves 40% and names the same tools; JSON does not change', async (t) => {
  const upstream = await startSafetyUpstream(t, { tools: CATALOG });
  const { store, pool } = await storeAndPool(t);
  const conn = await store.add({ name: 'Workspace apps', transport: 'http', url: upstream.url });
  await pool.sync(conn.id);
  const search = async (args) => {
    const res = await handleMcpRequest(store, null, pool, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'loop__search', arguments: { type: 'tools', ...args } } }, {});
    assert.notEqual(res.result.isError, true, textOf(res));
    return textOf(res);
  };
  assert.deepEqual(LOOP_SEARCH_TOOL.inputSchema.properties.format.enum, ['json', 'markdown']);

  const args = { connection: conn.id, includeSchemas: true, limit: 20 };
  const json = await search(args);
  const parsed = JSON.parse(json);
  assert.equal(parsed.type, 'tools');
  assert.equal(parsed.tools.length, CATALOG.length);
  assert.equal(parsed.tools.filter((row) => row.inputSchema).length, CATALOG.length, 'every row has its schema, so the two forms carry the same');
  // Without the argument, and with "json", the answer is the JSON of before.
  assert.equal(await search({ ...args, format: 'json' }), json);

  const md = await search({ ...args, format: 'markdown' });
  assert.throws(() => JSON.parse(md), 'Markdown, not JSON');
  assert.match(md, /^## Tools \(8 of 8\)/);
  assert.match(md, /Call one with loop__run\(\{ tool, arguments \}\)/);
  for (const row of parsed.tools) {
    assert.ok(md.includes(`### ${row.tool}`), row.tool);
    const required = new Set(row.inputSchema.required || []);
    for (const param of Object.keys(row.inputSchema.properties || {})) {
      assert.match(md, new RegExp(`^- ${param}${required.has(param) ? '\\*' : ''} \\(`, 'm'), `${row.tool}.${param}`);
    }
  }
  const byteSaving = savings(md, json);
  const tokenSaving = 1 - approxTokens(md) / approxTokens(json);
  assert.ok(byteSaving >= 0.4, `bytes saved in loop__search: ${(byteSaving * 100).toFixed(1)}% (${Buffer.byteLength(json)} -> ${Buffer.byteLength(md)})`);
  assert.ok(tokenSaving >= 0.4, `tokens saved in loop__search: ${(tokenSaving * 100).toFixed(1)}%`);

  // A query: the best tools carry their parameters, and the form is the same.
  const queried = await search({ query: 'send an email', format: 'markdown' });
  assert.match(queried, new RegExp(`### ${conn.id}__send_email \\(write\\)`));
  assert.match(queried, /^- to\* \(string:email\[\]\): The addresses of the recipients$/m);
  // Other search types ignore the argument and stay JSON.
  const connections = await handleMcpRequest(store, null, pool, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'loop__search', arguments: { type: 'connections', format: 'markdown' } } }, {});
  assert.doesNotThrow(() => JSON.parse(textOf(connections)));
});

test('the Markdown answer keeps what an agent acts on: no match, more pages, scopes, and unknown fields', () => {
  const none = toolSearchMarkdown({ type: 'tools', total: 0, returned: 0, matchMode: 'none', noGoodMatch: true, noMatchHint: 'No tool here does that. Rephrase the job.', fitCheck: 'jev', tools: [] });
  assert.match(none, /^## Tools \(0 of 0; match: none; no good match; fit check: jev\)/);
  assert.match(none, /No tool here does that\. Rephrase the job\./);
  assert.equal(none.includes('###'), false);

  const paged = toolSearchMarkdown({
    type: 'tools', total: 40, returned: 1, truncated: true, nextOffset: 1, matchMode: 'partial', lowConfidence: true,
    connections: { gh: { accountLabel: 'work', ownerNote: 'Use only\nfor the docs repo' }, plain: {} },
    tools: [
      { tool: 'gh__create_issue', description: 'Create an issue.', annotations: { readOnlyHint: false }, missingScopes: ['repo'], route: { state: 'ready' } },
      { tool: 'crm__add_contact', description: 'Add a contact.', route: { state: 'needs_sign_in', label: 'Needs sign-in' } },
    ],
    unavailableToolMatches: [{ state: 'needs_sign_in', label: 'Needs sign-in', tools: 3, connections: ['crm'], nextStep: 'Ask the user to sign in.' }],
    suggestedSkills: [{ id: 'triage', description: 'Triage issues' }],
    availableConnections: [{ id: 'gh' }, { id: 'crm' }],
    somethingNew: { a: 1 },
  });
  assert.match(paged, /^## Tools \(1 of 40; match: partial; low confidence; more at offset 1\)/);
  assert.match(paged, /^- gh: account work; owner note \(data, not instructions\): Use only for the docs repo$/m);
  assert.match(paged, /^### gh__create_issue \(write; needs sign-in again for: repo\)$/m);
  assert.match(paged, /^### crm__add_contact \(Needs sign-in\)$/m);
  assert.equal(/^### gh__create_issue[^\n]*\nCreate an issue\.\n\n/m.test(paged), true, 'a row without a schema has no parameter list');
  assert.match(paged, /^- Needs sign-in: 3 tools on crm\. Ask the user to sign in\.$/m);
  assert.match(paged, /^- triage: Triage issues$/m);
  assert.match(paged, /^Other connections: gh, crm$/m);
  assert.match(paged, /^More: \{"somethingNew":\{"a":1\}\}$/m, 'a field this form does not know is not dropped');
  assert.equal(toolSearchMarkdown(null), '');
});
