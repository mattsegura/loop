import assert from 'node:assert/strict';
import test from 'node:test';

import { compileOpenApiSpec, importApiConnection, parseYamlOrJson } from '../lib/api-transports.mjs';

const ok = { responses: { 200: { description: 'ok' } } };
const mk = (paths, extra = {}) => ({
  openapi: '3.0.3',
  info: { title: 'T' },
  servers: [{ url: 'https://api.example.com' }],
  paths,
  ...extra,
});
const bodyOf = (content, extra = {}) => mk({ '/a': { post: { requestBody: { required: true, content, ...extra }, ...ok } } });
const firstTool = (spec, opts) => {
  const c = compileOpenApiSpec(spec, opts);
  return { c, tool: c.tools[0], op: c.operations[c.tools[0].name] };
};
const timed = (fn) => {
  const t0 = process.hrtime.bigint();
  const value = fn();
  return { value, ms: Number(process.hrtime.bigint() - t0) / 1e6 };
};
// A shared test machine runs about 4 times slower than a developer machine, and other test files run at the
// same time. These limits find a blow-up (minutes, or no end), not a slow machine.
const SLOW = 6;

// ---------------------------------------------------------------- YAML reader

test('YAML reads YAML 1.2 values: True/False/Null, numbers, and keeps timestamps and on/yes as text', () => {
  const v = parseYamlOrJson(
    'a: True\nb: FALSE\nc: Null\nd: NULL\ne: 0x1F\nf: .5\ng: 1e3\nh: +1\ni: 0o17\nj: 2015-05-05T00:00:00Z\nk: 12:30\nl: on\nm: yes\nn: 1.10\no: "1.10"\n',
  );
  assert.deepEqual(v, {
    a: true, b: false, c: null, d: null, e: 31, f: 0.5, g: 1000, h: 1, i: 15,
    j: '2015-05-05T00:00:00Z', k: '12:30', l: 'on', m: 'yes', n: 1.1, o: '1.10',
  });
  assert.deepEqual(parseYamlOrJson('a: [yes, True, 0x10]\n'), { a: ['yes', true, 16] });
});

test('YAML result is plain JSON data: no Infinity, NaN, Date, Map or other kinds of value', () => {
  const v = parseYamlOrJson('a: .inf\nb: -.inf\nc: .nan\nd: 2020-01-01\ne: [1, {f: 2}]\n');
  assert.deepEqual(v, { a: 'Infinity', b: '-Infinity', c: 'NaN', d: '2020-01-01', e: [1, { f: 2 }] });
  assert.deepEqual(JSON.parse(JSON.stringify(v)), v);
  for (const text of ['a: !!binary aGVsbG8=\n', 'a: !!set {x, y}\n', 'a: !foo bar\n', 'a: !!omap [x: 1]\n']) {
    assert.throws(() => parseYamlOrJson(text), (err) => err.code === 'YAML_UNSUPPORTED', text);
  }
  assert.deepEqual(parseYamlOrJson('a: !!str 123\n'), { a: '123' });
});

test('YAML merge keys work as a block, as a list of aliases and inside a flow mapping', () => {
  assert.deepEqual(
    parseYamlOrJson('a: &a\n  x: 1\nb: &b\n  y: 2\nc:\n  <<: [*a, *b]\n  z: 3\n').c,
    { x: 1, y: 2, z: 3 },
  );
  assert.deepEqual(parseYamlOrJson('a: &a {x: 1}\nb: {<<: *a, y: 2}\n').b, { x: 1, y: 2 });
  assert.deepEqual(parseYamlOrJson('a: &a\n  x: 1\n  y: 2\nb:\n  y: 3\n  <<: *a\n').b, { y: 3, x: 1 });
  assert.deepEqual(
    parseYamlOrJson('base: &b\n  type: string\nitems:\n  - <<: *b\n    name: a\n  - <<: *b\n    name: b\n').items,
    [{ type: 'string', name: 'a' }, { type: 'string', name: 'b' }],
  );
});

test('YAML: only the first document is read', () => {
  assert.deepEqual(parseYamlOrJson('a: 1\n---\nb: 2\n'), { a: 1 });
  assert.deepEqual(parseYamlOrJson('---\na: 1\n...\n---\nb: 2\n'), { a: 1 });
  // The rest of the file is not read, so a second document that is wrong does not matter.
  assert.deepEqual(parseYamlOrJson('a: 1\n---\n[unclosed\n'), { a: 1 });
});

test('YAML: an apostrophe or a double quote inside plain text does not stop comments or keys', () => {
  assert.deepEqual(parseYamlOrJson("k: it's fine # note\nj: 5\" pipe # note\n"), { k: "it's fine", j: '5" pipe' });
  assert.deepEqual(parseYamlOrJson("- don't: x\n- b: 1\n"), [{ "don't": 'x' }, { b: 1 }]);
  assert.deepEqual(parseYamlOrJson("/o'neil: 1\nb: 2\n"), { "/o'neil": 1, b: 2 });
});

test('YAML: quoted text that runs over several lines inside a flow collection is read as YAML reads it', () => {
  assert.deepEqual(parseYamlOrJson("k: {a: 'x\n  #y z', b: 1}\n"), { k: { a: 'x #y z', b: 1 } });
  assert.deepEqual(parseYamlOrJson('a: {d: "x\\\n  \\ y", e: 1}\n'), { a: { d: 'x y', e: 1 } });
  assert.deepEqual(parseYamlOrJson('a: {d: "<ul>\n  <li>x</li>\n\n  <li>y</li>", e: 1}\n'), { a: { d: '<ul> <li>x</li>\n<li>y</li>', e: 1 } });
  assert.deepEqual(parseYamlOrJson('- {description: max number\n    of results, in: q}\n'), [{ description: 'max number of results', in: 'q' }]);
});

test('YAML: folded text keeps its more-indented lines and block scalars keep trailing spaces', () => {
  assert.equal(parseYamlOrJson('a: >\n   x\n    y\n\n   z\n').a, 'x\n y\n\nz');
  assert.equal(parseYamlOrJson('a: |\n  x  \n  y\n').a, 'x  \ny');
  assert.equal(parseYamlOrJson('a: |+\n  x\n\n\n').a, 'x');
});

test('YAML: the keys constructor and prototype are kept, __proto__ is dropped and never changes a prototype', () => {
  const v = parseYamlOrJson('properties:\n  constructor:\n    type: string\n  prototype:\n    type: string\n  __proto__:\n    polluted: yes\n  name:\n    type: string\nf: {constructor: 1, __proto__: {z: 1}, b: 2}\n');
  assert.deepEqual(Object.keys(v.properties), ['constructor', 'prototype', 'name']);
  assert.deepEqual(Object.keys(v.f), ['constructor', 'b']);
  assert.equal(Object.getPrototypeOf(v.properties), Object.prototype);
  assert.equal({}.polluted, undefined);
  assert.equal(Object.hasOwn(v.properties, 'polluted'), false);
});

test('YAML: CR-only and CRLF line ends, a BOM, a tab-free flow mapping at the top and a bad JSON start', () => {
  assert.deepEqual(parseYamlOrJson('a: 1\rb: 2\r'), { a: 1, b: 2 });
  assert.deepEqual(parseYamlOrJson('\uFEFFa: 1\r\nb:\r\n  - x\r\n'), { a: 1, b: ['x'] });
  assert.deepEqual(parseYamlOrJson('{openapi: 3.0.0, info: {title: T}}\n'), { openapi: '3.0.0', info: { title: 'T' } });
  assert.deepEqual(parseYamlOrJson('[a, b]'), ['a', 'b']);
  assert.throws(() => parseYamlOrJson('{"a": 1,, }'), /Invalid JSON specification/);
});

test('YAML aliases: 60 uses of one anchor and a 2,000-key anchor are fine, a billion laughs stops fast', () => {
  const sixty = parseYamlOrJson(`p: &p\n  name: id\n  in: query\nl:\n${Array.from({ length: 60 }, () => '  - *p').join('\n')}\n`);
  assert.equal(sixty.l.length, 60);
  assert.deepEqual(sixty.l[59], { name: 'id', in: 'query' });
  const merged = parseYamlOrJson(`p: &p\n  name: id\nl:\n${Array.from({ length: 60 }, (_, i) => `  k${i}:\n    <<: *p`).join('\n')}\n`);
  assert.equal(merged.l.k59.name, 'id');
  const big = parseYamlOrJson(`p: &p\n${Array.from({ length: 2000 }, (_, i) => `  k${i}: 1`).join('\n')}\nl:\n  - *p\n  - *p\n  - *p\n`);
  assert.equal(Object.keys(big.l[2]).length, 2000);

  const laughs = 'a: &a [x,x,x,x,x,x,x,x,x]\n'
    + ['b:a', 'c:b', 'd:c', 'e:d', 'f:e', 'g:f', 'h:g'].map((p) => { const [n, from] = p.split(':'); return `${n}: &${n} [${Array(9).fill(`*${from}`).join(',')}]`; }).join('\n')
    + '\ni: [*h,*h,*h,*h,*h,*h,*h,*h,*h]\n';
  const { ms } = timed(() => assert.throws(() => parseYamlOrJson(laughs), (err) => err.code === 'YAML_ALIAS_BOMB'));
  assert.ok(ms < 1000 * SLOW, `a billion laughs took ${ms} ms`);

  // Four lines, 6,561 aliased nodes: refused (the existing alias-bomb test of the repo).
  assert.throws(() => parseYamlOrJson([
    'a: &a ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]',
    'b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]',
    'c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]',
    'd: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]',
  ].join('\n')), (err) => err.code === 'YAML_ALIAS_BOMB' && /alias bomb/i.test(err.message));

  const wide = `a: &a [${Array.from({ length: 5000 }, (_, i) => i).join(',')}]\nl:\n${Array.from({ length: 200 }, () => '  - *a').join('\n')}\n`;
  assert.throws(() => parseYamlOrJson(wide), (err) => err.code === 'YAML_ALIAS_BOMB');
  assert.throws(() => parseYamlOrJson('a: &a\n  b: *a\n'), (err) => err.code === 'YAML_UNSUPPORTED');
});

test('YAML: time and nesting limits (long quoted text, long flow collections, deep nesting)', () => {
  const dq = `k: "${Array.from({ length: 60000 }, (_, i) => `word${i}`).join('\n  ')}"\n`;
  let r = timed(() => parseYamlOrJson(dq));
  assert.ok(r.ms < 2000 * SLOW, `multi-line quoted text took ${r.ms} ms`);
  assert.ok(r.value.k.startsWith('word0 word1'));

  const flow = `k: [\n${Array.from({ length: 40000 }, (_, i) => `  ${i},`).join('\n')}\n]\n`;
  r = timed(() => parseYamlOrJson(flow));
  assert.ok(r.ms < 2000 * SLOW, `multi-line flow sequence took ${r.ms} ms`);
  assert.equal(r.value.k.length, 40000);

  const seq = Array.from({ length: 30000 }, (_, i) => `- a: ${i}\n  b: x`).join('\n');
  r = timed(() => parseYamlOrJson(seq));
  assert.ok(r.ms < 2000 * SLOW, `a long sequence of mappings took ${r.ms} ms`);

  // Deep nesting: an error and never a stack overflow of the process.
  for (const deep of ['k: ' + '['.repeat(50000) + ']'.repeat(50000) + '\n', '- '.repeat(50000) + 'x\n']) {
    assert.throws(() => parseYamlOrJson(deep), (err) => err.code === 'YAML_UNSUPPORTED');
  }
  // 16 levels of inline schema (it was the limit of the old reader) and more are read.
  const levels = (n) => `${Array.from({ length: n }, (_, i) => `${' '.repeat(i * 2)}k:`).join('\n')} 1\n`;
  assert.ok(parseYamlOrJson(levels(60)));
  const nested = (n) => {
    let y = 'a:\n';
    for (let i = 0; i < n; i += 1) y += `${' '.repeat((i + 1) * 4)}properties:\n${' '.repeat((i + 1) * 4 + 2)}n:\n`;
    return `${y}${' '.repeat((n + 1) * 4)}type: string\n`;
  };
  assert.ok(parseYamlOrJson(nested(30)));
});

// ---------------------------------------------------------------- compiler: schemas

test('compiler: schemas that refer to each other stay small and quick (cycles, node budget, size cap)', () => {
  const build = (ns, np, nops) => {
    const schemas = {};
    for (let i = 0; i < ns; i += 1) {
      const props = {};
      for (let j = 0; j < np; j += 1) props[`p${j}`] = { $ref: `#/components/schemas/S${(i + j + 1) % ns}` };
      schemas[`S${i}`] = { type: 'object', properties: props };
    }
    const paths = {};
    for (let k = 0; k < nops; k += 1) {
      paths[`/r${k}`] = { post: { operationId: `op${k}`, requestBody: { content: { 'application/json': { schema: { $ref: `#/components/schemas/S${k % ns}` } } } }, ...ok } };
    }
    return mk(paths, { components: { schemas } });
  };
  for (const [ns, np] of [[10, 10], [20, 12], [30, 40]]) {
    const { value, ms } = timed(() => compileOpenApiSpec(build(ns, np, 1)));
    assert.ok(ms < 1000 * SLOW, `${ns}x${np} took ${ms} ms`);
    assert.ok(JSON.stringify(value.tools[0]).length < 60000, `${ns}x${np}: tool is ${JSON.stringify(value.tools[0]).length} bytes`);
  }
  const r = timed(() => compileOpenApiSpec(build(30, 40, 200)));
  assert.ok(r.ms < 4000 * SLOW, `200 operations took ${r.ms} ms`);
  assert.ok(JSON.stringify(r.value.tools).length < 200 * 60000);

  const { tool } = firstTool(mk({ '/a': { post: { requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/Node' } } } }, ...ok } } }, {
    components: { schemas: { Node: { type: 'object', properties: { value: { type: 'string' }, parent: { $ref: '#/components/schemas/Node' }, kids: { type: 'array', items: { $ref: '#/components/schemas/Node' } } } } } },
  }));
  const body = tool.inputSchema.properties.body;
  assert.equal(body.properties.value.type, 'string');
  assert.equal(body.properties.parent.type, 'object');
  assert.match(body.properties.parent.description, /circular/);
  assert.equal(body.properties.parent.properties, undefined);
  assert.equal(body.properties.kids.items.type, 'object');
});

test('compiler: keeps format, default, limits, pattern, const, nullable and additionalProperties', () => {
  const { tool } = firstTool(bodyOf({
    'application/json': {
      schema: {
        type: 'object',
        properties: {
          a: { type: 'string', nullable: true },
          b: { type: ['string', 'null'] },
          c: { type: ['string', 'integer'] },
          e: { const: 'x' },
          n: { const: 5 },
          f: { enum: ['a', null] },
          g: { type: 'object', additionalProperties: { type: 'string' } },
          h: { type: 'string', format: 'date-time', default: 'now', minLength: 2, maxLength: 9, pattern: '^a' },
          i: { type: 'integer', minimum: 1, maximum: 5, default: 3 },
          j: { enum: [1, 2, 3] },
          k: { type: 'string', deprecated: true, description: 'Old' },
        },
      },
    },
  }));
  const p = tool.inputSchema.properties.body.properties;
  assert.deepEqual([p.a.type, p.a.nullable], ['string', true]);
  assert.deepEqual([p.b.type, p.b.nullable], ['string', true]);
  assert.deepEqual(p.c.type, ['string', 'integer']);
  assert.deepEqual([p.e.type, p.e.const], ['string', 'x']);
  assert.deepEqual([p.n.type, p.n.const], ['integer', 5]);
  assert.deepEqual([p.f.type, p.f.nullable, p.f.enum], ['string', true, ['a', null]]);
  assert.equal(p.g.additionalProperties.type, 'string');
  assert.deepEqual([p.h.format, p.h.default, p.h.minLength, p.h.maxLength, p.h.pattern], ['date-time', 'now', 2, 9, '^a']);
  assert.deepEqual([p.i.minimum, p.i.maximum, p.i.default], [1, 5, 3]);
  assert.equal(p.j.type, 'integer');
  assert.match(p.k.description, /Deprecated/);
  assert.match(p.k.description, /Old/);
});

test('compiler: when properties are cut at 50 the required ones stay and the description says how many are left out', () => {
  const props = Object.fromEntries(Array.from({ length: 60 }, (_, i) => [`p${i}`, { type: 'string' }]));
  const { tool } = firstTool(bodyOf({ 'application/json': { schema: { type: 'object', required: ['p55', 'p0'], properties: props } } }));
  const body = tool.inputSchema.properties.body;
  assert.equal(Object.keys(body.properties).length, 50);
  assert.ok('p55' in body.properties);
  assert.deepEqual(body.required, ['p55', 'p0']);
  assert.match(body.description, /10 more properties/);
  // The same through allOf.
  const mkProps = (n, o) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`${o}${i}`, { type: 'string' }]));
  const all = firstTool(bodyOf({ 'application/json': { schema: { allOf: [{ type: 'object', properties: mkProps(40, 'a') }, { type: 'object', required: ['b39'], properties: mkProps(40, 'b') }] } } })).tool.inputSchema.properties.body;
  assert.equal(Object.keys(all.properties).length, 50);
  assert.ok('b39' in all.properties);
  assert.deepEqual(all.required, ['b39']);
  assert.match(all.description, /30 more properties/);
});

test('compiler: readOnly properties are not required in a request body', () => {
  const { tool } = firstTool(bodyOf({ 'application/json': { schema: { type: 'object', required: ['id', 'n'], properties: { id: { type: 'integer', readOnly: true }, n: { type: 'string' } } } } }));
  assert.deepEqual(tool.inputSchema.properties.body.required, ['n']);
});

test('compiler: $ref pointers are percent-decoded; a $ref outside the document gives a stand-in and a warning', () => {
  const spec = mk({
    '/a': {
      get: {
        parameters: [
          { $ref: '#/components/parameters/My%20Param' },
          { $ref: 'other.yaml#/components/parameters/P' },
          { name: 'ext', in: 'query', schema: { $ref: 'https://x.example/s.json' } },
        ],
        ...ok,
      },
      post: { requestBody: { content: { 'application/json': { schema: { $ref: 'models.yaml#/Pet' } } } }, ...ok },
    },
  }, { components: { parameters: { 'My Param': { name: 'p', in: 'query', schema: { type: 'string' } } } } });
  const c = compileOpenApiSpec(spec);
  const get = c.tools.find((t) => t.name === 'get_a');
  assert.deepEqual(Object.keys(get.inputSchema.properties), ['p', 'ext']);
  assert.equal(get.inputSchema.properties.ext.type, 'string');
  assert.match(get.inputSchema.properties.ext.description, /outside this document/);
  const post = c.tools.find((t) => t.name === 'post_a');
  assert.equal(post.inputSchema.properties.body.type, 'object');
  assert.match(post.inputSchema.properties.body.description, /outside this document/);
  assert.ok(c.warnings.some((w) => /models\.yaml/.test(w)));
  assert.ok(c.warnings.some((w) => /other\.yaml/.test(w)));
});

test('compiler: a key named __proto__ in a JSON spec never reaches a prototype', () => {
  const spec = JSON.parse('{"openapi":"3.0.0","info":{"title":"T"},"paths":{"/a":{"post":{"parameters":[{"name":"__proto__","in":"query","schema":{"type":"string"}}],"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"__proto__":{"type":"string"},"ok":{"type":"string"}}}}}},"responses":{}}}}}');
  const c = compileOpenApiSpec(spec);
  const props = c.tools[0].inputSchema.properties;
  assert.deepEqual(Object.keys(props), ['body']);
  assert.deepEqual(Object.keys(props.body.properties), ['ok']);
  assert.equal(Object.getPrototypeOf(props), Object.prototype);
  assert.equal(Object.getPrototypeOf(props.body.properties), Object.prototype);
  assert.equal({}.type, undefined);
});

// ---------------------------------------------------------------- compiler: bodies and parameters

test('compiler: the request body type is chosen by order, and a body without a schema still gives body', () => {
  const schema = { type: 'object', properties: { id: { type: 'integer' } } };
  const cases = [
    [{ 'application/json; charset=utf-8': { schema } }, undefined],
    [{ 'application/vnd.api+json': { schema } }, 'application/vnd.api+json'],
    [{ 'application/x-www-form-urlencoded': { schema } }, 'application/x-www-form-urlencoded'],
    [{ 'multipart/form-data': { schema } }, 'multipart/form-data'],
    [{ 'application/octet-stream': { schema: { type: 'string', format: 'binary' } } }, 'application/octet-stream'],
    [{ 'text/plain': { schema: { type: 'string' } } }, 'text/plain'],
    [{ 'application/xml': { schema } }, 'application/xml'],
    [{ '*/*': { schema } }, undefined],
    [{ 'application/*+json': { schema } }, undefined],
    [{ 'multipart/form-data': { schema }, 'application/x-www-form-urlencoded': { schema }, 'application/json': { schema } }, undefined],
    [{ 'text/plain': { schema: { type: 'string' } }, 'multipart/form-data': { schema }, 'application/x-www-form-urlencoded': { schema } }, 'application/x-www-form-urlencoded'],
    [{ 'text/plain': { schema: { type: 'string' } }, 'multipart/form-data': { schema } }, 'multipart/form-data'],
    [{ 'application/xml': { schema }, 'application/vnd.x+json': { schema } }, 'application/vnd.x+json'],
  ];
  for (const [content, expected] of cases) {
    const { tool, op } = firstTool(bodyOf(content));
    const label = Object.keys(content).join(' | ');
    assert.equal(op.hasBody, true, label);
    assert.ok(tool.inputSchema.properties.body, label);
    assert.equal(op.bodyContentType, expected, label);
    assert.equal(Object.hasOwn(op, 'bodyContentType'), expected !== undefined, label);
    assert.deepEqual(tool.inputSchema.required, ['body'], label);
  }
  const noSchema = firstTool(bodyOf({ 'application/json': { example: { a: 1 } } }));
  assert.equal(noSchema.op.hasBody, true);
  assert.equal(noSchema.tool.inputSchema.properties.body.type, 'object');
  const text = firstTool(bodyOf({ 'text/plain': {} }));
  assert.equal(text.tool.inputSchema.properties.body.type, 'string');
  assert.equal(text.op.bodyContentType, 'text/plain');
});

test('compiler: Swagger 2 formData parameters become the body object, and cookie parameters are left out', () => {
  const swagger = (parameters, extra = {}) => ({
    swagger: '2.0', info: { title: 'S' }, host: 'h.example.com', basePath: '/v1', schemes: ['https'],
    paths: { '/up': { post: { parameters, responses: { 200: { description: 'ok' } }, ...extra } } },
  });
  const file = firstTool(swagger([{ name: 'file', in: 'formData', type: 'file', required: true }, { name: 'note', in: 'formData', type: 'string', description: 'N' }]));
  assert.equal(file.op.hasBody, true);
  assert.equal(file.op.bodyContentType, 'multipart/form-data');
  assert.deepEqual(Object.keys(file.tool.inputSchema.properties), ['body']);
  assert.deepEqual(Object.keys(file.tool.inputSchema.properties.body.properties), ['file', 'note']);
  assert.deepEqual(file.tool.inputSchema.properties.body.required, ['file']);
  assert.equal(file.tool.inputSchema.properties.body.properties.note.description, 'N');
  assert.deepEqual(file.tool.inputSchema.required, ['body']);

  const form = firstTool(swagger([{ name: 'a', in: 'formData', type: 'string' }]));
  assert.equal(form.op.bodyContentType, 'application/x-www-form-urlencoded');
  const consumes = firstTool(swagger([{ name: 'a', in: 'formData', type: 'string' }], { consumes: ['multipart/form-data'] }));
  assert.equal(consumes.op.bodyContentType, 'multipart/form-data');

  const cookie = firstTool(mk({ '/a': { get: { parameters: [{ name: 'sid', in: 'cookie', required: true, schema: { type: 'string' } }, { name: 'q', in: 'query', schema: { type: 'string' } }], ...ok } } }));
  assert.deepEqual(Object.keys(cookie.tool.inputSchema.properties), ['q']);
  assert.equal(cookie.tool.inputSchema.required, undefined);
});

test('compiler: parameters are de-duplicated by (in, name) and the operation entry wins', () => {
  const { tool, op } = firstTool(mk({
    '/a': {
      parameters: [{ name: 'limit', in: 'query', required: true, schema: { type: 'integer', maximum: 10 } }, { name: 'X-Id', in: 'header', schema: { type: 'string' } }],
      get: { parameters: [{ name: 'limit', in: 'query', required: false, schema: { type: 'string' } }, { name: 'X-Id', in: 'query', schema: { type: 'string' } }], ...ok },
    },
  }));
  assert.deepEqual(op.queryParams, ['limit', 'X-Id']);
  assert.deepEqual(op.headerParams, ['X-Id']);
  assert.equal(tool.inputSchema.properties.limit.type, 'string');
  assert.equal(tool.inputSchema.required, undefined);
});

test('compiler: a path placeholder that no parameter declares becomes a required text path parameter', () => {
  const { tool, op } = firstTool(mk({ '/a/{id}/b/{x}': { get: { parameters: [{ name: 'x', in: 'path', required: true, schema: { type: 'integer' } }], ...ok } } }));
  assert.deepEqual(op.pathParams, ['x', 'id']);
  assert.equal(tool.inputSchema.properties.id.type, 'string');
  assert.equal(tool.inputSchema.properties.x.type, 'integer');
  assert.deepEqual(tool.inputSchema.required, ['x', 'id']);
});

test('compiler: query styles for array and object parameters, and Swagger 2 collectionFormat', () => {
  const { op } = firstTool(mk({
    '/a': {
      get: {
        parameters: [
          { name: 'a', in: 'query', schema: { type: 'array', items: { type: 'string' } } },
          { name: 'b', in: 'query', style: 'form', explode: false, schema: { type: 'array', items: { type: 'integer' } } },
          { name: 'c', in: 'query', style: 'pipeDelimited', schema: { type: 'array', items: { type: 'string' } } },
          { name: 'd', in: 'query', style: 'spaceDelimited', explode: false, schema: { type: 'array', items: { type: 'string' } } },
          { name: 'e', in: 'query', style: 'deepObject', schema: { type: 'object', properties: { x: { type: 'string' } } } },
          { name: 'f', in: 'query', schema: { type: 'string' } },
        ],
        ...ok,
      },
    },
  }));
  assert.deepEqual(op.queryStyles, {
    a: { style: 'form', explode: true },
    b: { style: 'form', explode: false },
    c: { style: 'pipeDelimited', explode: false },
    d: { style: 'spaceDelimited', explode: false },
    e: { style: 'deepObject', explode: true },
  });
  const sw = firstTool({
    swagger: '2.0', info: { title: 'S' }, host: 'h',
    paths: { '/p': { get: { parameters: ['csv', 'multi', 'ssv', 'pipes'].map((cf) => ({ name: cf, in: 'query', type: 'array', items: { type: 'string' }, collectionFormat: cf })).concat([{ name: 'plain', in: 'query', type: 'string' }]), responses: {} } } },
  });
  assert.deepEqual(sw.op.queryStyles, {
    csv: { style: 'form', explode: false },
    multi: { style: 'form', explode: true },
    ssv: { style: 'spaceDelimited', explode: false },
    pipes: { style: 'pipeDelimited', explode: false },
  });
  assert.equal(firstTool(mk({ '/a': { get: { parameters: [{ name: 'f', in: 'query', schema: { type: 'string' } }], ...ok } } })).op.queryStyles, undefined);
});

// ---------------------------------------------------------------- compiler: result fields

test('compiler: omittedOperations counts the operations over the cap and a warning says so', () => {
  const paths = {};
  for (let i = 0; i < 250; i += 1) paths[`/r${i}`] = { get: { operationId: `get${i}`, ...ok }, post: { operationId: `post${i}`, ...ok } };
  const c = compileOpenApiSpec(mk(paths));
  assert.equal(c.tools.length, 200);
  assert.equal(c.omittedOperations, 300);
  assert.ok(c.warnings.some((w) => /300 operations/.test(w)));
  const small = compileOpenApiSpec(mk({ '/a': { get: ok } }));
  assert.equal(small.omittedOperations, 0);
  assert.deepEqual(small.warnings, []);
  assert.deepEqual(small.securityHints, []);
});

test('compiler: server variables use their defaults; other servers are named in warnings', () => {
  const vars = compileOpenApiSpec(mk({ '/a': { get: ok } }, {
    servers: [{ url: 'https://{region}.api.example.com/{v}', variables: { region: { default: 'us' }, v: { default: 'v1' } } }],
  }));
  assert.equal(vars.baseUrl, 'https://us.api.example.com/v1');
  const enumOnly = compileOpenApiSpec(mk({ '/a': { get: ok } }, { servers: [{ url: 'https://{r}.x.example', variables: { r: { enum: ['eu', 'us'] } } }] }));
  assert.equal(enumOnly.baseUrl, 'https://eu.x.example');
  assert.throws(
    () => compileOpenApiSpec(mk({ '/a': { get: ok } }, { servers: [{ url: 'https://{r}.x.example' }] })),
    (err) => err.code === 'OPENAPI_SERVER_VARIABLE' && /\{r\}/.test(err.message),
  );

  const opLevel = compileOpenApiSpec(mk({
    '/a': { get: { servers: [{ url: 'https://other.example.com/' }], ...ok }, servers: [{ url: 'https://path.example.com' }], post: ok },
    '/b': { servers: [{ url: 'https://api.example.com/' }], get: ok },
  }));
  assert.equal(opLevel.baseUrl, 'https://api.example.com');
  assert.equal(opLevel.warnings.filter((w) => /other\.example\.com/.test(w)).length, 1);
  assert.equal(opLevel.warnings.filter((w) => /path\.example\.com/.test(w)).length, 1);
  assert.ok(!opLevel.warnings.some((w) => /\/b/.test(w)));
});

test('compiler: securityHints from OpenAPI 3 securitySchemes and Swagger 2 securityDefinitions', () => {
  const c = compileOpenApiSpec(mk({ '/a': { get: ok } }, {
    components: {
      securitySchemes: {
        q: { type: 'apiKey', in: 'query', name: 'api_key' },
        h: { type: 'apiKey', in: 'header', name: 'X-Key' },
        k: { type: 'apiKey', in: 'cookie', name: 'sid' },
        b: { type: 'http', scheme: 'Bearer' },
        ba: { type: 'http', scheme: 'basic' },
        o: { type: 'oauth2', flows: {} },
        i: { type: 'openIdConnect', openIdConnectUrl: 'https://x.example/.well-known' },
        bad: { type: 'apiKey', in: 'body', name: 'x' },
      },
    },
    security: [{ h: [] }],
  }));
  assert.deepEqual(c.securityHints[0], { type: 'apiKey', in: 'header', name: 'X-Key' });
  assert.deepEqual(c.securityHints.slice().sort((x, y) => JSON.stringify(x).localeCompare(JSON.stringify(y))), [
    { type: 'apiKey', in: 'cookie', name: 'sid' },
    { type: 'apiKey', in: 'header', name: 'X-Key' },
    { type: 'apiKey', in: 'query', name: 'api_key' },
    { type: 'http', scheme: 'basic' },
    { type: 'http', scheme: 'bearer' },
    { type: 'oauth2' },
    { type: 'openIdConnect' },
  ].sort((x, y) => JSON.stringify(x).localeCompare(JSON.stringify(y))));
  const sw = compileOpenApiSpec({
    swagger: '2.0', info: { title: 'S' }, host: 'h',
    securityDefinitions: { a: { type: 'basic' }, b: { type: 'apiKey', in: 'header', name: 'Authorization' }, c: { type: 'oauth2', flow: 'implicit' } },
    paths: { '/p': { get: { responses: {} } } },
  });
  assert.deepEqual(sw.securityHints, [{ type: 'http', scheme: 'basic' }, { type: 'apiKey', in: 'header', name: 'Authorization' }, { type: 'oauth2' }]);
});

test('compiler: names fall back to method and path when the id has no ASCII letters, and stay stable otherwise', () => {
  const c = compileOpenApiSpec(mk({
    '/users/{id}': { get: { operationId: '获取用户', ...ok } },
    '/b': { get: { operationId: '取得', ...ok }, post: { operationId: 'createThing', ...ok } },
    '/c': { get: { operationId: 'x', ...ok }, put: { operationId: 'x', ...ok } },
  }));
  assert.deepEqual(c.tools.map((t) => t.name), ['get_users_id', 'get_b', 'creatething', 'x', 'x_2']);
});

test('compiler: deprecated operations carry a note, and a very nested schema keeps its real type', () => {
  const c = compileOpenApiSpec(mk({ '/a': { get: { deprecated: true, summary: 'Old one', ...ok } } }));
  assert.match(c.tools[0].description, /^\[Deprecated\] Old one/);
  let leaf = { type: 'string' };
  for (let i = 0; i < 9; i += 1) leaf = { type: 'object', properties: { n: leaf } };
  const { tool } = firstTool(bodyOf({ 'application/json': { schema: leaf } }));
  let node = tool.inputSchema.properties.body;
  let depth = 0;
  while (node.properties) { node = node.properties.n; depth += 1; }
  assert.equal(node.type, 'object');
  assert.match(node.description, /too deep/);
  assert.ok(depth >= 6);
});

// ---------------------------------------------------------------- the base address of the connection

test('server address: variables, an address relative to the spec document, and Swagger 2 basePath with no host', () => {
  const paths = { '/x': { get: { operationId: 'getX', ...ok } } };
  const withVars = compileOpenApiSpec({
    openapi: '3.0.0',
    servers: [{ url: 'https://{region}.api.example.com/{version}', variables: { region: { default: 'eu' }, version: { enum: ['v2', 'v3'] } } }],
    paths,
  });
  assert.equal(withVars.baseUrl, 'https://eu.api.example.com/v2');

  // A variable that stays in the base address makes each call fail, so it is an error and not a warning.
  assert.throws(
    () => compileOpenApiSpec({ openapi: '3.0.0', servers: [{ url: 'https://{tenant}.example.com' }], paths }),
    (err) => err.code === 'OPENAPI_SERVER_VARIABLE' && err.status === 400 && /\{tenant\} with no default/.test(err.message),
  );
  // The server of one operation is not the base address: it stays a warning.
  const opServer = compileOpenApiSpec(mk({ '/x': { get: { operationId: 'getX', servers: [{ url: 'https://{t}.other.example.com' }], ...ok } } }));
  assert.equal(opServer.baseUrl, 'https://api.example.com');
  assert.ok(opServer.warnings.some((w) => /variable \{t\} with no default/.test(w)));

  const from = { fallbackBaseUrl: 'https://docs.example.com', specUrl: 'https://docs.example.com/api/spec.yaml' };
  const rel = (url) => compileOpenApiSpec({ openapi: '3.0.0', servers: [{ url }], paths }, from).baseUrl;
  assert.equal(rel('./v2'), 'https://docs.example.com/api/v2');
  assert.equal(rel('v2'), 'https://docs.example.com/api/v2');
  assert.equal(rel('../v2'), 'https://docs.example.com/v2');
  assert.equal(rel('/v2'), 'https://docs.example.com/v2');
  assert.equal(rel('/'), 'https://docs.example.com');
  // With no spec address (a pasted spec) the address that the owner gave is the start point.
  assert.equal(
    compileOpenApiSpec({ openapi: '3.0.0', servers: [{ url: '/v2' }], paths }, { fallbackBaseUrl: 'https://api.example.com/base' }).baseUrl,
    'https://api.example.com/v2',
  );
  assert.equal(compileOpenApiSpec({ openapi: '3.0.0', paths }, from).baseUrl, 'https://docs.example.com');

  const swagger = (extra) => compileOpenApiSpec({ swagger: '2.0', paths, ...extra }, { fallbackBaseUrl: 'https://api.example.com', specUrl: 'https://api.example.com/swagger.json' }).baseUrl;
  assert.equal(swagger({ basePath: '/v1' }), 'https://api.example.com/v1');
  assert.equal(swagger({ host: 'h.example.com', basePath: '/v1' }), 'https://h.example.com/v1');
  // A basePath cannot name another host.
  assert.equal(swagger({ basePath: '//other.example.net/v1' }), 'https://api.example.com');
  assert.equal(swagger({}), 'https://api.example.com');
});

test('import: a spec address that redirects gives the new address, and Loop does not follow it', async () => {
  let fetches = 0;
  const answer = (location) => async () => {
    fetches += 1;
    return new Response('', { status: 301, headers: location ? { Location: location } : {} });
  };
  await assert.rejects(
    importApiConnection({ kind: 'openapi', url: 'https://api.example.com/openapi.json', fetchImpl: answer('/v2/openapi.json?token=abc123') }),
    (err) => err.code === 'OPENAPI_SPEC_REDIRECT'
      && err.message.includes('https://api.example.com/v2/openapi.json')
      && !err.message.includes('abc123'),
  );
  assert.equal(fetches, 1);
  await assert.rejects(
    importApiConnection({ kind: 'openapi', url: 'https://api.example.com/openapi.json', fetchImpl: answer('') }),
    (err) => err.code === 'OPENAPI_SPEC_REDIRECT' && /gives no address/.test(err.message),
  );
  await assert.rejects(
    importApiConnection({ kind: 'openapi', url: 'https://api.example.com/openapi.json', fetchImpl: answer('javascript:alert(1)') }),
    (err) => err.code === 'OPENAPI_SPEC_REDIRECT' && !/javascript/.test(err.message),
  );
});

test('import: a fetched spec resolves a relative server address from the spec address', async () => {
  const spec = JSON.stringify({ openapi: '3.0.0', info: { title: 'Rel' }, servers: [{ url: './v2' }], paths: { '/x': { get: { operationId: 'getX', ...ok } } } });
  const fetchImpl = async () => new Response(spec, { status: 200, headers: { 'content-type': 'application/json' } });
  const conn = await importApiConnection({ kind: 'openapi', url: 'https://docs.example.com/api/spec.json', fetchImpl });
  assert.equal(conn.url, 'https://docs.example.com/api/v2');
});

test('YAML: a key that is two times in one mapping is refused, in block and in flow mappings', () => {
  assert.throws(() => parseYamlOrJson('a: 1\nb: 2\na: 3\n'), (err) => err.code === 'YAML_UNSUPPORTED' && /unique/i.test(err.message));
  assert.throws(() => parseYamlOrJson('k: {a: 1, a: 2}\n'), (err) => err.code === 'YAML_UNSUPPORTED');
  assert.throws(
    () => parseYamlOrJson('paths:\n  /x:\n    get:\n      operationId: one\n  /x:\n    get:\n      operationId: two\n'),
    (err) => err.code === 'YAML_UNSUPPORTED',
  );
  // The same key in two different mappings is normal, and a merge key can be there more than one time.
  assert.deepEqual(parseYamlOrJson('a:\n  k: 1\nb:\n  k: 2\n'), { a: { k: 1 }, b: { k: 2 } });
  assert.deepEqual(
    parseYamlOrJson('x: &x {p: 1}\ny: &y {q: 2}\nz:\n  <<: *x\n  <<: *y\n').z,
    { p: 1, q: 2 },
  );
});
