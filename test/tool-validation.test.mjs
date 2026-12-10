// Pre-flight tool argument validation (lib/tool-validation.mjs): actionable errors that let an
// agent fix a bad call on the first retry, with no false rejections of valid calls.
import test from 'node:test';
import assert from 'node:assert/strict';

import { validateToolArgs } from '../lib/tool-validation.mjs';

const conn = (tools) => ({ id: 'boat_api', name: 'Boat API', tools });

const deleteSandbox = conn([
  {
    name: 'deletesandbox',
    inputSchema: {
      type: 'object',
      properties: {
        sandboxId: { type: 'string', description: 'Sandbox id' },
        'X-Ascii-Confirm-Delete': { type: 'string', const: 'DELETE' },
      },
      required: ['sandboxId', 'X-Ascii-Confirm-Delete'],
    },
  },
]);

for (const guess of ['x-ascii-confirm-delete', 'x_ascii_confirm_delete']) {
  test(`suggests the exact header key for ${guess}`, () => {
    const result = validateToolArgs(deleteSandbox, 'deletesandbox', { sandboxId: 's1', [guess]: 'DELETE' });
    assert.ok(result);
    assert.deepEqual(result.unknownFields, [{ name: guess, didYouMean: 'X-Ascii-Confirm-Delete' }]);
    assert.match(result.error, /Missing required argument: X-Ascii-Confirm-Delete \(string — must be "DELETE"\)/);
    assert.match(result.error, new RegExp(`${guess} \\(did you mean "X-Ascii-Confirm-Delete"\\?\\)`));
    assert.equal(result.missingRequired[0].const, 'DELETE');
    assert.match(result.nextStep, /didYouMean/);
  });
}

test('suggests sandboxId for snake_case and typo keys', () => {
  const snake = validateToolArgs(deleteSandbox, 'deletesandbox', { sandbox_id: 's1', 'X-Ascii-Confirm-Delete': 'DELETE' });
  assert.deepEqual(snake.unknownFields, [{ name: 'sandbox_id', didYouMean: 'sandboxId' }]);
  const typo = validateToolArgs(deleteSandbox, 'deletesandbox', { sandbxId: 's1', 'X-Ascii-Confirm-Delete': 'DELETE' });
  assert.deepEqual(typo.unknownFields, [{ name: 'sandbxId', didYouMean: 'sandboxId' }]);
  assert.match(typo.error, /did you mean "sandboxId"\?/);
});

test('inlines enum and clipped single-line description for missing required arguments', () => {
  const long = `First line\nsecond ${'x'.repeat(200)}`;
  const c = conn([
    {
      name: 'run',
      inputSchema: {
        type: 'object',
        properties: {
          mode: { type: 'string', enum: ['fast', 'full'] },
          target: { type: 'string', description: long },
        },
        required: ['mode', 'target'],
      },
    },
  ]);
  const result = validateToolArgs(c, 'run', {});
  assert.match(result.error, /mode \(string, one of: "fast", "full"\)/);
  assert.match(result.error, /target \(string — First line second x+…\)/);
  assert.ok(!result.error.includes('\n'));
  assert.deepEqual(result.missingRequired[0].enum, ['fast', 'full']);
  assert.equal(result.missingRequired[1].description, long);
  assert.equal(result.unknownFields, undefined);
});

test('valid calls with pass-through extra keys still pass', () => {
  assert.equal(
    validateToolArgs(deleteSandbox, 'deletesandbox', {
      sandboxId: 's1',
      'X-Ascii-Confirm-Delete': 'DELETE',
      sandbox_id: 'extra',
      anything: 1,
    }),
    null,
  );
});

test('unknown keys never fail a call on their own, even with additionalProperties: false; a failed call lists them', () => {
  const c = conn([
    {
      name: 'strict',
      inputSchema: {
        type: 'object',
        properties: { name: { type: 'string' }, count: { type: 'integer' } },
        additionalProperties: false,
      },
    },
  ]);
  // The upstream decides about extras (a zod server strips them; LumaDial documents _dryRun and _fields).
  assert.equal(validateToolArgs(c, 'strict', { name: 'a', _dryRun: true, other: 1 }), null);
  assert.equal(validateToolArgs(c, 'strict', { nmae: 'b' }), null);
  // A call that fails anyway names every key that the strict schema does not know, with the likely key.
  const result = validateToolArgs(c, 'strict', { nmae: 'b', other: 1, count: 'x' });
  assert.deepEqual(result.unknownFields, [{ name: 'nmae', didYouMean: 'name' }, { name: 'other' }]);
  assert.match(result.error, /Unknown arguments: nmae \(did you mean "name"\?\), other \(not in inputSchema\)/);
  assert.match(result.error, /Invalid argument: count \(expected integer, received string\)/);
});

test('nested objects, Vault placeholders, invalid types and unknown tools', () => {
  const c = conn([
    {
      name: 'create',
      inputSchema: {
        type: 'object',
        properties: {
          token: { type: 'integer' },
          count: { type: 'number' },
          options: {
            type: 'object',
            properties: { region: { type: 'string', enum: ['us', 'eu'] } },
            required: ['region'],
          },
        },
        required: ['options'],
      },
    },
  ]);
  const nested = validateToolArgs(c, 'create', { options: { Region: 'us' } });
  assert.equal(nested.missingRequired[0].name, 'options.region');
  assert.deepEqual(nested.unknownFields, [{ name: 'options.Region', didYouMean: 'options.region' }]);

  assert.equal(validateToolArgs(c, 'create', { token: '{{vault:API_TOKEN}}', options: { region: 'eu' } }), null);

  const bad = validateToolArgs(c, 'create', { count: 'three', options: { region: 'mars' } });
  assert.deepEqual(bad.invalidFields.map((f) => f.name), ['count', 'options.region']);
  assert.match(bad.error, /^Validation failed for tool "create": Invalid arguments:/);

  const missingTool = validateToolArgs(c, 'creat', {});
  assert.match(missingTool.error, /Tool "boat_api__creat" was not found/);
  // Every suggestion is a name that loop__run takes as it is.
  assert.deepEqual(missingTool.availableTools, ['boat_api__create']);

  const close = validateToolArgs(conn([{ name: 'create_sandbox' }, { name: 'list_items' }]), 'sandbox_create', {});
  assert.deepEqual(close.closestTools, ['boat_api__create_sandbox']);
  assert.match(close.nextStep, /"boat_api__create_sandbox"/);
});

test('non-object arguments are rejected', () => {
  assert.equal(validateToolArgs(deleteSandbox, 'deletesandbox', []).invalidFields[0].received, 'array');
});
