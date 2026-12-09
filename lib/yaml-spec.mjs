// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The reader of an API specification document: JSON, or YAML.
//
// YAML is read by the `yaml` package (YAML 1.2, core schema, merge keys on). The result is then copied into
// plain JSON-like data: objects, arrays, strings, finite numbers, booleans and null. Nothing else can leave
// this module (no Map, Set, Date, BigInt, Symbol or Buffer), and a key named `__proto__` is dropped, so it
// never changes a prototype.

import { Parser, Composer, LineCounter, visit } from 'yaml';
import { apiError } from './api-common.mjs';

const MAX_SPEC_BYTES = 2 * 1024 * 1024;
// `yaml` stops a document when (uses of one anchor) x (aliases nested inside it) is above this. 60 uses of
// one anchor, or an anchor of 2,000 keys used 3 times, are far below it; a "billion laughs" is far above it.
const MAX_ALIAS_COUNT = 10000;
// Nodes that the copy reads again below a node that it has already read (the nodes that aliases add) may be
// at most REPEAT_PER_BYTE times the size of the document, between these two limits. A document of 330 bytes
// that holds 6,500 aliased nodes is a bomb; one of 20 KB that repeats 6,000 nodes is a spec.
const REPEAT_PER_BYTE = 10;
const MIN_REPEATED_NODES = 2000;
const MAX_REPEATED_NODES = 300000;
// The deepest nesting of collections that the copy follows. A spec with inline schemas can be deep.
const MAX_YAML_DEPTH = 400;

export function parseYamlOrJson(rawText) {
  if (typeof rawText !== 'string' || !rawText.trim()) {
    throw apiError('API specification document is empty.', 400);
  }
  if (Buffer.byteLength(rawText, 'utf8') > MAX_SPEC_BYTES) {
    throw apiError('API specification exceeds 2 MiB limit.', 413);
  }
  const trimmed = rawText.trim();
  let jsonMessage = '';
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return JSON.parse(trimmed);
    } catch (err) {
      // YAML can start with a flow collection too ({openapi: 3.1.0, ...}), so YAML gets its turn.
      jsonMessage = err?.message || 'parse error';
    }
  }
  try {
    return parseYamlText(rawText.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n'));
  } catch (err) {
    if (jsonMessage && err?.code === 'YAML_UNSUPPORTED') {
      throw apiError(`Invalid JSON specification: ${jsonMessage}`, 400);
    }
    throw err;
  }
}

function unsupported(line, why) {
  if (/call stack/i.test(String(why))) why = 'the nesting is too deep';
  const where = line ? ` at line ${line}` : '';
  return apiError(
    `Loop cannot read the YAML${where}: ${String(why).split('\n')[0].slice(0, 160)}. Give the specification as JSON instead.`,
    400,
    'YAML_UNSUPPORTED',
  );
}

function lineOf(lineCounter, problem) {
  try {
    return lineCounter.linePos(problem.pos[0]).line || 0;
  } catch {
    return 0;
  }
}

function parseYamlText(text) {
  const lineCounter = new LineCounter();
  let doc;
  try {
    const composer = new Composer({
      version: '1.2',
      schema: 'core',
      merge: true,
      // A key that is two times in one mapping is an error: a person who reads the spec sees the first
      // value, and a reader that keeps the last one would act on a different one.
      uniqueKeys: true,
      maxAliasCount: MAX_ALIAS_COUNT,
      lineCounter,
      prettyErrors: true,
    });
    // Only the first document is read: the rest of the file is never composed.
    const first = composer.compose(new Parser(lineCounter.addNewLine).parse(text)).next();
    doc = first.done ? null : first.value;
  } catch (err) {
    if (err instanceof RangeError) throw unsupported(0, 'the nesting is too deep');
    throw unsupported(0, err?.message || 'parse error');
  }
  if (!doc) throw apiError('YAML specification is empty.', 400);

  const firstError = doc.errors[0];
  if (firstError) {
    const line = lineOf(lineCounter, firstError);
    throw unsupported(line, firstError.message);
  }
  // A tag that the core schema does not know (!!binary, !!set, !foo) is read as text by the package, with a
  // warning. A spec does not use them, so it is an error here and never a value of another kind.
  const warning = doc.warnings.find((w) => w.code === 'TAG_RESOLVE_FAILED');
  if (warning) throw unsupported(lineOf(lineCounter, warning), warning.message);

  // The text of a block scalar (| or >) has no line break at its end, as the readers of Loop have always given it.
  visit(doc, {
    Scalar(_key, node) {
      if ((node.type === 'BLOCK_LITERAL' || node.type === 'BLOCK_FOLDED') && typeof node.value === 'string') {
        node.value = node.value.replace(/\n+$/, '');
      }
    },
  });

  let data;
  try {
    data = doc.toJS({ mapAsMap: false, maxAliasCount: MAX_ALIAS_COUNT });
  } catch (err) {
    if (err instanceof RangeError) throw unsupported(0, 'the nesting is too deep');
    if (/alias/i.test(err?.message || '')) {
      throw apiError(
        'YAML alias expansion limit exceeded (possible alias bomb). Give the specification as JSON instead.',
        400,
        'YAML_ALIAS_BOMB',
      );
    }
    throw unsupported(0, err?.message || 'parse error');
  }
  if (data === null || data === undefined) throw apiError('YAML specification is empty.', 400);
  const repeatBudget = Math.min(MAX_REPEATED_NODES, Math.max(MIN_REPEATED_NODES, REPEAT_PER_BYTE * text.length));
  return toPlainData(data, repeatBudget);
}

// A copy of the value from `yaml` as plain data. Shared nodes (an anchor used by an alias) are copied for each
// use, a loop is an error, and what JSON cannot hold is turned into text or refused.
function toPlainData(root, repeatBudget) {
  const seen = new Set();
  const active = new Set();
  let repeated = 0;

  const bomb = () => apiError(
    'YAML alias expansion exceeded safe limit (possible alias bomb). Give the specification as JSON instead.',
    400,
    'YAML_ALIAS_BOMB',
  );

  const copy = (value, depth, inRepeat) => {
    if (inRepeat) {
      repeated += 1;
      if (repeated > repeatBudget) throw bomb();
    }
    if (value === null || value === undefined) return null;
    switch (typeof value) {
      case 'string':
      case 'boolean':
        return value;
      case 'number':
        if (Number.isFinite(value)) return value;
        return Number.isNaN(value) ? 'NaN' : (value > 0 ? 'Infinity' : '-Infinity');
      case 'bigint':
        return String(value);
      case 'object':
        break;
      default:
        throw unsupported(0, 'a value of a kind that JSON does not have');
    }
    if (depth > MAX_YAML_DEPTH) throw unsupported(0, 'the nesting is too deep');
    if (active.has(value)) throw unsupported(0, 'an alias refers to the collection that holds it');
    const repeat = inRepeat || seen.has(value);
    seen.add(value);
    active.add(value);
    let out;
    if (Array.isArray(value)) {
      out = new Array(value.length);
      for (let i = 0; i < value.length; i += 1) out[i] = copy(value[i], depth + 1, repeat);
    } else if (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null) {
      out = {};
      for (const key of Object.keys(value)) {
        // A key named __proto__ is not kept (Loop has always dropped it), so it can never reach a prototype.
        // `constructor` and `prototype` are ordinary keys and are kept.
        const item = copy(value[key], depth + 1, repeat);
        if (key !== '__proto__') out[key] = item;
      }
    } else {
      throw unsupported(0, 'a value of a kind that JSON does not have');
    }
    active.delete(value);
    return out;
  };

  return copy(root, 0, false);
}
