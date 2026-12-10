// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Pre-flight JSON Schema validation for upstream MCP tool arguments.

import { closestNames } from './item-refs.mjs';

const VAULT_REF_PATTERN = /\{\{vault:[A-Za-z0-9_.-]{1,100}\}\}/;

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function describeValueType(val) {
  if (val === null) return 'null';
  if (Array.isArray(val)) return 'array';
  return typeof val;
}

function formatType(propSchema) {
  if (!isPlainObject(propSchema)) return 'any';
  if (typeof propSchema.type === 'string') return propSchema.type;
  if (Array.isArray(propSchema.type) && propSchema.type.length > 0) {
    return propSchema.type.join(' | ');
  }
  if (Array.isArray(propSchema.enum) && propSchema.enum.length > 0) {
    const preview = propSchema.enum.slice(0, 8).map((v) => JSON.stringify(v)).join(', ');
    return propSchema.enum.length > 8 ? `enum(${preview}, ...)` : `enum(${preview})`;
  }
  if (Array.isArray(propSchema.anyOf) && propSchema.anyOf.length > 0) {
    return propSchema.anyOf.map(formatType).filter(Boolean).join(' | ') || 'any';
  }
  if (Array.isArray(propSchema.oneOf) && propSchema.oneOf.length > 0) {
    return propSchema.oneOf.map(formatType).filter(Boolean).join(' | ') || 'any';
  }
  return 'any';
}

function allowsNull(propSchema) {
  if (!isPlainObject(propSchema)) return false;
  if (propSchema.type === 'null') return true;
  if (Array.isArray(propSchema.type) && propSchema.type.includes('null')) return true;
  if (propSchema.nullable === true) return true;
  if (Array.isArray(propSchema.enum) && propSchema.enum.includes(null)) return true;
  if (Array.isArray(propSchema.anyOf) && propSchema.anyOf.some((sub) => allowsNull(sub))) return true;
  if (Array.isArray(propSchema.oneOf) && propSchema.oneOf.some((sub) => allowsNull(sub))) return true;
  return false;
}

function matchesJsonSchemaType(val, expectedType) {
  switch (expectedType) {
    case 'string':
      return typeof val === 'string';
    case 'number':
      return typeof val === 'number' && Number.isFinite(val);
    case 'integer':
      return typeof val === 'number' && Number.isInteger(val);
    case 'boolean':
      return typeof val === 'boolean';
    case 'array':
      return Array.isArray(val);
    case 'object':
      return isPlainObject(val);
    case 'null':
      return val === null;
    default:
      return true;
  }
}

function deepEqualJson(a, b) {
  if (Object.is(a, b)) return true;
  if (typeof a !== typeof b || a === null || b === null) return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!deepEqualJson(a[i], b[i])) return false;
    }
    return true;
  }
  if (typeof a === 'object') {
    const aKeys = Object.keys(a);
    const bKeys = Object.keys(b);
    if (aKeys.length !== bKeys.length) return false;
    for (const key of aKeys) {
      if (!Object.hasOwn(b, key) || !deepEqualJson(a[key], b[key])) return false;
    }
    return true;
  }
  return false;
}

function formatEnumExpected(values) {
  const limit = 12;
  const shown = values.slice(0, limit).map((v) => JSON.stringify(v)).join(', ');
  return values.length > limit
    ? `one of: ${shown}, ... (${values.length} total)`
    : `one of: ${shown}`;
}

const MAX_VALIDATION_DEPTH = 5;
const MAX_ENUM_HINT = 8;
const MAX_DESCRIPTION_HINT = 100;

// Capitals and separators carry no meaning for a guessed key: "x_ascii_confirm_delete",
// "x-ascii-confirm-delete" and "X-Ascii-Confirm-Delete" are one key; so are "sandbox_id" and "sandboxId".
function normalizeKey(key) {
  return String(key ?? '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '');
}

// Edit distance where a swap of two adjacent letters ("nmae" for "name") counts as one edit.
function editDistance(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  let before = [];
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i += 1) {
    const cur = [i];
    for (let j = 1; j <= b.length; j += 1) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        cur[j] = Math.min(cur[j], before[j - 2] + 1);
      }
    }
    before = prev;
    prev = cur;
  }
  return prev[b.length];
}

// The known property an unknown key most likely meant, or '' when none is a confident match.
// `candidates` are known keys the caller did not pass; `preferred` are the missing required ones.
function suggestKey(key, candidates, preferred) {
  if (candidates.length === 0) return '';
  const norm = normalizeKey(key);
  if (!norm) return '';
  const sameNorm = candidates.filter((c) => normalizeKey(c) === norm);
  if (sameNorm.length > 0) return sameNorm.find((c) => preferred.has(c)) || sameNorm[0];

  const maxDistance = Math.max(1, Math.floor(norm.length / 4));
  let best = '';
  let bestDistance = Infinity;
  let tie = false;
  for (const candidate of candidates) {
    const distance = editDistance(norm, normalizeKey(candidate));
    if (distance > maxDistance) continue;
    if (distance < bestDistance) {
      best = candidate;
      bestDistance = distance;
      tie = false;
    } else if (distance === bestDistance) {
      tie = true;
    }
  }
  if (best && !tie) return best;

  // Word overlap is a weak signal ("id" is everywhere), so only trust it toward a missing required key.
  const byWords = closestNames(candidates, key).filter((c) => preferred.has(c));
  return byWords.length === 1 ? byWords[0] : '';
}

function clipDescription(text) {
  const line = String(text ?? '').replace(/\s+/g, ' ').trim();
  return line.length > MAX_DESCRIPTION_HINT ? `${line.slice(0, MAX_DESCRIPTION_HINT - 1).trimEnd()}…` : line;
}

// "X-Ascii-Confirm-Delete (string — must be "DELETE")", "mode (string, one of: "fast", "full")".
function formatMissing(entry) {
  let inner = entry.type;
  const hasConst = Object.hasOwn(entry, 'const');
  if (!hasConst && Array.isArray(entry.enum) && entry.enum.length > 0 && !inner.startsWith('enum(')) {
    inner += `, ${formatEnumExpected(entry.enum)}`;
  }
  if (hasConst) inner += ` — must be ${JSON.stringify(entry.const)}`;
  else if (entry.description) inner += ` — ${clipDescription(entry.description)}`;
  return `${entry.name} (${inner})`;
}

function formatUnknown(entry) {
  return entry.didYouMean ? `${entry.name} (did you mean "${entry.didYouMean}"?)` : `${entry.name} (not in inputSchema)`;
}

function validateObjectSchema(schema, obj, prefix, missingRequired, invalidFields, unknownFields, depth = 0) {
  if (!isPlainObject(schema) || !isPlainObject(obj) || depth > MAX_VALIDATION_DEPTH) return;

  const props = isPlainObject(schema.properties) ? schema.properties : null;
  const hasUnion = Array.isArray(schema.anyOf) || Array.isArray(schema.oneOf);
  const missingNames = new Set();

  if (!hasUnion && Array.isArray(schema.required)) {
    for (const reqKey of schema.required) {
      if (typeof reqKey !== 'string' || !reqKey) continue;
      const propSchema = props && Object.hasOwn(props, reqKey) ? props[reqKey] : null;
      const hasKey = Object.hasOwn(obj, reqKey);
      const val = hasKey ? obj[reqKey] : undefined;
      const isMissing = !hasKey || val === undefined || (val === null && !allowsNull(propSchema));
      if (isMissing) {
        missingNames.add(reqKey);
        const entry = {
          name: prefix ? `${prefix}.${reqKey}` : reqKey,
          type: formatType(propSchema),
          description: typeof propSchema?.description === 'string' ? propSchema.description : '',
        };
        if (isPlainObject(propSchema) && Object.hasOwn(propSchema, 'const')) entry.const = propSchema.const;
        if (Array.isArray(propSchema?.enum) && propSchema.enum.length > 0) {
          entry.enum = propSchema.enum.slice(0, MAX_ENUM_HINT);
        }
        missingRequired.push(entry);
      }
    }
  }

  if (!props) return;

  // Keys the schema does not know. Each one gets a suggestion when it is a near match; whether
  // it is reported at all is decided by the caller (validateToolArgs): an unknown key never
  // fails an otherwise valid call.
  const knownKeys = Object.keys(props);
  if (knownKeys.length > 0) {
    const notPassed = knownKeys.filter((k) => !Object.hasOwn(obj, k) || missingNames.has(k));
    const forbidsExtra = schema.additionalProperties === false;
    for (const key of Object.keys(obj)) {
      if (Object.hasOwn(props, key)) continue;
      const didYouMean = suggestKey(key, notPassed, missingNames);
      if (!didYouMean && !forbidsExtra) continue;
      unknownFields.push({
        name: prefix ? `${prefix}.${key}` : key,
        ...(didYouMean ? { didYouMean: prefix ? `${prefix}.${didYouMean}` : didYouMean } : {}),
        forbidden: forbidsExtra,
      });
    }
  }
  for (const [key, val] of Object.entries(obj)) {
    if (!Object.hasOwn(props, key)) continue;
    if (val === undefined || missingNames.has(key)) continue;

    const propSchema = props[key];
    if (!isPlainObject(propSchema)) continue;

    // Skip strict type/enum validation when the agent passes a Vault placeholder.
    if (typeof val === 'string' && VAULT_REF_PATTERN.test(val)) continue;

    const fullPath = prefix ? `${prefix}.${key}` : key;
    if (typeof propSchema.type === 'string' || Array.isArray(propSchema.type)) {
      const expectedTypes = Array.isArray(propSchema.type)
        ? propSchema.type.filter((t) => typeof t === 'string')
        : [propSchema.type];
      const allowedTypes =
        propSchema.nullable === true && !expectedTypes.includes('null')
          ? [...expectedTypes, 'null']
          : expectedTypes;
      if (allowedTypes.length > 0 && !allowedTypes.some((t) => matchesJsonSchemaType(val, t))) {
        invalidFields.push({
          name: fullPath,
          expected: allowedTypes.join(' | '),
          received: describeValueType(val),
        });
        continue;
      }
    }

    if (Array.isArray(propSchema.enum) && !propSchema.enum.some((allowed) => deepEqualJson(val, allowed))) {
      invalidFields.push({
        name: fullPath,
        expected: formatEnumExpected(propSchema.enum),
        received: JSON.stringify(val),
      });
      continue;
    }

    if (isPlainObject(val) && (isPlainObject(propSchema.properties) || Array.isArray(propSchema.required))) {
      validateObjectSchema(propSchema, val, fullPath, missingRequired, invalidFields, unknownFields, depth + 1);
    }
  }
}

/**
 * Validates arguments against a synced connection tool's inputSchema before calling upstream.
 * Returns `null` when valid (or when schema validation is not applicable), or a structured
 * validation error payload when arguments fail pre-flight checks.
 */
export function validateToolArgs(conn, toolName, rawArgs) {
  // Step 1: Arguments must be a plain JSON object.
  if (!isPlainObject(rawArgs)) {
    return {
      error: 'Tool arguments must be a JSON object.',
      missingRequired: [],
      invalidFields: [
        {
          name: '(arguments)',
          expected: 'object',
          received: describeValueType(rawArgs),
        },
      ],
      inputSchema: null,
    };
  }

  // Step 2: Look up tool on synced connections.
  const tools = Array.isArray(conn?.tools) ? conn.tools : [];
  if (tools.length === 0) return null;

  const tool = tools.find((t) => t && t.name === toolName);
  if (!tool) {
    const names = tools.map((t) => t?.name).filter((name) => typeof name === 'string' && name.length > 0);
    const closest = closestNames(names, toolName);
    // The names that loop__run takes: "<connection>__<tool>", so a copied suggestion works as it is.
    const callable = (name) => (conn?.id ? `${conn.id}__${name}` : name);
    return {
      error: `Tool "${callable(toolName)}" was not found on connection "${conn?.name || conn?.id || 'unknown'}".`,
      ...(closest.length > 0 ? { closestTools: closest.map(callable) } : {}),
      missingRequired: [],
      invalidFields: [],
      availableTools: names.slice(0, 20).map(callable),
      inputSchema: null,
      nextStep: closest.length > 0
        ? `If you meant ${JSON.stringify(callable(closest[0]))}, call loop__run with that tool name. Otherwise pick one of availableTools.`
        : `Pick one of availableTools, or find the right one with loop__search({ type: "tools", connection: ${JSON.stringify(conn?.id || '')}, query }).`,
    };
  }

  // Step 3: Validate against tool.inputSchema (including nested object schemas).
  const schema = tool.inputSchema;
  if (!isPlainObject(schema)) return null;

  const missingRequired = [];
  const invalidFields = [];
  const candidateUnknown = [];
  validateObjectSchema(schema, rawArgs, '', missingRequired, invalidFields, candidateUnknown, 0);

  // Unknown keys never fail a call on their own: the upstream is the authority on what it accepts. A zod-based
  // MCP server declares additionalProperties: false and still strips extras at runtime, and some servers document
  // extra keys (LumaDial's _fields, _dryRun). When the call fails anyway, each unknown key comes back as a hint,
  // with the key it most likely meant, so the next try is the right one.
  const failed = missingRequired.length > 0 || invalidFields.length > 0;
  if (!failed) return null;
  const unknownFields = candidateUnknown.map(({ forbidden: _forbidden, ...rest }) => rest);

  const parts = [];
  if (missingRequired.length > 0) {
    const label = missingRequired.length === 1 ? 'argument' : 'arguments';
    parts.push(`Missing required ${label}: ${missingRequired.map(formatMissing).join(', ')}.`);
  }
  if (unknownFields.length > 0) {
    const label = unknownFields.length === 1 ? 'argument' : 'arguments';
    parts.push(`Unknown ${label}: ${unknownFields.map(formatUnknown).join(', ')}.`);
  }
  if (invalidFields.length > 0) {
    const label = invalidFields.length === 1 ? 'argument' : 'arguments';
    parts.push(
      `Invalid ${label}: ${invalidFields.map((f) => `${f.name} (expected ${f.expected}, received ${f.received})`).join(', ')}.`,
    );
  }

  return {
    error: `Validation failed for tool "${toolName}": ${parts.join(' ')}`,
    missingRequired,
    invalidFields,
    ...(unknownFields.length > 0 ? { unknownFields } : {}),
    inputSchema: schema,
    nextStep:
      (unknownFields.some((u) => u.didYouMean)
        ? 'Rename each unknown argument to its exact "didYouMean" key (names are case- and separator-sensitive). '
        : '') +
      'Put the tool\'s arguments inside `arguments` and call loop__run again with the missing fields filled from inputSchema. ' +
      'If you do not know a value (such as an id), find it first with a list or search tool on the same connection.',
  };
}
