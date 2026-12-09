// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The OpenAPI compiler: turns a parsed OpenAPI or Swagger document into Loop tools and the
// operation records that lib/api-transports.mjs executes.
//
// The tools are what an agent reads, so the compiler keeps each tool small: a $ref is never expanded twice on
// one path, one tool has a budget of schema nodes and of JSON text, and what is left out is said in a
// description or in `warnings`.

import { apiError } from './api-common.mjs';

const MAX_OPENAPI_TOOLS = 200;
const HTTP_METHODS = ['get', 'head', 'options', 'post', 'put', 'patch', 'delete'];
const MAX_SCHEMA_DEPTH = 6;
const DEPTH_STEPS = [MAX_SCHEMA_DEPTH, 4, 3, 2, 1, 0];
const MAX_NODES_PER_TOOL = 500;
const MAX_TOOL_SCHEMA_JSON = 40000;
const MAX_PROPERTIES = 50;
const MAX_ENUM = 40;
const MAX_WARNINGS = 30;
const MAX_INLINE_VALUE_JSON = 200;
const MAX_ALLOF_PROPS = 400;

// A key that would change a prototype when it is assigned to a plain object. A spec never needs it.
const isUnsafeKey = (k) => k === '__proto__';

function ownEntries(obj) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return [];
  return Object.entries(obj).filter(([k]) => !isUnsafeKey(k));
}

function decodePointerPart(part) {
  let p = part;
  try {
    p = decodeURIComponent(part);
  } catch {
    // keep the text as it is
  }
  return p.replace(/~1/g, '/').replace(/~0/g, '~');
}

// Follows $ref steps inside the document. Returns the node at the end, the refs that were followed, and
// `external` (a ref that leads outside this document) or `missing` (a ref that leads nowhere).
function follow(root, node) {
  const refs = [];
  let cur = node;
  let guard = 0;
  while (cur && typeof cur === 'object' && typeof cur.$ref === 'string' && guard < 20) {
    guard += 1;
    const ref = cur.$ref;
    if (!ref.startsWith('#/')) return { node: {}, refs, external: ref };
    if (refs.includes(ref)) return { node: {}, refs, missing: ref };
    refs.push(ref);
    let target = root;
    for (const part of ref.slice(2).split('/').map(decodePointerPart)) {
      if (!target || typeof target !== 'object' || !Object.hasOwn(target, part)) {
        return { node: {}, refs, missing: ref };
      }
      target = target[part];
    }
    cur = target;
  }
  return { node: cur, refs };
}

function resolveRef(root, node) {
  if (!node || typeof node !== 'object') return node;
  return follow(root, node).node;
}

function slugText(text) {
  return String(text)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 64);
}

function slugOperationName(method, pathStr, operationId) {
  const fromId = typeof operationId === 'string' && operationId ? slugText(operationId) : '';
  return fromId || slugText(`${method}_${pathStr}`) || `${method}_endpoint`;
}

function valueType(v) {
  if (typeof v === 'number') return Number.isInteger(v) ? 'integer' : 'number';
  if (typeof v === 'boolean') return 'boolean';
  if (typeof v === 'string') return 'string';
  if (Array.isArray(v)) return 'array';
  if (v && typeof v === 'object') return 'object';
  return null;
}

// The one type of a list of values, or null when they differ (null values are ignored).
function inferValueType(values) {
  const kinds = new Set(values.filter((v) => v !== null && v !== undefined).map(valueType).filter(Boolean));
  if (kinds.size === 1) return [...kinds][0];
  if (kinds.size === 2 && kinds.has('integer') && kinds.has('number')) return 'number';
  return null;
}

// The types that a schema names, whether it allows null, and the type that its shape implies.
function schemaTypes(s) {
  let types = [];
  let nullable = s.nullable === true;
  if (typeof s.type === 'string') {
    if (s.type === 'null') nullable = true;
    else types = [s.type];
  } else if (Array.isArray(s.type)) {
    for (const t of s.type) {
      if (typeof t !== 'string') continue;
      if (t === 'null') nullable = true;
      else if (!types.includes(t)) types.push(t);
    }
  }
  if (types.length === 0) {
    if (s.properties || s.additionalProperties) types = ['object'];
    else if (s.items) types = ['array'];
    else if (Array.isArray(s.enum) && s.enum.length) {
      const t = inferValueType(s.enum);
      if (t) types = [t];
      if (s.enum.includes(null)) nullable = true;
    } else if (Object.hasOwn(s, 'const')) {
      const t = inferValueType([s.const]);
      if (t) types = [t];
    }
  }
  return { types, nullable };
}

function fitValue(v) {
  try {
    const text = JSON.stringify(v);
    return text !== undefined && text.length <= MAX_INLINE_VALUE_JSON;
  } catch {
    return false;
  }
}

function clip(text, n = 240) {
  return String(text).slice(0, n);
}

function newContext(root, warn, maxDepth, mode) {
  return { root, warn, maxDepth, mode, nodes: 0, overflow: false, stack: [] };
}

// A short stand-in for a schema that is not followed any further.
function stub(cx, s, note) {
  const { types } = schemaTypes(s && typeof s === 'object' ? s : {});
  const out = { type: types.length === 1 ? types[0] : 'object' };
  if (note) out.description = note;
  return out;
}

// Orders the properties of an object schema so the required ones come first, and cuts them at the limit.
function capProperties(entries, requiredNames, limit) {
  const req = new Set(requiredNames);
  const ordered = [...entries.filter(([k]) => req.has(k)), ...entries.filter(([k]) => !req.has(k))];
  return { kept: ordered.slice(0, limit), left: Math.max(0, ordered.length - limit) };
}

function withNote(desc, extra) {
  return clip([desc, extra].filter(Boolean).join(' '), 240);
}

function simplifySchema(cx, raw, depth = 0, externalType = 'object') {
  if (!raw || typeof raw !== 'object') return { type: 'string' };
  const { node: s, refs, external, missing } = follow(cx.root, raw);
  if (external) {
    cx.warn(`A $ref outside this document was not followed: ${clip(external, 80)}`);
    return { type: externalType, description: clip(`The spec points to ${external}, outside this document; its shape is not known.`) };
  }
  if (missing) cx.warn(`A $ref was not found in this document: ${clip(missing, 80)}`);
  if (!s || typeof s !== 'object') return { type: 'string' };
  const outerDesc = typeof raw.description === 'string' ? raw.description : (typeof s.description === 'string' ? s.description : '');

  if (refs.some((r) => cx.stack.includes(r))) {
    return { type: 'object', description: 'Same type as an object that holds it (circular reference).' };
  }
  cx.nodes += 1;
  if (cx.nodes > MAX_NODES_PER_TOOL) {
    cx.overflow = true;
    return stub(cx, s, 'Details left out: the schema is large.');
  }
  if (depth > cx.maxDepth) return stub(cx, s, 'Details left out: nested too deep.');

  cx.stack.push(...refs);
  try {
    return simplifyResolved(cx, s, outerDesc, depth);
  } finally {
    cx.stack.length -= refs.length;
  }
}

function isRequestMode(cx) {
  return cx.mode === 'request';
}

function simplifyResolved(cx, s, outerDesc, depth) {
  const request = isRequestMode(cx);

  if (Array.isArray(s.allOf) && s.allOf.length > 0) {
    const mergedProps = [];
    const mergedKeys = new Set();
    const mergedRequired = new Set();
    let inferredType = schemaTypes(s).types[0] || null;
    const addProp = (k, v) => {
      if (isUnsafeKey(k) || mergedKeys.has(k) || mergedProps.length >= MAX_ALLOF_PROPS) return;
      mergedKeys.add(k);
      mergedProps.push([k, v]);
    };
    for (const part of s.allOf.slice(0, 20)) {
      const sub = simplifySchema(cx, part, depth + 1);
      if (sub.type === 'object' || sub.properties) {
        inferredType = 'object';
        for (const [k, v] of ownEntries(sub.properties)) addProp(k, v);
        for (const req of sub.required || []) mergedRequired.add(req);
      } else if (!inferredType && sub.type) {
        inferredType = Array.isArray(sub.type) ? sub.type[0] : sub.type;
      }
    }
    if (s.properties && typeof s.properties === 'object') {
      inferredType = 'object';
      for (const [k, v] of ownEntries(s.properties)) addProp(k, simplifySchema(cx, v, depth + 1));
      for (const req of Array.isArray(s.required) ? s.required : []) mergedRequired.add(req);
    }
    const out = { type: inferredType || 'object' };
    let note = '';
    if (out.type === 'object') {
      const { kept, left } = capProperties(mergedProps, mergedRequired, MAX_PROPERTIES);
      out.properties = {};
      for (const [k, v] of kept) out.properties[k] = v;
      const required = [...mergedRequired].filter((k) => !(mergedKeys.has(k) && !Object.hasOwn(out.properties, k)));
      const usable = request ? required.filter((k) => !(out.properties[k] && out.properties[k].readOnly)) : required;
      if (usable.length > 0) out.required = usable.slice(0, MAX_PROPERTIES);
      if (left > 0) note = `${left} more properties are left out.`;
    }
    const description = withNote(outerDesc, note);
    if (description) out.description = description;
    return out;
  }

  const unionList = Array.isArray(s.oneOf) && s.oneOf.length > 0
    ? s.oneOf
    : (Array.isArray(s.anyOf) && s.anyOf.length > 0 ? s.anyOf : null);
  if (unionList) {
    const branches = unionList.slice(0, 20);
    const nonNull = branches.filter((branch) => {
      const r = resolveRef(cx.root, branch);
      return !(r && typeof r === 'object' && !schemaTypes(r).types.length && schemaTypes(r).nullable && !r.properties && !r.items);
    });
    const hadNull = nonNull.length < branches.length;
    if (nonNull.length === 1) {
      const single = simplifySchema(cx, nonNull[0], depth + 1);
      if (outerDesc && !single.description) single.description = clip(outerDesc);
      if (hadNull) single.nullable = true;
      return single;
    }
    if (nonNull.length > 1) {
      const simplified = nonNull.slice(0, 10).map((branch) => simplifySchema(cx, branch, depth + 1));
      if (simplified.every((b) => b.type === 'object' && b.properties && typeof b.properties === 'object')) {
        const entries = [];
        const seenKeys = new Set();
        for (const branch of simplified) {
          for (const [k, v] of ownEntries(branch.properties)) {
            if (seenKeys.has(k) || entries.length >= MAX_ALLOF_PROPS) continue;
            seenKeys.add(k);
            entries.push([k, v]);
          }
        }
        const firstReq = Array.isArray(simplified[0].required) ? simplified[0].required : [];
        const commonReq = firstReq.filter((k) => simplified.every((b) => Array.isArray(b.required) && b.required.includes(k)));
        const { kept, left } = capProperties(entries, commonReq, MAX_PROPERTIES);
        const out = { type: 'object', properties: {} };
        for (const [k, v] of kept) out.properties[k] = v;
        const required = commonReq.filter((k) => Object.hasOwn(out.properties, k));
        if (required.length > 0) out.required = required.slice(0, MAX_PROPERTIES);
        const description = withNote(outerDesc, left > 0 ? `${left} more properties are left out.` : '');
        if (description) out.description = description;
        if (hadNull) out.nullable = true;
        return out;
      }
      const types = new Set(simplified.map((b) => b.type).filter((t) => typeof t === 'string'));
      if (types.size === 1 && !simplified.some((b) => b.anyOf)) {
        const out = { type: [...types][0] };
        if (simplified.every((b) => Array.isArray(b.enum))) {
          out.enum = [...new Set(simplified.flatMap((b) => b.enum))].slice(0, MAX_ENUM);
        }
        if (outerDesc) out.description = clip(outerDesc);
        if (hadNull) out.nullable = true;
        return out;
      }
      const out = { anyOf: simplified };
      if (outerDesc) out.description = clip(outerDesc);
      return out;
    }
  }

  const out = {};
  const { types, nullable } = schemaTypes(s);
  if (types.length === 1) out.type = types[0];
  else if (types.length > 1) out.type = types;
  if (nullable) out.nullable = true;
  const isObject = types.includes('object') || Boolean(s.properties);
  const isArray = !isObject && (types.includes('array') || Boolean(s.items));
  let note = '';
  if (s.deprecated === true) note = 'Deprecated.';
  const description = withNote(outerDesc, '');

  if (typeof s.format === 'string') out.format = clip(s.format, 40);
  if (Array.isArray(s.enum)) {
    out.enum = s.enum.slice(0, MAX_ENUM);
    if (s.enum.length > MAX_ENUM) note = withNote(note, `Only the first ${MAX_ENUM} of ${s.enum.length} values are listed.`);
  }
  if (Object.hasOwn(s, 'const') && fitValue(s.const)) out.const = s.const;
  if (Object.hasOwn(s, 'default') && fitValue(s.default)) out.default = s.default;
  for (const key of ['minimum', 'maximum', 'minLength', 'maxLength', 'minItems', 'maxItems']) {
    if (typeof s[key] === 'number') out[key] = s[key];
  }
  if (typeof s.pattern === 'string') out.pattern = clip(s.pattern, MAX_INLINE_VALUE_JSON);
  if (request && s.readOnly === true) out.readOnly = true;

  if (isObject) {
    out.type = Array.isArray(out.type) ? out.type : 'object';
    const entries = ownEntries(s.properties);
    const required = Array.isArray(s.required) ? s.required.filter((k) => typeof k === 'string') : [];
    const { kept, left } = capProperties(entries, required, MAX_PROPERTIES);
    out.properties = {};
    for (const [k, v] of kept) out.properties[k] = simplifySchema(cx, v, depth + 1);
    const cut = new Set(entries.map(([k]) => k).filter((k) => !Object.hasOwn(out.properties, k)));
    const usable = required.filter((k) => !cut.has(k) && !(request && out.properties[k]?.readOnly));
    if (usable.length) out.required = usable.slice(0, MAX_PROPERTIES);
    if (left > 0) note = withNote(note, `${left} more properties are left out.`);
    if (s.additionalProperties === true) out.additionalProperties = true;
    else if (s.additionalProperties && typeof s.additionalProperties === 'object') {
      out.additionalProperties = simplifySchema(cx, s.additionalProperties, depth + 1);
    }
  } else if (isArray) {
    out.type = Array.isArray(out.type) ? out.type : 'array';
    const items = Array.isArray(s.items) ? s.items[0] : s.items;
    out.items = simplifySchema(cx, items, depth + 1);
  }
  if (!out.type) out.type = 'string';
  const finalDesc = withNote(description, note);
  const ordered = {};
  ordered.type = out.type;
  if (finalDesc) ordered.description = finalDesc;
  for (const [k, v] of Object.entries(out)) if (k !== 'type') ordered[k] = v;
  return ordered;
}

// ----- servers -----

// `strict` is for the server that gives the base address of the connection: a variable that stays in that
// address makes each call fail, so it is an error. For the server of one operation it is only a warning.
function resolveServerUrl(server, warn, { strict = false } = {}) {
  if (!server || typeof server.url !== 'string') return '';
  const vars = server.variables && typeof server.variables === 'object' ? server.variables : {};
  return server.url.trim().replace(/\{([^{}]+)\}/g, (whole, name) => {
    const v = Object.hasOwn(vars, name) ? vars[name] : null;
    if (v && typeof v === 'object') {
      if (v.default !== undefined && v.default !== null) return String(v.default);
      if (Array.isArray(v.enum) && v.enum.length) return String(v.enum[0]);
    }
    if (strict) {
      throw apiError(
        `The server address of this spec has a variable {${clip(name, 60)}} with no default. Add a default to the spec, or put the full server address in the spec.`,
        400,
        'OPENAPI_SERVER_VARIABLE',
      );
    }
    warn(`The server URL has a variable {${name}} with no default.`);
    return whole;
  });
}

function normalizeBase(url) {
  return String(url || '').replace(/\/+$/, '');
}

// ----- security -----

function securityHintsOf(spec) {
  const schemes = spec.components?.securitySchemes || spec.securityDefinitions;
  if (!schemes || typeof schemes !== 'object') return [];
  const used = new Set();
  const collect = (list) => {
    if (!Array.isArray(list)) return;
    for (const entry of list) for (const k of Object.keys(entry && typeof entry === 'object' ? entry : {})) used.add(k);
  };
  collect(spec.security);
  const names = Object.keys(schemes).filter((k) => !isUnsafeKey(k));
  names.sort((a, b) => Number(used.has(b)) - Number(used.has(a)));
  const hints = [];
  const seen = new Set();
  for (const name of names) {
    const sch = resolveRef(spec, schemes[name]);
    if (!sch || typeof sch !== 'object') continue;
    let hint = null;
    const type = typeof sch.type === 'string' ? sch.type : '';
    if (type === 'http') {
      hint = { type: 'http', scheme: String(sch.scheme || 'bearer').toLowerCase() };
    } else if (type === 'basic') {
      hint = { type: 'http', scheme: 'basic' };
    } else if (type === 'apiKey') {
      const where = sch.in === 'query' || sch.in === 'cookie' || sch.in === 'header' ? sch.in : null;
      if (where && typeof sch.name === 'string' && sch.name) hint = { type: 'apiKey', in: where, name: clip(sch.name, 100) };
    } else if (type === 'oauth2') {
      hint = { type: 'oauth2' };
    } else if (type === 'openIdConnect') {
      hint = { type: 'openIdConnect' };
    }
    if (!hint) continue;
    const key = JSON.stringify(hint);
    if (seen.has(key)) continue;
    seen.add(key);
    hints.push(hint);
    if (hints.length >= 10) break;
  }
  return hints;
}

// ----- request bodies -----

function baseMediaType(key) {
  return String(key).split(';')[0].trim().toLowerCase();
}

const JSON_LIKE_RE = /^application\/(?:.+\+)?json$/;

// The media type to send, from the key that was chosen: wildcards are sent as JSON or text.
function sendableType(base) {
  if (base === '*/*' || base === 'application/*' || JSON_LIKE_RE.test(base) && base.includes('*')) return 'application/json';
  if (base.endsWith('/*')) return base.startsWith('text/') ? 'text/plain' : 'application/octet-stream';
  return base;
}

function pickContentKey(content) {
  const keys = Object.keys(content).filter((k) => !isUnsafeKey(k));
  if (!keys.length) return null;
  const byBase = (test) => keys.find((k) => test(baseMediaType(k)));
  return (
    byBase((b) => b === 'application/json')
    || byBase((b) => JSON_LIKE_RE.test(b))
    || byBase((b) => b === 'application/x-www-form-urlencoded')
    || byBase((b) => b === 'multipart/form-data')
    || keys[0]
  );
}

function defaultBodySchema(type) {
  const structured = JSON_LIKE_RE.test(type) || type === 'application/x-www-form-urlencoded' || type === 'multipart/form-data' || type === 'application/json';
  return structured
    ? { type: 'object', description: 'The request body. The spec gives no schema for it.' }
    : { type: 'string', description: 'The request body as text. The spec gives no schema for it.' };
}

function styleOfQueryParam(p, schema) {
  const isArray = schema.type === 'array' || (Array.isArray(schema.type) && schema.type.includes('array'));
  const isObject = schema.type === 'object' || (Array.isArray(schema.type) && schema.type.includes('object'));
  if (!isArray && !isObject) return null;
  if (typeof p.collectionFormat === 'string') {
    const cf = p.collectionFormat;
    if (cf === 'multi') return { style: 'form', explode: true };
    if (cf === 'ssv') return { style: 'spaceDelimited', explode: false };
    if (cf === 'pipes') return { style: 'pipeDelimited', explode: false };
    return { style: 'form', explode: false };
  }
  const allowed = new Set(['form', 'spaceDelimited', 'pipeDelimited', 'deepObject']);
  const style = allowed.has(p.style) ? p.style : 'form';
  let explode;
  if (typeof p.explode === 'boolean') explode = p.explode;
  else explode = style === 'form' || style === 'deepObject';
  return { style, explode };
}

// ----- the compiler -----

// `fallbackBaseUrl` is the address to use when the spec names no server. `specUrl` is the address the spec
// document came from: OpenAPI 3 resolves a relative server address from there, not from the root of the host.
export function compileOpenApiSpec(spec, { fallbackBaseUrl = '', specUrl = '' } = {}) {
  if (!spec || typeof spec !== 'object' || (!spec.paths && !spec.openapi && !spec.swagger)) {
    throw apiError('Document does not appear to be a valid OpenAPI or Swagger specification.', 400);
  }
  const warnings = [];
  const warnSet = new Set();
  const warn = (message) => {
    if (warnSet.has(message)) return;
    warnSet.add(message);
    if (warnings.length < MAX_WARNINGS) warnings.push(message);
    else if (warnings.length === MAX_WARNINGS) warnings.push('More warnings were left out.');
  };

  let baseUrl = '';
  if (Array.isArray(spec.servers) && typeof spec.servers[0]?.url === 'string') {
    baseUrl = resolveServerUrl(spec.servers[0], warn, { strict: true });
  } else if (typeof spec.host === 'string' && spec.host.trim()) {
    const scheme = Array.isArray(spec.schemes) && spec.schemes.includes('https') ? 'https' : (spec.schemes?.[0] || 'https');
    const basePath = typeof spec.basePath === 'string' ? spec.basePath : '';
    baseUrl = `${scheme}://${spec.host.trim()}${basePath}`;
  } else if (typeof spec.basePath === 'string' && /^\/(?!\/)/.test(spec.basePath.trim()) && fallbackBaseUrl) {
    // Swagger 2 with no `host`: the host that gave the document, with the basePath of the spec.
    try {
      baseUrl = `${new URL(fallbackBaseUrl).origin}${spec.basePath.trim()}`;
    } catch {
      baseUrl = '';
    }
  }
  const relativeTo = specUrl || fallbackBaseUrl;
  if (baseUrl && !/^https?:\/\//i.test(baseUrl) && relativeTo) {
    try {
      baseUrl = new URL(baseUrl, relativeTo).href;
    } catch {
      baseUrl = fallbackBaseUrl;
    }
  }
  if (!baseUrl) baseUrl = fallbackBaseUrl;
  baseUrl = normalizeBase(baseUrl);

  const title = typeof spec.info?.title === 'string' && spec.info.title.trim() ? spec.info.title.trim() : 'OpenAPI Service';
  const description = typeof spec.info?.description === 'string' ? spec.info.description.trim().slice(0, 400) : '';
  const tools = [];
  const operations = {};
  const usedNames = new Set();
  let omittedOperations = 0;
  const topServerUrl = Array.isArray(spec.servers) && spec.servers[0] ? normalizeBase(resolveServerUrl(spec.servers[0], () => {})) : '';
  const specConsumes = Array.isArray(spec.consumes) ? spec.consumes.filter((c) => typeof c === 'string') : [];

  const paths = spec.paths && typeof spec.paths === 'object' ? spec.paths : {};
  for (const [pathTemplate, pathItemRaw] of ownEntries(paths)) {
    const pathItem = resolveRef(spec, pathItemRaw);
    if (!pathItem || typeof pathItem !== 'object') continue;
    const sharedParams = Array.isArray(pathItem.parameters) ? pathItem.parameters : [];

    for (const method of HTTP_METHODS) {
      const op = resolveRef(spec, pathItem[method]);
      if (!op || typeof op !== 'object') continue;
      if (tools.length >= MAX_OPENAPI_TOOLS) {
        omittedOperations += 1;
        continue;
      }

      const baseName = slugOperationName(method, pathTemplate, op.operationId);
      let toolName = baseName;
      let suffix = 2;
      while (usedNames.has(toolName)) {
        toolName = `${baseName.slice(0, 58)}_${suffix++}`;
      }
      usedNames.add(toolName);

      // Parameters by (in, name): the operation's entry replaces the entry of the path item.
      const byKey = new Map();
      for (const raw of [...sharedParams, ...(Array.isArray(op.parameters) ? op.parameters : [])]) {
        const followed = follow(spec, raw);
        if (followed.external) {
          warn(`A parameter $ref outside this document was not followed: ${clip(followed.external, 80)}`);
          continue;
        }
        if (followed.missing) warn(`A parameter $ref was not found in this document: ${clip(followed.missing, 80)}`);
        const p = followed.node;
        if (!p || typeof p !== 'object' || typeof p.name !== 'string' || isUnsafeKey(p.name)) continue;
        byKey.set(`${p.in}\u0000${p.name}`, p);
      }
      const allParams = [...byKey.values()];

      const consumesList = Array.isArray(op.consumes) ? op.consumes.filter((c) => typeof c === 'string') : specConsumes;
      const reqBody = resolveRef(spec, op.requestBody);

      const build = (cx) => {
        const properties = {};
        const required = [];
        const pathParams = [];
        const queryParams = [];
        const headerParams = [];
        const queryStyles = {};
        const formFields = [];

        for (const p of allParams) {
          if (p.in === 'body' || p.in === 'cookie') continue;
          if (p.in === 'formData') {
            formFields.push(p);
            continue;
          }
          if (p.in !== 'path' && p.in !== 'query' && p.in !== 'header') continue;
          cx.mode = 'param';
          let schemaSource = p.schema || p;
          if (!p.schema && p.content && typeof p.content === 'object') {
            const first = Object.values(p.content).find((c) => c && typeof c === 'object' && c.schema);
            if (first) schemaSource = first.schema;
          }
          const propSchema = simplifySchema(cx, schemaSource, 0, 'string');
          if (p.description && !propSchema.description) propSchema.description = String(p.description).slice(0, 240);
          if (p.deprecated === true && !/deprecated/i.test(propSchema.description || '')) {
            propSchema.description = withNote('Deprecated.', propSchema.description);
          }
          properties[p.name] = propSchema;
          if (p.required || p.in === 'path') required.push(p.name);
          if (p.in === 'path') pathParams.push(p.name);
          else if (p.in === 'query') {
            if (!queryParams.includes(p.name)) queryParams.push(p.name);
            const st = styleOfQueryParam(p, propSchema);
            if (st) queryStyles[p.name] = st;
          } else if (!headerParams.includes(p.name)) headerParams.push(p.name);
        }

        // A placeholder in the path that no parameter declares is a required text parameter.
        for (const m of pathTemplate.matchAll(/\{([^{}/]+)\}/g)) {
          const name = m[1];
          if (isUnsafeKey(name) || pathParams.includes(name)) continue;
          pathParams.push(name);
          if (!Object.hasOwn(properties, name)) properties[name] = { type: 'string', description: 'A part of the path.' };
          required.push(name);
        }

        let hasBody = false;
        let bodyContentType = null;
        cx.mode = 'request';
        const content = reqBody && typeof reqBody === 'object' && reqBody.content && typeof reqBody.content === 'object'
          ? reqBody.content
          : null;
        const chosenKey = content ? pickContentKey(content) : null;
        if (chosenKey) {
          hasBody = true;
          const base = sendableType(baseMediaType(chosenKey));
          if (base !== 'application/json') bodyContentType = base;
          const media = content[chosenKey];
          properties.body = media && typeof media === 'object' && media.schema
            ? simplifySchema(cx, media.schema)
            : defaultBodySchema(base);
          if (reqBody.required) required.push('body');
        } else {
          const bodyParam = allParams.find((p) => p.in === 'body');
          if (bodyParam) {
            hasBody = true;
            properties.body = simplifySchema(cx, bodyParam.schema || { type: 'object' });
            if (bodyParam.required) required.push('body');
            const wanted = consumesList.find((c) => JSON_LIKE_RE.test(baseMediaType(c)));
            const first = consumesList[0];
            if (!wanted && first) bodyContentType = sendableType(baseMediaType(first));
          } else if (formFields.length) {
            hasBody = true;
            const bodyProps = {};
            const bodyRequired = [];
            let hasFile = false;
            for (const p of formFields) {
              if (p.type === 'file') {
                hasFile = true;
                bodyProps[p.name] = { type: 'string', format: 'binary', description: withNote(p.description ? String(p.description) : '', 'File content.') };
              } else {
                bodyProps[p.name] = simplifySchema(cx, p, 0, 'string');
                if (p.description && !bodyProps[p.name].description) bodyProps[p.name].description = String(p.description).slice(0, 240);
              }
              if (p.required) bodyRequired.push(p.name);
            }
            const bases = consumesList.map(baseMediaType);
            bodyContentType = hasFile || bases.includes('multipart/form-data')
              ? 'multipart/form-data'
              : 'application/x-www-form-urlencoded';
            if (!hasFile && !bases.includes('multipart/form-data') && bases.length && !bases.includes('application/x-www-form-urlencoded')) {
              bodyContentType = 'application/x-www-form-urlencoded';
            }
            properties.body = { type: 'object', properties: bodyProps };
            if (bodyRequired.length) properties.body.required = bodyRequired;
            if (bodyRequired.length) required.push('body');
          }
        }
        return { properties, required, pathParams, queryParams, headerParams, queryStyles, hasBody, bodyContentType };
      };

      // Every tool gets the deepest schema that fits its budget of nodes and of JSON text.
      let built = null;
      for (const maxDepth of DEPTH_STEPS) {
        const cx = newContext(spec, warn, maxDepth, 'param');
        built = build(cx);
        const size = JSON.stringify(built.properties).length;
        if (!cx.overflow && size <= MAX_TOOL_SCHEMA_JSON) break;
        if (maxDepth === 0) warn(`The schema of "${toolName}" is very large and was cut down.`);
      }
      const { properties, required, pathParams, queryParams, headerParams, queryStyles, hasBody, bodyContentType } = built;

      // The connection has one base URL: an operation that names another server is told apart in warnings.
      const opServer = Array.isArray(op.servers) && op.servers[0]
        ? op.servers[0]
        : (Array.isArray(pathItem.servers) && pathItem.servers[0] ? pathItem.servers[0] : null);
      if (opServer) {
        const url = normalizeBase(resolveServerUrl(opServer, warn));
        if (url && url !== topServerUrl) {
          warn(`${method.toUpperCase()} ${clip(pathTemplate, 60)} names the server ${clip(url, 80)}; calls go to the base URL of the connection.`);
        }
      }

      const upperMethod = method.toUpperCase();
      const isRead = upperMethod === 'GET' || upperMethod === 'HEAD' || upperMethod === 'OPTIONS';
      const isDelete = upperMethod === 'DELETE';
      const summaryText = [op.summary, op.description].filter((s) => typeof s === 'string' && s.trim()).join(' — ');
      const baseDescription = summaryText || `${upperMethod} ${pathTemplate}`;
      const toolDescription = (op.deprecated === true ? `[Deprecated] ${baseDescription}` : baseDescription).slice(0, 320);

      tools.push({
        name: toolName,
        title: typeof op.summary === 'string' && op.summary.trim() ? op.summary.trim().slice(0, 120) : `${upperMethod} ${pathTemplate}`,
        description: toolDescription,
        inputSchema: {
          type: 'object',
          properties,
          ...(required.length ? { required: [...new Set(required)] } : {}),
        },
        annotations: {
          readOnlyHint: isRead,
          destructiveHint: isDelete,
          idempotentHint: isRead || upperMethod === 'PUT' || isDelete,
          openWorldHint: true,
          // The operation can say what it is: `x-loop-kind: payment` makes Loop ask before it (lib/policies.mjs).
          ...(typeof op['x-loop-kind'] === 'string' && op['x-loop-kind'].trim() ? { 'x-loop-kind': op['x-loop-kind'].trim().toLowerCase().slice(0, 32) } : {}),
        },
      });

      operations[toolName] = {
        method: upperMethod,
        path: pathTemplate,
        pathParams,
        queryParams,
        headerParams,
        hasBody,
        ...(bodyContentType ? { bodyContentType } : {}),
        ...(Object.keys(queryStyles).length ? { queryStyles } : {}),
      };
    }
  }

  if (tools.length === 0) {
    throw apiError('OpenAPI specification contained no callable HTTP operations.', 400);
  }
  if (omittedOperations > 0) {
    warn(`${omittedOperations} operations were left out: Loop reads at most ${MAX_OPENAPI_TOOLS} per API.`);
  }

  return { title, description, baseUrl, tools, operations, omittedOperations, securityHints: securityHintsOf(spec), warnings };
}
