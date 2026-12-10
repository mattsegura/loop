// A form from what a tool asks for: its JSON schema → fields that a person can fill in, and back. It draws nothing.

const isMap = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const list = (v) => (Array.isArray(v) ? v : []);

/** "project_id" → "Project ID", "maxResults" → "Max results" */
export function wordsOf(name) {
  const words = String(name).replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[_\-.]+/g, ' ').trim().toLowerCase().replace(/\b(id|ids|url|urls|api|sql|html|json|csv|pdf|cc|bcc|utc|ip|ai)\b/g, (word) => word.toUpperCase().replace(/S$/, 's'));
  return words ? words[0].toUpperCase() + words.slice(1) : String(name);
}

/** What a value must be, in one plain schema: no $ref, no "this or nothing". */
function plain(schema, root, depth = 0) {
  if (!isMap(schema) || depth > 6) return {};
  const about = Object.fromEntries(['title', 'description', 'default'].filter((k) => schema[k] !== undefined).map((k) => [k, schema[k]]));
  if (typeof schema.$ref === 'string' && schema.$ref.startsWith('#/')) {
    const found = schema.$ref.slice(2).split('/').reduce((at, step) => at?.[step.replace(/~1/g, '/').replace(/~0/g, '~')], root);
    return { ...plain(found, root, depth + 1), ...about };
  }
  const either = schema.anyOf || schema.oneOf || (list(schema.allOf).length === 1 ? schema.allOf : null);
  if (!schema.type && Array.isArray(either)) {
    const real = either.map((one) => plain(one, root, depth + 1)).filter((one) => one.type !== 'null');
    if (real.length === 1) return { ...real[0], ...about };
    if (real.every((one) => one.enum || one.const !== undefined)) return { enum: real.flatMap((one) => one.enum || [one.const]), ...about };
    return { type: real.some((one) => one.type === 'string') ? 'string' : 'object', ...about };
  }
  if (Array.isArray(schema.type)) {
    const types = schema.type.filter((t) => t !== 'null');
    return { ...schema, type: types.length === 1 ? types[0] : types.includes('string') ? 'string' : 'object' };
  }
  return schema;
}

const LONG = /^(body|text|content|contents|message|markdown|html|query|sql|code|prompt|description|instructions|script|summary|notes?)$/i;
const SECRET = /pass(word|phrase)|secret|api_?key|access_?token|private_?key/i;

/** The kind of a field: choice, yes (or no), number, lines (one value on each line), long, secret, text, json. */
function kindOf(p, name) {
  if (Array.isArray(p.enum) && p.enum.every((v) => !isMap(v))) return 'choice';
  if (p.type === 'boolean') return 'yes';
  if (p.type === 'number' || p.type === 'integer') return 'number';
  if (p.type === 'array') return ['string', 'number', 'integer'].includes(p.items?.type) ? 'lines' : 'json';
  if (p.type === 'object' || (!p.type && (p.properties || p.items))) return 'json';
  return SECRET.test(name) ? 'secret' : LONG.test(name) || p.maxLength > 300 ? 'long' : 'text';
}

/** The fields of a tool, the necessary ones first: [{ name, label, kind, must, hint, start, options, whole }]. */
export function fieldsOf(schema) {
  const root = isMap(schema) ? schema : {};
  const must = new Set(list(root.required));
  return Object.entries(isMap(root.properties) ? root.properties : {}).map(([name, raw]) => {
    const p = plain(raw, root);
    if (isMap(p.items)) p.items = plain(p.items, root);
    const kind = kindOf(p, name);
    const start = p.default === undefined || p.default === null ? '' : kind === 'lines' ? list(p.default).join('\n') : kind === 'json' ? JSON.stringify(p.default, null, 2) : String(p.default);
    return {
      name,
      kind,
      must: must.has(name),
      label: typeof p.title === 'string' && p.title ? p.title : wordsOf(name),
      hint: String(p.description || '').trim(),
      start,
      options: kind === 'choice' ? p.enum.filter((v) => v !== null) : [],
      whole: p.type === 'integer',
      numbers: kind === 'lines' && p.items.type !== 'string',
    };
  }).sort((a, b) => Number(b.must) - Number(a.must));
}

/** What the person typed, as the tool wants it. undefined = nothing. Throws a sentence when it does not fit. */
export function readField(field, typed) {
  const text = String(typed ?? '');
  if (!text.trim()) {
    if (field.must) throw new Error(field.kind === 'choice' || field.kind === 'yes' ? 'Choose one.' : 'Fill this in.');
    return undefined;
  }
  const number = (word) => {
    const n = Number(word.replace(/,/g, '').trim());
    if (!Number.isFinite(n) || (field.whole && !Number.isInteger(n))) throw new Error(field.whole ? 'Type a whole number.' : 'Type a number.');
    return n;
  };
  if (field.kind === 'number') return number(text);
  if (field.kind === 'yes') return text === 'true';
  if (field.kind === 'choice') return field.options.find((v) => String(v) === text);
  if (field.kind === 'lines') return text.split('\n').map((line) => line.trim()).filter(Boolean).map((line) => (field.numbers ? number(line) : line));
  if (field.kind === 'json') {
    try { return JSON.parse(text); } catch { throw new Error('This is not complete. Look at its brackets and quotes.'); }
  }
  return text;
}

/** The other way: a value that a tool got before, as the text of its field. */
export const textOf = (field, value) => (value === undefined || value === null ? '' : field.kind === 'lines' && Array.isArray(value) ? value.join('\n') : typeof value === 'object' ? JSON.stringify(value, null, 2) : String(value));
