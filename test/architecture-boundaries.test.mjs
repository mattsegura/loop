import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { isToolEnabled as storeIsToolEnabled } from '../lib/store.mjs';
import { isToolEnabled as leafIsToolEnabled } from '../lib/tool-enabled.mjs';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const LIB_DIR = path.join(ROOT_DIR, 'lib');

const STATIC_IMPORT_EXPORT_RE =
  /(?:^|[;\n])\s*(?:import\s+(?:(?:[$\w]+(?:\s*,\s*(?:\*\s+as\s+[$\w]+|\{[^};]*\}))?|\*\s+as\s+[$\w]+|\{[^};]*\})\s+from\s+)?|export\s+(?:\*(?:\s+as\s+[$\w]+)?|\{[^};]*\})\s+from\s+)(['"])([^'"]+)\1/g;

const DYNAMIC_IMPORT_LITERAL_RE = /\bimport\s*\(\s*(['"])([^'"]+)\1\s*\)/g;

function toPosix(filePath) {
  return filePath.split(path.sep).join('/');
}

function walkMjsFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkMjsFiles(full));
    } else if (entry.isFile() && entry.name.endsWith('.mjs')) {
      out.push(full);
    }
  }
  return out.sort();
}

function stripCommentsAndTemplates(source) {
  let out = '';
  const n = source.length;
  let i = 0;

  function skipTemplate(start) {
    let pos = start + 1;
    out += ' ';
    while (pos < n) {
      const ch = source[pos];
      if (ch === '\\') {
        if (source[pos + 1] === '\n') out += '\n';
        pos += 2;
        continue;
      }
      if (ch === '`') return pos + 1;
      if (ch === '$' && source[pos + 1] === '{') {
        pos += 2;
        let depth = 1;
        while (pos < n && depth > 0) {
          const c = source[pos];
          const next = source[pos + 1];
          if (c === '\\') {
            if (next === '\n') out += '\n';
            pos += 2;
          } else if (c === '/' && next === '/') {
            pos += 2;
            while (pos < n && source[pos] !== '\n') pos += 1;
          } else if (c === '/' && next === '*') {
            pos += 2;
            while (pos < n && !(source[pos] === '*' && source[pos + 1] === '/')) {
              if (source[pos] === '\n') out += '\n';
              pos += 1;
            }
            pos += 2;
          } else if (c === '\'' || c === '"') {
            const q = c;
            pos += 1;
            while (pos < n) {
              const sc = source[pos];
              pos += 1;
              if (sc === '\\') {
                if (pos < n && source[pos] === '\n') out += '\n';
                pos += 1;
              } else if (sc === q || sc === '\n') {
                if (sc === '\n') out += '\n';
                break;
              }
            }
          } else if (c === '`') {
            pos = skipTemplate(pos);
          } else if (c === '{') {
            depth += 1;
            pos += 1;
          } else if (c === '}') {
            depth -= 1;
            pos += 1;
          } else {
            if (c === '\n') out += '\n';
            pos += 1;
          }
        }
        continue;
      }
      if (ch === '\n') out += '\n';
      pos += 1;
    }
    return pos;
  }

  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < n && source[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < n && !(source[i] === '*' && source[i + 1] === '/')) {
        if (source[i] === '\n') out += '\n';
        i += 1;
      }
      i += 2;
      out += ' ';
      continue;
    }
    if (ch === '\'' || ch === '"') {
      const q = ch;
      out += ch;
      i += 1;
      while (i < n) {
        const sc = source[i];
        out += sc;
        i += 1;
        if (sc === '\\') {
          if (i < n) {
            out += source[i];
            i += 1;
          }
        } else if (sc === q || sc === '\n') {
          break;
        }
      }
      continue;
    }
    if (ch === '`') {
      i = skipTemplate(i);
      continue;
    }
    out += ch;
    i += 1;
  }

  return out;
}

function isLocalSpecifier(specifier) {
  return specifier.startsWith('./') || specifier.startsWith('../') || specifier.startsWith('/');
}

function resolveLocalSpecifier(fromFile, specifier, rootDir) {
  const resolved = specifier.startsWith('/')
    ? path.resolve(specifier)
    : path.resolve(path.dirname(fromFile), specifier);
  return toPosix(path.relative(rootDir, resolved));
}

function extractStaticSpecifiers(source) {
  const cleaned = stripCommentsAndTemplates(source);
  const specifiers = [];
  for (const match of cleaned.matchAll(STATIC_IMPORT_EXPORT_RE)) {
    specifiers.push(match[2]);
  }
  return specifiers;
}

function extractDynamicLiteralSpecifiers(source) {
  const cleaned = stripCommentsAndTemplates(source);
  const specifiers = [];
  for (const match of cleaned.matchAll(DYNAMIC_IMPORT_LITERAL_RE)) {
    specifiers.push(match[2]);
  }
  return specifiers;
}

function buildStaticImportGraph(rootDir, libDir) {
  const files = walkMjsFiles(libDir);
  const graph = new Map();
  for (const file of files) {
    const rel = toPosix(path.relative(rootDir, file));
    const source = readFileSync(file, 'utf8');
    const deps = new Set();
    for (const specifier of extractStaticSpecifiers(source)) {
      if (isLocalSpecifier(specifier)) {
        deps.add(resolveLocalSpecifier(file, specifier, rootDir));
      }
    }
    graph.set(rel, [...deps].sort());
  }
  return graph;
}

// Tarjan's Strongly Connected Components (SCC) algorithm.
// Returns all circular import clusters (SCC size > 1).
function findCircularSccs(graph) {
  let nextIndex = 0;
  const index = new Map();
  const lowlink = new Map();
  const onStack = new Set();
  const stack = [];
  const circular = [];

  function strongConnect(v) {
    index.set(v, nextIndex);
    lowlink.set(v, nextIndex);
    nextIndex += 1;
    stack.push(v);
    onStack.add(v);

    for (const w of graph.get(v) || []) {
      if (!graph.has(w)) continue;
      if (!index.has(w)) {
        strongConnect(w);
        lowlink.set(v, Math.min(lowlink.get(v), lowlink.get(w)));
      } else if (onStack.has(w)) {
        lowlink.set(v, Math.min(lowlink.get(v), index.get(w)));
      }
    }

    if (lowlink.get(v) === index.get(v)) {
      const component = [];
      while (true) {
        const w = stack.pop();
        onStack.delete(w);
        component.push(w);
        if (w === v) break;
      }
      if (component.length > 1) {
        circular.push(component.sort());
      }
    }
  }

  for (const node of graph.keys()) {
    if (!index.has(node)) strongConnect(node);
  }

  return circular.sort((a, b) => a[0].localeCompare(b[0]));
}

function isForbiddenRuntimeTarget(target) {
  return target === 'server.mjs' || target === 'lib/routes' || target.startsWith('lib/routes/');
}

test('lib/ has zero circular static ES import/export clusters (Tarjan SCC)', () => {
  // Sanity-check Tarjan SCC detection on a known synthetic cycle.
  const synthetic = new Map([
    ['a.mjs', ['b.mjs']],
    ['b.mjs', ['c.mjs', 'd.mjs']],
    ['c.mjs', ['a.mjs']],
    ['d.mjs', []],
  ]);
  assert.deepEqual(findCircularSccs(synthetic), [['a.mjs', 'b.mjs', 'c.mjs']]);

  const graph = buildStaticImportGraph(ROOT_DIR, LIB_DIR);
  assert.ok(graph.size > 0, 'expected .mjs modules under lib/');

  const circularClusters = findCircularSccs(graph);
  assert.deepEqual(
    circularClusters,
    [],
    `circular import cluster(s) found under lib/: ${JSON.stringify(circularClusters)}`,
  );
});

test('lib/tool-enabled.mjs has zero local imports and lib/store.mjs re-exports isToolEnabled', () => {
  const graph = buildStaticImportGraph(ROOT_DIR, LIB_DIR);
  assert.ok(graph.has('lib/tool-enabled.mjs'), 'lib/tool-enabled.mjs must exist');
  assert.deepEqual(
    graph.get('lib/tool-enabled.mjs'),
    [],
    'lib/tool-enabled.mjs must remain a zero-local-import leaf module',
  );

  // Backwards-compatible re-export check and behavior check.
  assert.equal(storeIsToolEnabled, leafIsToolEnabled);
  assert.equal(leafIsToolEnabled({}, 'ping'), true);
  assert.equal(leafIsToolEnabled({ allowedTools: ['ping'] }, 'ping'), true);
  assert.equal(leafIsToolEnabled({ allowedTools: ['ping'] }, 'pong'), false);
  assert.equal(leafIsToolEnabled({ disabledTools: ['ping'] }, 'ping'), false);
  assert.equal(leafIsToolEnabled({ allowedTools: ['ping'], disabledTools: ['ping'] }, 'ping'), false);
});

test('lib/runtime/ modules never import server.mjs or lib/routes/', () => {
  const graph = buildStaticImportGraph(ROOT_DIR, LIB_DIR);
  const runtimeFiles = [...graph.keys()].filter((rel) => rel.startsWith('lib/runtime/'));
  assert.ok(runtimeFiles.length > 0, 'expected at least one module under lib/runtime/');

  const violations = [];

  for (const runtimeFile of runtimeFiles) {
    // Check direct and transitive static ES imports.
    const visited = new Set([runtimeFile]);
    const queue = [runtimeFile];
    while (queue.length > 0) {
      const current = queue.shift();
      for (const target of graph.get(current) || []) {
        if (isForbiddenRuntimeTarget(target)) {
          violations.push(`${runtimeFile} -> ${target} (via ${current})`);
        } else if (graph.has(target) && !visited.has(target)) {
          visited.add(target);
          queue.push(target);
        }
      }
    }

    // Check dynamic literal imports in runtime modules as well.
    const absPath = path.join(ROOT_DIR, runtimeFile);
    const source = readFileSync(absPath, 'utf8');
    for (const specifier of extractDynamicLiteralSpecifiers(source)) {
      if (!isLocalSpecifier(specifier)) continue;
      const target = resolveLocalSpecifier(absPath, specifier, ROOT_DIR);
      if (isForbiddenRuntimeTarget(target)) {
        violations.push(`${runtimeFile} -> ${target} (dynamic import)`);
      }
    }
  }

  assert.deepEqual(
    violations,
    [],
    `lib/runtime/ modules must not import server.mjs or lib/routes/: ${violations.join(', ')}`,
  );
});
