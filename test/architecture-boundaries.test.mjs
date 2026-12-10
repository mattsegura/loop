import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { DASHBOARD_PAGES, dashboardUrl } from '../lib/dashboard-urls.mjs';
import { isToolEnabled as storeIsToolEnabled } from '../lib/store.mjs';
import { isToolEnabled as leafIsToolEnabled } from '../lib/tool-enabled.mjs';
import { ATLAS_PATH, renderArchitectureAtlas } from '../scripts/generate-architecture-atlas.mjs';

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

test('pure leaf registries (lib/dashboard-urls.mjs, lib/error-codes.mjs) have zero local imports', () => {
  const graph = buildStaticImportGraph(ROOT_DIR, LIB_DIR);
  for (const leaf of ['lib/dashboard-urls.mjs', 'lib/error-codes.mjs']) {
    assert.ok(graph.has(leaf), `${leaf} must exist`);
    assert.deepEqual(graph.get(leaf), [], `${leaf} must stay a zero-local-import pure registry`);
  }
});

test('open-core boundary: server.mjs and lib/ (except lib/cloud.mjs) never import cloud/', () => {
  const files = [path.join(ROOT_DIR, 'server.mjs'), ...walkMjsFiles(LIB_DIR)];
  const violations = [];
  for (const file of files) {
    const rel = toPosix(path.relative(ROOT_DIR, file));
    if (rel === 'lib/cloud.mjs') continue;
    const source = readFileSync(file, 'utf8');
    for (const spec of [...extractStaticSpecifiers(source), ...extractDynamicLiteralSpecifiers(source)]) {
      if (!isLocalSpecifier(spec)) continue;
      const target = resolveLocalSpecifier(file, spec, ROOT_DIR);
      if (target === 'cloud' || target.startsWith('cloud/')) {
        violations.push(`${rel} -> ${target}`);
      }
    }
  }
  assert.deepEqual(violations, [], `Open-core boundary violated by direct cloud/ imports: ${violations.join(', ')}`);
});

test('deleted dead layers (redis-coord, ioredis, private tunnel) do not exist in runtime code', () => {
  assert.equal(existsSync(path.join(ROOT_DIR, 'cloud/redis-coord.mjs')), false, 'cloud/redis-coord.mjs must remain deleted');
  const pkg = JSON.parse(readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf8'));
  assert.equal(pkg.dependencies?.ioredis, undefined, 'ioredis must not be in package.json dependencies');
  assert.equal(pkg.optionalDependencies?.ioredis, undefined, 'ioredis must not be in optionalDependencies');

  const scanDirs = ['lib', 'cloud', 'public', 'scripts']
    .map((d) => path.join(ROOT_DIR, d))
    .filter((d) => existsSync(d));
  const files = [path.join(ROOT_DIR, 'server.mjs')];
  const walkAnyJs = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walkAnyJs(full);
      else if (entry.isFile() && (entry.name.endsWith('.mjs') || entry.name.endsWith('.js'))) files.push(full);
    }
  };
  for (const d of scanDirs) walkAnyJs(d);

  const forbidden = [
    { name: 'redis-coord.mjs', re: /\bredis-coord\.mjs\b/ },
    { name: 'redisCoord', re: /\bredisCoord\b/ },
    { name: 'ioredis', re: /['"]ioredis['"]/ },
    { name: '/api/local/tunnel/invoke', re: /\/api\/local\/tunnel\/invoke\b/ },
    { name: 'tunnelFetch', re: /\btunnelFetch\b/ },
    { name: 'cloudflare_tunnel', re: /\bcloudflare_tunnel\b/ },
  ];
  const hits = [];
  for (const file of files) {
    const rel = toPosix(path.relative(ROOT_DIR, file));
    const source = stripCommentsAndTemplates(readFileSync(file, 'utf8'));
    for (const { name, re } of forbidden) {
      if (re.test(source)) hits.push(`${rel}: ${name}`);
    }
  }
  assert.deepEqual(hits, [], `Removed dead-layer symbols found in runtime code: ${hits.join(', ')}`);
});

test('Guard and Vault-PIN security chokepoints are used by all mutating route handlers', () => {
  const routesDir = path.join(ROOT_DIR, 'lib/routes');
  const routeFiles = walkMjsFiles(routesDir);

  for (const file of routeFiles) {
    const rel = toPosix(path.relative(ROOT_DIR, file));
    if (rel === 'lib/routes/rebind-guard.mjs') continue;
    const src = readFileSync(file, 'utf8');
    const code = stripCommentsAndTemplates(src);
    if (/\brebindSecrets\s*===\s*true\b|\brebindSecrets\s*:\s*true\b/.test(code)) {
      const imports = extractStaticSpecifiers(src).map((s) => (isLocalSpecifier(s) ? resolveLocalSpecifier(file, s, ROOT_DIR) : s));
      assert.ok(imports.includes('lib/routes/rebind-guard.mjs'), `${rel} handles rebindSecrets without importing lib/routes/rebind-guard.mjs`);
    }
  }

  for (const rel of ['lib/routes/agents.mjs', 'lib/routes/oauth-consent.mjs', 'lib/routes/device-auth.mjs']) {
    const file = path.join(ROOT_DIR, rel);
    const src = readFileSync(file, 'utf8');
    const imports = extractStaticSpecifiers(src).map((s) => (isLocalSpecifier(s) ? resolveLocalSpecifier(file, s, ROOT_DIR) : s));
    assert.ok(imports.includes('lib/routes/approval-mode-guard.mjs'), `${rel} must import lib/routes/approval-mode-guard.mjs`);
    assert.match(stripCommentsAndTemplates(src), /\bapprovalModeRefusal\s*\(/, `${rel} must call approvalModeRefusal()`);
  }

  for (const rel of [
    'lib/routes/vault-and-settings.mjs',
    'lib/routes/card-maker.mjs',
    'lib/routes/one-password.mjs',
    'lib/routes/removed.mjs',
  ]) {
    const file = path.join(ROOT_DIR, rel);
    const src = readFileSync(file, 'utf8');
    const imports = extractStaticSpecifiers(src).map((s) => (isLocalSpecifier(s) ? resolveLocalSpecifier(file, s, ROOT_DIR) : s));
    assert.ok(imports.includes('lib/routes/vault-protection.mjs'), `${rel} must import lib/routes/vault-protection.mjs`);
    assert.match(stripCommentsAndTemplates(src), /\bisProtectedVaultItem\s*\(/, `${rel} must call isProtectedVaultItem()`);
  }
});

test('OAuth agent post-wait access drift check keys on agent id, never tokenHash', () => {
  const gatewaySrc = stripCommentsAndTemplates(readFileSync(path.join(ROOT_DIR, 'lib/mcp/execution-gateway.mjs'), 'utf8'));
  assert.doesNotMatch(
    gatewaySrc,
    /access\.agent\?\.tokenHash/,
    'execution-gateway.mjs must not gate post-approval/post-wait drift checks on access.agent?.tokenHash (OAuth agents have no static tokenHash)',
  );
  assert.match(
    gatewaySrc,
    /access\?\.agent\?\.id|access\.agent\?\.id|agent\?\.id/,
    'execution-gateway.mjs must check live agent id for access drift',
  );
});

test('dashboard deep-link registry resolves to valid UI sections/rows and lib/mcp/ emits no legacy hashes', () => {
  const appJs = readFileSync(path.join(ROOT_DIR, 'public/app.js'), 'utf8');
  const pagesBlock = appJs.match(/const PAGES = \{([\s\S]*?)\n\};/);
  assert.ok(pagesBlock, 'Could not locate PAGES router table in public/app.js');
  const validSections = new Set(
    [...pagesBlock[1].matchAll(/^\s{2}([a-z]+):/gm)].map((m) => m[1]),
  );
  validSections.add('connections');

  const settingsJs = readFileSync(path.join(ROOT_DIR, 'public/ui/settings.js'), 'utf8');
  const rowsBlock = settingsJs.match(/const rows = \{([\s\S]*?)\n\s*\};/);
  assert.ok(rowsBlock, 'Could not locate rows table in public/ui/settings.js');
  const validSettingsRows = new Set(
    [...rowsBlock[1].matchAll(/\b([a-zA-Z0-9]+):\s*[a-zA-Z0-9]+Row\(/g)].map((m) => m[1].toLowerCase()),
  );
  validSettingsRows.add('people');

  for (const [name, entry] of Object.entries(DASHBOARD_PAGES)) {
    const built = typeof entry === 'function' ? dashboardUrl('https://loop.example', name, 'sample-id', 'agent-id') : dashboardUrl('https://loop.example', name);
    const hashIdx = built.indexOf('#');
    assert.ok(hashIdx >= 0, `DASHBOARD_PAGES.${name} must include a # hash: ${built}`);
    const rawHash = built.slice(hashIdx + 1);
    const section = rawHash.split(/[/?=]/)[0].toLowerCase();
    assert.ok(validSections.has(section), `DASHBOARD_PAGES.${name} points to unknown UI section "#${section}" (${built})`);
    if (section === 'settings') {
      const sub = (rawHash.split('?')[0].split('/')[1] || '').toLowerCase();
      assert.ok(validSettingsRows.has(sub), `DASHBOARD_PAGES.${name} points to unknown settings row "#settings/${sub}" (${built})`);
    }
  }

  const mcpFiles = walkMjsFiles(path.join(ROOT_DIR, 'lib/mcp'));
  const legacyHits = [];
  for (const file of mcpFiles) {
    const rel = toPosix(path.relative(ROOT_DIR, file));
    const src = readFileSync(file, 'utf8');
    if (/#catalog\b|#settings\/security\b|#connections\?conn=/.test(src)) {
      legacyHits.push(rel);
    }
  }
  assert.deepEqual(legacyHits, [], `Hardcoded legacy dashboard hash found in lib/mcp/: ${legacyHits.join(', ')}`);
});

test('MCP handler guidance uses canonical profile/profiles terminology, never deprecated project/projects hints', () => {
  const handlerFiles = walkMjsFiles(path.join(ROOT_DIR, 'lib/mcp/handlers'));
  const violations = [];
  const deprecatedHintRe = /loop__(?:search|inspect|write|save)\s*\([^)]*type\s*:\s*['"`]projects?['"`]/g;
  for (const file of handlerFiles) {
    const rel = toPosix(path.relative(ROOT_DIR, file));
    const src = readFileSync(file, 'utf8');
    const noLineComments = src.replace(/^\s*\/\/.*$/gm, '');
    if (deprecatedHintRe.test(noLineComments)) {
      violations.push(rel);
    }
  }
  assert.deepEqual(violations, [], `Deprecated project/projects MCP tool call hint found in: ${violations.join(', ')}`);
});

test('docs/ARCHITECTURE.md matches scripts/generate-architecture-atlas.mjs output', () => {
  assert.ok(existsSync(ATLAS_PATH), 'docs/ARCHITECTURE.md must exist (run node scripts/generate-architecture-atlas.mjs)');
  const actual = readFileSync(ATLAS_PATH, 'utf8');
  const expected = renderArchitectureAtlas();
  assert.equal(actual, expected, 'docs/ARCHITECTURE.md is out of date; run: node scripts/generate-architecture-atlas.mjs');
});
