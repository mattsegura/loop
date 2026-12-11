#!/usr/bin/env node
// Compares the vendored table of agent folders (lib/agents/agent-paths.json) with its source: the agent definitions
// of vercel-labs/skills (src/agents/definitions.ts, MIT). These folders change often, so a weekly workflow
// (.github/workflows/agent-paths-sync.yml) runs this check and reports each difference.
//
// Usage:
//   node scripts/check-agent-paths.mjs                    Read the source from its URL (the table names it).
//   node scripts/check-agent-paths.mjs --source <file>    Read the source from a file (or another URL).
//   node scripts/check-agent-paths.mjs --json             Print the result as JSON.
//   node scripts/check-agent-paths.mjs --markdown         Print the result as Markdown (for an issue).
//
// Exit code: 0 when the table agrees with the source, 1 when it does not, 2 when the source cannot be read.
// The check changes no file: a person reads the difference and edits agent-paths.json.

import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isMainModule } from '../../lib/base/main-module.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const AGENT_PATHS_FILE = path.join(ROOT, 'lib', 'agents', 'agent-paths.json');

// `const <name> = process.env.<VAR>?.trim() || join(home, '<dir>');`
const ENV_HOME_RE = /^const\s+(\w+)\s*=\s*process\.env\.(\w+)\?\.trim\(\)\s*\|\|\s*join\(\s*home\s*,\s*((?:'[^']*'\s*,?\s*)+)\);/gm;

function joinedParts(args) {
  return [...args.matchAll(/'([^']*)'/g)].map((m) => m[1]).join('/').replace(/\/+/g, '/');
}

/** The variables of the source that hold a base folder, as paths of the table: { claudeHome: "${CLAUDE_CONFIG_DIR:-~/.claude}" }. */
export function parseUpstreamBases(source) {
  const bases = { home: '~', configHome: '${XDG_CONFIG_HOME:-~/.config}' };
  for (const match of String(source).matchAll(ENV_HOME_RE)) {
    bases[match[1]] = `\${${match[2]}:-~/${joinedParts(match[3])}}`;
  }
  return bases;
}

/** An expression of the source as a path of the table. An expression that is not `join(<base>, ...)` stays as its text. */
export function normalizeUpstreamPath(expression, bases) {
  const text = String(expression || '').trim().replace(/,\s*$/, '');
  const join = /^join\(\s*(\w+)\s*,\s*((?:'[^']*'\s*,?\s*)+)\)$/.exec(text);
  if (join && bases[join[1]]) return `${bases[join[1]]}/${joinedParts(join[2])}`;
  const literal = /^'([^']*)'$/.exec(text);
  if (literal) return literal[1];
  if (bases[text]) return bases[text];
  return text.replace(/\s+/g, ' ');
}

/**
 * The agents of the source: { <name>: { displayName, skillsDir, globalSkillsDir } }, with the folders as paths of
 * the table. Reads only the fields that the table uses, so that other changes of the source file do not count.
 */
export function parseUpstreamDefinitions(source) {
  const text = String(source || '');
  const bases = parseUpstreamBases(text);
  const agents = {};
  const blockRe = /^ {2}(?:'([a-z0-9-]+)'|([a-z0-9]+)): \{\n([\s\S]*?)^ {2}\},?$/gm;
  for (const match of text.matchAll(blockRe)) {
    const body = match[3];
    const field = (name) => {
      const found = new RegExp(`^ {4}${name}:\\s*([^\\n]+?),?$`, 'm').exec(body);
      return found ? found[1].trim() : '';
    };
    const name = /^'([^']+)'$/.exec(field('name'))?.[1] || match[1] || match[2];
    const globalExpression = field('globalSkillsDir');
    if (!name || !globalExpression) continue;
    agents[name] = {
      displayName: /^'([^']*)'$/.exec(field('displayName'))?.[1] || name,
      skillsDir: normalizeUpstreamPath(field('skillsDir'), bases),
      globalSkillsDir: normalizeUpstreamPath(globalExpression, bases),
    };
  }
  return agents;
}

/**
 * The differences between the table and the source.
 *   changed   an agent of the table whose folder in the source is not the folder that the table recorded
 *   missing   an agent of the table that the source no longer has
 *   untracked how many agents of the source the table does not have (not a difference: the table is a part)
 */
export function diffAgentPaths(table, upstream) {
  const changed = [];
  const missing = [];
  const tracked = new Set();
  for (const agent of table.agents || []) {
    if (!agent.upstream) continue;
    tracked.add(agent.upstream);
    const source = upstream[agent.upstream];
    if (!source) {
      missing.push({ id: agent.id, upstream: agent.upstream });
      continue;
    }
    // `upstreamGlobalSkillsDir`: what the source said when Loop chose another folder on purpose.
    const recordedGlobal = agent.upstreamGlobalSkillsDir || agent.globalSkillsDir;
    if (recordedGlobal !== source.globalSkillsDir) {
      changed.push({ id: agent.id, upstream: agent.upstream, field: 'globalSkillsDir', table: recordedGlobal, source: source.globalSkillsDir });
    }
    const recordedProject = (agent.projectSkillsDirs || [])[0] || '';
    if (recordedProject !== source.skillsDir) {
      changed.push({ id: agent.id, upstream: agent.upstream, field: 'projectSkillsDirs[0]', table: recordedProject, source: source.skillsDir });
    }
  }
  const untracked = Object.keys(upstream).filter((name) => !tracked.has(name)).sort();
  return { ok: changed.length === 0 && missing.length === 0, changed, missing, untracked, sourceAgents: Object.keys(upstream).length };
}

export function formatAgentPathDiff(diff, { table, markdown = false } = {}) {
  const lines = [];
  const code = (value) => (markdown ? `\`${value}\`` : `"${value}"`);
  const source = table?.source ? `${table.source.name} ${table.source.file} (table synced ${table.source.syncedAt})` : 'the source';
  if (diff.ok) {
    lines.push(`The agent path table agrees with ${source}: ${diff.sourceAgents} agents in the source, ${diff.untracked.length} of them not in the table.`);
    return lines.join('\n');
  }
  lines.push(markdown ? `## The agent path table differs from ${source}` : `The agent path table differs from ${source}.`);
  lines.push('');
  for (const item of diff.changed) {
    lines.push(`- ${code(item.id)} (${item.upstream}) ${item.field}: the table has ${code(item.table)}, the source has ${code(item.source)}.`);
  }
  for (const item of diff.missing) {
    lines.push(`- ${code(item.id)}: the source no longer has ${code(item.upstream)}.`);
  }
  lines.push('');
  lines.push('Edit lib/agents/agent-paths.json (and its source.syncedAt), then run `node --test test/agent-paths.test.mjs`.');
  return lines.join('\n');
}

async function readSource(location, fetchImpl) {
  if (/^https?:\/\//i.test(location)) {
    const url = new URL(location);
    if (url.protocol !== 'https:') throw new Error('The source URL must use https://.');
    const res = await fetchImpl(url, { redirect: 'error', signal: AbortSignal.timeout(30_000) });
    if (!res.ok) throw new Error(`Could not read ${url.href} (HTTP ${res.status}).`);
    return res.text();
  }
  return readFile(path.resolve(location), 'utf8');
}

export async function runAgentPathCheck(argv = process.argv.slice(2), { fetchImpl = globalThis.fetch, log = console.log, tableFile = AGENT_PATHS_FILE } = {}) {
  let sourceLocation = '';
  let format = 'text';
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--source' && argv[i + 1]) sourceLocation = argv[++i];
    else if (argv[i].startsWith('--source=')) sourceLocation = argv[i].slice(9);
    else if (argv[i] === '--json') format = 'json';
    else if (argv[i] === '--markdown') format = 'markdown';
  }
  const table = JSON.parse(await readFile(tableFile, 'utf8'));
  let upstream;
  try {
    upstream = parseUpstreamDefinitions(await readSource(sourceLocation || table.source.url, fetchImpl));
  } catch (err) {
    log(`Could not read the source of the agent path table: ${err?.message || err}`);
    return { exitCode: 2 };
  }
  // A source with no agents means that its format changed: the check cannot say that the table is right.
  if (Object.keys(upstream).length < 10) {
    log('Could not read the agents of the source: its format changed. Update parseUpstreamDefinitions in scripts/check-agent-paths.mjs.');
    return { exitCode: 2 };
  }
  const diff = diffAgentPaths(table, upstream);
  log(format === 'json' ? JSON.stringify(diff, null, 2) : formatAgentPathDiff(diff, { table, markdown: format === 'markdown' }));
  return { exitCode: diff.ok ? 0 : 1, diff };
}

const isMain = isMainModule(import.meta.url);
if (isMain) {
  runAgentPathCheck().then(
    ({ exitCode }) => { process.exitCode = exitCode; },
    (err) => {
      console.error(`Error: ${err?.message || err}`);
      process.exitCode = 2;
    },
  );
}
