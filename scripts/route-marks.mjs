#!/usr/bin/env node
// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// What an agent can do of each /api/ route. The dashboard and the agents must not drift apart, so each route has a mark:
//
//   agent     an agent does this job too, with these calls: "search catalog" is loop__search with that type,
//             "save connection invite" is loop__save with that type and action, "run" is loop__run
//   owner     only the owner does it, and why
//   internal  no job of a person: the data of a page, a sign-in, or the talk between two computers
//
// `agent` and `owner` together: an agent does a part of the job. The routes of Loop Cloud are in cloud/route-marks.mjs.
// `node scripts/route-marks.mjs` lists each route that has no mark, and test/route-marks.test.mjs fails for it.

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  HANDOFF_REGISTRY,
  INSPECT_TYPES,
  SAVE_REGISTRY,
  SEARCH_TYPES,
  WRITE_REGISTRY,
} from '../lib/mcp/surface-registry.mjs';
import { isMainModule } from '../lib/main-module.mjs';
import { routeScopeOf } from '../lib/route-table.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const SECRET = { owner: 'Only the owner types or reads a secret.' };
const LIMITS = { owner: 'An agent cannot change what agents may do.' };
const DECISION = { owner: 'An agent cannot say yes to a call.' };
const ACCOUNT = { owner: 'Only the owner signs in to an account or out of it.' };
const COMPUTER = { owner: 'Only the owner says what a computer shares.' };
const PEOPLE = { owner: 'Only the owner says what another person may use.' };
const MEMORY_PLACE = { owner: 'Only the owner says which service keeps the notes.' };
const BACKUP = { owner: 'A backup holds all the data of the owner.' };
const BRING_BACK = { owner: 'Only the owner brings back what was there before.' };
const SHARE = { owner: 'Only the owner shows a skill or a profile to other people.' };
const PLACES = { owner: 'Only the owner sees where they are signed in.' };
const THIS_MAC = { owner: 'It reads the files of the agents on this computer.' };
const OWNER_SIGN_IN = { internal: 'The sign-in of the owner.' };
const LINK_PAGE = { internal: 'The page that opens a link.' };
const PAGE = { internal: 'The data of a page.' };

export const ROUTE_MARKS = Object.freeze({
  // Connections and the Catalog
  '/api/catalog': { agent: 'search catalog' },
  '/api/catalog/:id/add': { agent: 'write connection' },
  '/api/catalog/:id/connect-link': { agent: 'handoff connect_friend_account' },
  '/api/catalog/:id/picture': PAGE,
  '/api/mcps': { agent: ['search connections', 'write connection'] },
  '/api/mcps/:id': { agent: ['inspect connection', 'write connection', 'write connection delete'] },
  '/api/mcps/:id/accounts': { agent: 'write connection' },
  '/api/mcps/:id/app-sign-ins/:id[/open]': LINK_PAGE,
  '/api/mcps/:id/approve-name': { owner: 'Only the owner confirms a name that an agent wrote.' },
  '/api/mcps/:id/default-account': { agent: 'write connection' },
  '/api/mcps/:id/enable-for-agent': LIMITS,
  '/api/mcps/:id/hub-alternatives': { agent: 'search catalog' },
  '/api/mcps/:id/hub/apps': { agent: ['search catalog', 'search tools'] },
  '/api/mcps/:id/hub/apps/:id/authorize': { agent: 'write connection', ...ACCOUNT },
  '/api/mcps/:id/hub/apps/:id/tools': { agent: 'search tools' },
  '/api/mcps/:id/hub/extract': { agent: 'write connection' },
  '/api/mcps/:id/login': SECRET,
  '/api/mcps/:id/logo': PAGE,
  '/api/mcps/:id/oauth/disconnect': ACCOUNT,
  '/api/mcps/:id/oauth/start': { agent: 'write connection', ...ACCOUNT },
  '/api/mcps/:id/read-status': { agent: 'inspect connection' },
  '/api/mcps/:id/sync': { agent: 'write connection sync' },
  '/api/mcps/:id/toggle': { agent: 'write connection' },
  '/api/mcps/:id/tools/pin': { agent: 'write connection' },
  '/api/mcps/:id/tools/test': { agent: 'run' },
  '/api/mcps/:id/tools/toggle': { agent: 'write connection' },
  '/api/mcps/hub-key': SECRET,
  '/api/mcps/import': { agent: 'write connection' },
  '/api/mcps/import-api': { agent: 'write connection' },
  '/api/mcps/oauth/finish': ACCOUNT,
  '/api/mcps/probe': { agent: 'write connection' },
  '/api/services': { owner: 'A name on the Connections page that has no account yet.' },
  '/api/services/:id': { owner: 'A name on the Connections page that has no account yet.' },
  '/api/v1': { agent: 'run' },

  // Skills, Memory and the Vault
  '/api/skills': { agent: ['search skills', 'write skill'] },
  '/api/skills/:id': { agent: ['inspect skill', 'write skill', 'write skill delete'] },
  '/api/skills/:id/file': { agent: 'inspect skill' },
  '/api/skills/:id/versions[/:id/restore]': { agent: 'inspect skill', ...BRING_BACK },
  '/api/skills/from-link': { owner: 'Only the owner previews a skill from a public link in the dashboard; agents read links themselves and save with write skill.' },
  '/api/skills/keys': SECRET,
  '/api/removed': BRING_BACK,
  '/api/removed/:id[/restore]': BRING_BACK,
  '/api/memory': { agent: ['search memory', 'write memory'] },
  '/api/memory/:id': { agent: ['inspect memory', 'write memory', 'write memory delete'] },
  '/api/memory/:id/pin': { agent: 'write memory', owner: 'Only the owner puts a whole note in the start text of agents.' },
  '/api/memory/config': MEMORY_PLACE,
  '/api/memory/import/sources': { internal: 'A route that Loop refuses.' },
  '/api/memory/index': { agent: 'search memory' },
  '/api/memory/move-waiting': MEMORY_PLACE,
  '/api/memory/provider': MEMORY_PLACE,
  '/api/memory/test': MEMORY_PLACE,
  '/api/vault': { agent: ['search vault', 'write api_key'] },
  '/api/vault/:id': { agent: ['write api_key', 'write api_key delete'], owner: 'Only the owner says who uses a key and where.' },
  '/api/vault/:id/reveal|code': SECRET,
  '/api/vault/capture': { agent: 'handoff capture_secret', ...SECRET },
  '/api/vault/sources/1password': SECRET,
  '/api/vault/sources/1password/items': SECRET,
  '/api/vault/sources/privacy': SECRET,
  '/api/vault/sources/privacy/cards': SECRET,

  // Profiles, agents and what they may do
  '/api/profiles': { agent: ['search profiles', 'write profile'] },
  '/api/profiles/:id': { agent: ['inspect profile', 'write profile', 'write profile delete'], owner: 'Only the owner writes the instructions and the limits of a profile.' },
  '/api/profiles/:id/history[/:id/undo]': { agent: 'inspect profile', ...BRING_BACK },
  '/api/profiles/:id/export': { agent: ['inspect profile', 'handoff preview_profile_install'] },
  '/api/profiles/:id/invite': { agent: 'handoff connect_my_agent' },
  '/api/profiles/import': { agent: 'handoff preview_profile_install', owner: 'An agent reads the setup and gives the owner the install link.' },
  '/api/profiles/import/key-form': SECRET,
  '/api/profiles/import/preview': { agent: 'handoff preview_profile_install' },
  '/api/defaults': { agent: 'write job_default' },
  '/api/defaults/:id': { agent: ['write job_default', 'write job_default delete'] },
  '/api/agents': { agent: ['write agent', 'handoff connect_my_agent'], owner: 'An agent cannot make one that may do more than itself.' },
  '/api/agents/:id': { agent: ['inspect agent', 'write agent delete'], ...LIMITS },
  '/api/agents/:id/keys[/:id]': SECRET,
  '/api/agents/:id/link': { agent: 'handoff connect_my_agent' },
  '/api/agents/:id/rotate': SECRET,
  '/api/agents/:id/token': SECRET,
  '/api/agents/handoff': { agent: 'handoff connect_my_agent' },
  '/api/agents/install': { owner: 'It changes the settings of the agents on this computer.' },
  '/api/agents/installable': { owner: 'It changes the settings of the agents on this computer.' },
  '/api/clients/:id': LIMITS,
  '/api/access-sets': LIMITS,
  '/api/access-sets/:id': LIMITS,
  '/api/policies': { agent: 'inspect limits', ...LIMITS },
  '/api/policies/check': { agent: ['inspect tool', 'inspect limits'], ...LIMITS },
  '/api/import/sources': { owner: 'It reads the settings of the agents on this computer.' },
  '/api/on-this-mac': THIS_MAC,
  '/api/on-this-mac/add': THIS_MAC,

  // What waits, and what happened
  '/api/approvals': { agent: 'search status' },
  '/api/approvals/:id': { agent: 'search status' },
  '/api/approvals/:id/approve': DECISION,
  '/api/approvals/:id/decide': DECISION,
  '/api/approvals/:id/deny': DECISION,
  '/api/approvals/:id/let': DECISION,
  '/api/approvals/account-choices/:id': { agent: 'search status', owner: 'Only the owner picks the account of an agent.' },
  '/api/approvals/decide-all': DECISION,
  '/api/approvals/key-requests/:id[/open]': { agent: 'search status', ...SECRET },
  '/api/approvals/offline-computers/:id': { agent: 'search status', owner: 'Only the owner removes a line of "Needs you".' },
  '/api/approvals/needs/:id': DECISION,
  '/api/activity': { agent: ['search status', 'search activity', 'inspect call'] },

  // Computers
  '/api/local/connect': COMPUTER,
  '/api/local/connect/agent-requests/:id': LINK_PAGE,
  '/api/local/connect/import-to-cloud': COMPUTER,
  '/api/local/connect/link': COMPUTER,
  '/api/local/connect/status': COMPUTER,
  '/api/local/connect/sync': COMPUTER,
  '/api/local/mcps/:id/copy-to-cloud': COMPUTER,
  '/api/local/mcps/:id/demote': COMPUTER,
  '/api/local/mcps/:id/make-portable': COMPUTER,
  '/api/local/mcps/:id/promote': COMPUTER,
  '/api/local/mcps/:id/remote-access': COMPUTER,
  '/api/local/tool-setups': COMPUTER,
  '/api/local/tool-setups/:id/install': COMPUTER,
  '/api/local/tool-setups/:id/uninstall': COMPUTER,

  // The owner, other people and the plan
  '/api/auth/bring-back': OWNER_SIGN_IN,
  '/api/auth/claim-local': OWNER_SIGN_IN,
  '/api/auth/delete-loop': { owner: 'Only the owner deletes their Loop.' },
  '/api/auth/login': OWNER_SIGN_IN,
  '/api/auth/logout': OWNER_SIGN_IN,
  '/api/auth/password': SECRET,
  '/api/auth/places': PLACES,
  '/api/auth/places/:id': PLACES,
  '/api/auth/places/sign-out-others': PLACES,
  '/api/auth/setup': OWNER_SIGN_IN,
  '/api/auth/status': OWNER_SIGN_IN,
  '/api/auth/vault-password': SECRET,
  '/api/auth/vault-pin': SECRET,
  '/api/auth/vault-pin/off': SECRET,
  '/api/auth/vault-pin/reset': SECRET,
  '/api/oauth/device/:id[/approve|deny]': { owner: 'Only the owner lets an agent sign in.' },
  '/api/oauth/requests/:id[/approve|deny|status|switch-workspace]': { owner: 'Only the owner lets an agent sign in.' },
  '/api/agent-handoff/claim': LINK_PAGE,
  '/api/agent-handoff/preview': LINK_PAGE,
  '/api/agent-handoff/status': LINK_PAGE,
  '/api/billing/webhook': { internal: 'The payment service calls it.' },
  '/api/invites/lookup': LINK_PAGE,
  '/api/people': PEOPLE,
  '/api/shares': SHARE,
  '/api/shares/:id': SHARE,
  '/api/public-catalog': { internal: 'The data of the public catalog page (useloop.sh/catalog); agents search the catalog with loop__search.' },
  '/api/public-catalog/install-link': { internal: 'The public catalog page turns a listed profile into an install link; the person installs it on the Profile install page.' },
  '/api/public-catalog/skill': { internal: 'The public catalog page shows the text of a listed skill.' },
  '/api/public-catalog/publish-link': { owner: 'Only the owner publishes one of their skills to the public catalog, on GitHub under their own name.' },
  '/api/share': LINK_PAGE,
  '/api/share/:id': LINK_PAGE,
  '/api/share/:id/bundle|added': LINK_PAGE,
  '/api/settings': { owner: 'The settings of Loop are for the owner.' },
  '/api/export': BACKUP,
  '/api/restore': BACKUP,

  // Pages
  '/api/capability-map': { internal: 'The start text of an agent, for the page of that agent.' },
  '/api/inspector/audit': PAGE,
  '/api/inspector/context': PAGE,
  '/api/inspector/elicit/:id': PAGE,
  '/api/inspector/rpc': PAGE,
  '/api/inspector/trace': PAGE,
  '/api/onboarding': PAGE,
  '/api/overview': PAGE,
  '/api/search/reindex': PAGE,
  '/api/search/status': PAGE,
  '/api/setup/status': PAGE,
});

/* ---------- the routes of the code ---------- */

// /^\/api\/skills\/([^/]+)$/ is "/api/skills/:id", and a part that can be left out is in brackets.
function routeOfPattern(pattern) {
  let route = pattern.replaceAll('\\/', '/').replace(/\$$/, '');
  for (let before = ''; before !== route;) {
    before = route;
    route = route
      .replace(/\((?:\?:)?(\/[^()]*)\)\?/g, '[$1]')
      .replace(/\(([a-z|-]+)\)/g, '$1')
      .replace(/\((?!\?)[^()]*\)/g, ':id');
  }
  return route;
}

/** The /api/ routes of a source file: each path that a line compares with `pathname`. */
export function routesOf(source) {
  const routes = [];
  source.split('\n').forEach((line, i) => {
    if (!line.includes('pathname') || /^\s*(?:\/\/|\*)/.test(line)) return;
    // A text that ends with "/" is the start of several routes.
    for (const [, , route] of line.matchAll(/(['"`])(\/api\/[^'"`$]*[^'"`$/])\1/g)) routes.push({ route, line: i + 1 });
    for (const [, pattern] of line.matchAll(/\/\^(\\\/api\\\/(?:\\.|\[[^\]]*\]|[^/\\])*)\//g)) {
      // A pattern with no id in it checks several routes at once.
      if (/\((?!\?)/.test(pattern)) routes.push({ route: routeOfPattern(pattern), line: i + 1 });
    }
  });
  return routes;
}

function sourceFiles(root, dir) {
  const full = path.join(root, dir);
  if (!existsSync(full)) return [];
  return readdirSync(full, { withFileTypes: true }).flatMap((entry) => {
    const rel = `${dir}/${entry.name}`;
    return entry.isDirectory() ? sourceFiles(root, rel) : entry.name.endsWith('.mjs') ? [rel] : [];
  });
}

/* ---------- the check ---------- */

// server.mjs gives these to Loop Cloud, so their marks are in cloud/route-marks.mjs. Without cloud/ they do nothing.
const CLOUD_ROUTES = new Set(['/api/billing', '/api/invites', '/api/sms-agent']);

// What is wrong with a call of an `agent` mark, or ''. A call must be one that Loop has.
function wrongCall(call) {
  const [tool, type, action = 'save'] = String(call).split(' ');
  if (tool === 'run' || tool === 'resume') return '';
  if (tool === 'search') return SEARCH_TYPES.includes(type) ? '' : `loop__search has no type "${type}"`;
  if (tool === 'inspect') return INSPECT_TYPES.includes(type) ? '' : `loop__inspect has no type "${type}"`;
  if (tool === 'write') return WRITE_REGISTRY[type]?.actions.includes(action) ? '' : `loop__write has no type "${type}" with action "${action}"`;
  if (tool === 'handoff') return Object.hasOwn(HANDOFF_REGISTRY, type) ? '' : `loop__handoff has no action "${type}"`;
  if (tool !== 'save') return `"${call}" is not a call`;
  return SAVE_REGISTRY[type]?.actions.includes(action) ? '' : `loop__save has no type "${type}" with action "${action}"`;
}

function wrongMark(mark) {
  const kinds = Object.keys(mark).filter((kind) => mark[kind]?.length > 0).sort().join(' ');
  if (!['agent', 'agent owner', 'internal', 'owner'].includes(kinds)) return 'a mark is agent, owner, agent and owner, or internal';
  return [mark.agent || []].flat().map(wrongCall).find(Boolean) || '';
}

/** What is wrong, one line each: a route without a mark, a mark without a route, or a mark that is not true. */
export async function routeMarkProblems(root = ROOT) {
  const cloudMarks = path.join(root, 'cloud', 'route-marks.mjs');
  const hasCloud = existsSync(cloudMarks);
  const marks = { ...ROUTE_MARKS, ...(hasCloud ? (await import(pathToFileURL(cloudMarks).href)).CLOUD_ROUTE_MARKS : {}) };
  const at = new Map();
  for (const file of ['server.mjs', ...sourceFiles(root, 'lib'), ...sourceFiles(root, 'cloud')]) {
    for (const { route, line } of routesOf(readFileSync(path.join(root, file), 'utf8'))) {
      if (!at.has(route)) at.set(route, `${file}:${line}`);
    }
  }
  const problems = [];
  for (const [route, place] of at) {
    if (!marks[route] && (hasCloud || !CLOUD_ROUTES.has(route))) problems.push(`${route} (${place}) has no mark. Say in ${place.startsWith('cloud/') || CLOUD_ROUTES.has(route) ? 'cloud' : 'scripts'}/route-marks.mjs if an agent can do this job.`);
  }
  for (const [route, mark] of Object.entries(marks)) {
    const wrong = at.has(route) ? wrongMark(mark) : 'no code has this route now';
    if (wrong) problems.push(`${route}: ${wrong}.`);
  }
  return problems.sort();
}

/** Returns route parity + runtime route-table scope metadata for each marked route. */
export function routeCapabilities() {
  return Object.entries(ROUTE_MARKS).map(([route, mark]) => ({
    route,
    scope: routeScopeOf(route.replace(/\[[^\]]*\]/g, '')),
    mark,
  }));
}

if (isMainModule(import.meta.url)) {
  const problems = await routeMarkProblems();
  if (problems.length > 0) {
    console.error(problems.join('\n'));
    process.exit(1);
  }
  console.log('Each route has a mark.');
}
