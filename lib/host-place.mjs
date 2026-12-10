// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The home folder and environment of everything that a Loop server writes outside its data folder: skill stubs
// and agent files (~/.loop/agent-files), agent configs, skill links and hooks. startServer() resolves it once
// (withHostPlace) and every such write uses opts.installerHome and opts.installerEnv.
//
// Without `home` Loop uses the account that runs it (os.homedir() and process.env). With an explicit `home`
// (tests, benchmarks, previews), that home is always honored: the variables of the process that point Loop or an
// agent at another folder (LOOP_HOME, CODEX_HOME, CLAUDE_CONFIG_DIR, XDG_CONFIG_HOME, ...) are left out, so no
// path can lead back to the real home folder. An explicit `installerEnv` is used as it is.
import path from 'node:path';
import { AGENT_MANIFEST, AGENT_PATH_TABLE } from './agents/manifest.mjs';

function folderVariables() {
  const names = new Set(['HOME', 'USERPROFILE', 'LOOP_HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_STATE_HOME', 'XDG_CACHE_HOME']);
  for (const agent of AGENT_MANIFEST) if (agent.envDirVar) names.add(agent.envDirVar);
  for (const match of JSON.stringify(AGENT_PATH_TABLE).matchAll(/\$\{([A-Za-z0-9_]+):-/g)) names.add(match[1]);
  return names;
}

/** The environment of the process without the variables that name a folder outside `home`; HOME is `home`. */
export function envForHome(home, env = process.env) {
  const drop = folderVariables();
  const out = {};
  for (const [key, value] of Object.entries(env || {})) if (!drop.has(key)) out[key] = value;
  out.HOME = home;
  return out;
}

/**
 * The options of startServer() with the host place filled in: an explicit `home` (or `installerHome`) becomes
 * `installerHome`, with `installerEnv` scoped to it. Without either, the options are returned unchanged, and the
 * writers fall back to the account that runs Loop.
 */
export function withHostPlace(opts) {
  const explicit = opts.installerHome || opts.home;
  if (!explicit) return opts;
  const home = path.resolve(explicit);
  return { ...opts, installerHome: home, installerEnv: opts.installerEnv || envForHome(home) };
}

/** `{ home, env }` for a writer outside the data folder; empty when Loop runs for the account that runs it. */
export function hostPlaceOf(opts) {
  return {
    ...(opts?.installerHome ? { home: opts.installerHome } : {}),
    ...(opts?.installerEnv ? { env: opts.installerEnv } : {}),
  };
}
