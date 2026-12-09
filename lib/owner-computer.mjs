// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Local programs for the owner of the computer, when Loop runs in hosted mode on it.
//
// A hosted Loop (LOOP_HOSTED=1) gives each account a personal workspace, and a personal workspace
// never starts a program: on a shared server a `command` would run for anybody with an account.
// The same server can also be one person's own computer, with hosted mode on for what only a hosted
// Loop has (People, say). That person's local MCP servers must still run there.
//
// Loop permits them only when three separate checks agree:
//   1. The server is not public (isPublicDeployment). Found once, when the server starts.
//   2. The workspace is the one of the account that restored this computer's Loop
//      (local-clerk-owner.json, lib/app-workspaces.mjs). A hosted Loop never writes that file, so it
//      proves an earlier local Loop here. Found once for each workspace, and kept as `localPrograms`.
//   3. The work started in a request that this computer sent straight to itself
//      (isLocalDeviceRequest in lib/security.mjs). Found for each request, and kept by
//      fromThisComputer() for everything that the request starts.
// A schedule, a request through a proxy or a tunnel, and a request of another account fail check 3
// or check 2. They get the refusal of every other hosted workspace.

import { AsyncLocalStorage } from 'node:async_hooks';
import { isLoopbackBindHost } from './json-file-store.mjs';
import { isProxyTrustEnabled } from './security.mjs';

const WORKSPACE_ID = /^[0-9a-f]{64}$/;
// With one of these the server answers for a public address, or sits behind a proxy.
const PUBLIC_ADDRESS_SETTINGS = ['LOOP_PUBLIC_ORIGIN', 'LOOP_HUB_ALLOWED_HOSTS'];

export function isPublicDeployment(env = process.env) {
  return (
    PUBLIC_ADDRESS_SETTINGS.some((name) => String(env?.[name] ?? '').trim() !== '') ||
    !isLoopbackBindHost(env?.LOOP_HUB_HOST) ||
    isProxyTrustEnabled(env) ||
    String(env?.NODE_ENV ?? '').trim() === 'production'
  );
}

// The id of the one workspace that may run local programs on this hosted server, or null.
// `publicServer` is what isPublicDeployment found at start; without an answer the server counts as
// public. `claimed` is what AppWorkspaces read from local-clerk-owner.json.
export function ownerComputerWorkspace({ hosted = false, legacy = false, publicServer = true, claimed = null } = {}) {
  if (hosted !== true || legacy === true || publicServer !== false) return null;
  return typeof claimed === 'string' && WORKSPACE_ID.test(claimed) ? claimed : null;
}

const origin = new AsyncLocalStorage();

// Runs `run` as work that this computer asked for (`yes` true) or that somebody else asked for.
// A request sets it once; Loop's own sync of saved connections sets it for that sync.
export function fromThisComputer(yes, run) {
  return origin.run({ thisComputer: yes === true }, run);
}

// May the work that runs now use a local program of this workspace?
// `workspaceAllows` is check 2 (and with it check 1); the request gives check 3.
export function localProgramsAllowed(workspaceAllows) {
  return workspaceAllows === true && origin.getStore()?.thisComputer === true;
}
