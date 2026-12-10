// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The one Guard check of the approval mode of an agent. Each route that makes an agent or changes what it may do
// (agents, links, app sign-ins, computer sign-ins) asks here before it saves.

/**
 * To put an agent on Guard, a Vault PIN must exist. To take an agent off Guard, the owner types the PIN.
 * `before`: the mode of the agent now (null for a new agent). `after`: the mode that the request asks for
 * (undefined: the request does not change it).
 * @returns {Promise<null|{status:number, body:object}>} null to go on, or what to send back.
 */
export async function approvalModeRefusal({ before = null, after, body, target = 'agent', guardSetupRefusal, guardPasswordRefusal }) {
  if (after === undefined) return null;
  if (after === 'guard') return guardSetupRefusal();
  if (before === 'guard') return guardPasswordRefusal(body, target);
  return null;
}
