// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import { isToolEnabled } from './tool-enabled.mjs';
import { toolKindOf } from './policies.mjs';
import { isSharedConnection } from './shared-connection.mjs';
import { isRelayConnection } from './loop-connect.mjs';
import { localProgramsAllowed } from './owner-computer.mjs';
import { isPersonalLocalRefusal } from './personal-upstreams.mjs';
import { connectionInReservedNamespace, reservedConnectionNextStep } from './reserved-names.mjs';

const RELAY_OFFLINE_RE = /offline|disconnected|not connected|paired computer.*unavailable|device.*offline/i;

// `localPrograms`: the workspace of the owner of the computer, who runs local programs in hosted mode
// too when the work comes from that computer (lib/owner-computer.mjs). An old refusal that is still
// saved as the last error then says nothing about now.
export function isWorkspaceUnsupportedConnection(c, { personal = false, localPrograms = false } = {}) {
  const local = c?.transport === 'stdio' || Boolean(c?.command);
  if (!local) return false;
  if (localProgramsAllowed(localPrograms)) return false;
  return Boolean(personal) || isPersonalLocalRefusal(c?.lastError);
}

// Whether a connection runs 24/7 in cloud/remote, depends on a paired computer via Loop Connect,
// or is local-only stdio on the user's machine.
// Supports three explicit relay states: online, offline, and unknown (when strictPresence or 'unknown' is supplied).
export function connectionAvailability(c, { relayOnline = null, strictPresence = false } = {}) {
  if (isRelayConnection(c)) {
    if (relayOnline === true) return 'paired_computer_online';
    if (relayOnline === false) return 'paired_computer_offline';
    if (relayOnline === 'unknown') return 'paired_computer_unknown';
    if (c?.relayOnline === true || c?.deviceOnline === true) return 'paired_computer_online';
    if (c?.relayOnline === false || c?.deviceOnline === false) return 'paired_computer_offline';
    if (c?.relayOnline === 'unknown' || c?.deviceOnline === 'unknown') return 'paired_computer_unknown';
    if (c?.lastError && RELAY_OFFLINE_RE.test(String(c.lastError))) return 'paired_computer_offline';
    return strictPresence ? 'paired_computer_unknown' : 'paired_computer_online';
  }
  const local = c?.transport === 'stdio' || Boolean(c?.command);
  if (local) return 'local_only';
  return 'cloud_24x7';
}

// Tool readiness, not a promise that the provider has granted every advertised scope.
// Never include credentials, raw upstream errors, environment values or URLs in handoffs.
// How a start fails when the program is not there: Node.js ("spawn acme ENOENT"), the SDK, and Loop's own
// CLI tool server (lib/cli-tool.mjs: resolveProgram).
// Only the failure of the start itself: an ENOENT that the program prints about its own files is not this.
const PROGRAM_MISSING_RE = /\bspawn \S+ ENOENT\b|is not installed on this computer|is not a file that this computer can run/;

function missingProgramName(c) {
  const command = String(c?.command || '');
  if (command !== 'loop-cli-tool') return command.split(/[\\/]/).pop().slice(0, 80);
  const args = Array.isArray(c?.args) ? c.args.map(String) : [];
  const at = args.indexOf('--program');
  return at >= 0 && args[at + 1] ? args[at + 1].split(/[\\/]/).pop().slice(0, 80) : '';
}

export function connectionReadiness(c, { tokenRejected = false, personal = false, localPrograms = false, relayOnline = null } = {}) {
  const tools = Array.isArray(c.tools) ? c.tools : [];
  const enabled = tools.filter(t => t?.name && isToolEnabled(c, t.name));
  const permissions = { read: 0, write: 0, destructive: 0, unmarked: 0 };
  for (const t of enabled) permissions[toolKindOf(t.annotations)]++;
  const local = c.transport === 'stdio' || Boolean(c.command);
  const availability = connectionAvailability(c, { relayOnline });
  // What the background credential sweep last wrote to the record (lib/credential-refresh.mjs). Reading
  // it calls no provider: readiness stays a projection of the record.
  const health = c.credentialHealth && typeof c.credentialHealth === 'object' ? c.credentialHealth : null;
  const result = (state, label, action, nextStep, forAgents = '') => ({
    state, label, ready: state === 'ready', availability, action, nextStep,
    discoveredTools: tools.length, enabledTools: enabled.length, permissions,
    ...(health ? { credentialHealth: { status: health.status, checkedAt: health.checkedAt || null } } : {}),
    ...(state !== 'ready' ? { handoff: `Inspect the Loop connection with ID ${JSON.stringify(c.id)}. Status: ${label}. ${forAgents}${nextStep} Verify that an enabled tool is available before resuming my task. Do not ask me to paste credentials into chat.` } : {}),
  });
  if (c.enabled === false) return result('disabled', 'Off', 'enable', 'Turn on the connection in its settings.');
  // Saved before the `loop` namespace was reserved (lib/reserved-names.mjs): closed until the user renames it.
  if (connectionInReservedNamespace(c)) return result('reserved_name', 'Rename needed', 'rename', reservedConnectionNextStep(c));
  if (isWorkspaceUnsupportedConnection(c, { personal, localPrograms })) {
    const nextStep = localPrograms === true
      ? 'Loop starts this local command program only for a request that comes directly from the computer of its owner. Do not retry it from here; use it from an agent or a page on that computer, or use another tool.'
      : 'This Loop runs in hosted (personal) mode, which cannot start local command programs. Do not retry this connection here; use a remote HTTP/SSE connection, pair a computer with Loop Connect, or switch Loop to local mode.';
    return {
      state: 'unsupported_workspace',
      label: 'Cannot run here',
      ready: false,
      availability,
      action: null,
      nextStep,
      discoveredTools: tools.length,
      enabledTools: enabled.length,
      permissions,
      handoff: `Connection ${JSON.stringify(c.id)} cannot run in this Loop workspace. Status: Cannot run here. ${nextStep}`,
    };
  }
  if (tokenRejected) return result('token_rejected', 'Token rejected', 'credentials', 'Replace the rejected key in Loop, then refresh its tools.');
  if (availability === 'paired_computer_offline') {
    return result(
      'computer_offline',
      'Computer offline',
      'open_computer',
      'Open or start Loop on the paired computer so this connection can run, or use a cloud connection instead.',
    );
  }
  if (c.signInBroken || (c.authRequired && local)) return result('setup_required', 'Setup required', 'repair', local ? 'Complete the connector setup on the computer running it, then refresh its tools.' : 'Automatic sign-in is unavailable. Use a supported connector or finish manual setup, then refresh its tools.', local ? '' : 'Inspect the connect-tool skill in Loop. ');
  // The sweep could not renew the sign-in for 4 days, or the provider ended it.
  if (!local && (health?.status === 'exhausted' || health?.status === 'revoked')) {
    return result('needs_sign_in', 'Sign-in expired', 'sign_in', 'Sign in through Loop again, then refresh its tools.');
  }
  if (c.authRequired) return result('needs_sign_in', 'Needs sign-in', 'sign_in', 'Sign in through Loop, then refresh its tools.');
  // The credential test of the provider refused a saved key (a connection without an OAuth sign-in).
  if (!local && health?.status === 'invalid') {
    return result('token_rejected', 'Token rejected', 'credentials', 'Replace the rejected key in Loop, then refresh its tools.');
  }
  // Another Loop lends this one, so only its owner can do something about it.
  if (c.lastError && isSharedConnection(c)) return result('lent_off', 'Not lent now', null, 'The person who lends it must turn it on in their Loop.');
  // The program of a local Connection is not on the computer any more (it moved, or it was removed). The
  // general text sends the user to "account setup", which is the wrong place.
  if (c.lastError && local && PROGRAM_MISSING_RE.test(String(c.lastError))) {
    const program = missingProgramName(c);
    const was = typeof c.programPath === 'string' && c.programPath ? ` Loop found it at ${c.programPath} when this Connection was saved.` : '';
    return result(
      'error',
      'Program not found',
      'repair',
      `The program${program ? ` "${program}"` : ''} of this Connection is not on the computer that runs it.${was} Install it again, or edit the Connection and give the full path of the program. Then refresh its tools.`,
    );
  }
  if (c.lastError) return result('error', 'Error', 'repair', local ? 'Check the local connector installation and account setup on the computer running it, then retry the connection.' : 'Check the server address and its setup, then retry the connection.');
  if (!tools.length) return result(c.lastSyncAt ? 'no_tools' : 'not_synced', c.lastSyncAt ? 'No tools discovered' : 'Not synced', 'refresh', 'Refresh tools. If none appear, check the connector setup before using it.');
  if (!enabled.length) return result('tools_disabled', 'All tools off', 'enable_tools', 'Turn on a tool in the connection.');
  return result('ready', 'Ready', null, null);
}
