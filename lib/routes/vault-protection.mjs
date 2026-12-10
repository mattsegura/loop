// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Which Vault items only the Vault PIN opens, changes or removes. Each route of the Vault asks here.
import { CREDENTIAL_MODES } from '../credential-modes.mjs';
import { vaultItemMode } from '../policies.mjs';

/** A credential that asks for a step-up at each use, or one whose mode Loop does not know: it counts as Guard. */
function isStepUpOrUnreadableCredential(credential) {
  const mode = credential?.mode;
  return Boolean(mode && (mode === 'delegated_step_up' || !CREDENTIAL_MODES.includes(mode)));
}

/** The item is on Guard (its own mode, or the rule of its kind), or its credential counts as Guard. */
export function isProtectedVaultItem(policies, meta) {
  if (!meta) return false;
  return vaultItemMode(policies, meta) === 'guard' || isStepUpOrUnreadableCredential(meta.credential);
}
