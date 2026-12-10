// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The Vault form of a credential that the user types in Loop, not in chat (loop__save action "capture" without
// data.value). The agent gets the key of the new item at once and a one-time link to the form.
import { INTAKE_TTL_MS } from '../vault-intake.mjs';
import { allowVaultItemHint, vaultFormUrl } from './access-control.mjs';

/** The form opens on the dashboard of the Owner, so the Agent of a Guest cannot ask for one. */
export function mayRequestCredential(access) {
  return Boolean(access) && access.modules?.vault !== false && access.memberAgent !== true;
}

const receiptUse = (key) => `{{vault:${key}}}`;

/**
 * One contract for a credential that the user types into a Loop form (loop__save capture without data.value): Loop makes the key of the new item now, so the agent can write {{vault:KEY}} before the user
 * fills in the form. Gives the receipt: { saved: false, status: "input_required", label, key, use, formUrl, expiresAt,
 * expiresInHours, nextStep }. A limit of the forms throws an error with status 400.
 */
export function openCredentialForm({ access, vault, kind, label, purpose = '', destination = '', labelAdjusted = false, now = Date.now() }) {
  // The key reads as the label (capture_acme_api_<hex>), so another agent finds the item by name.
  const key = vault.newCaptureKey(label);
  // The Owner's own chat is not an Agent on the form.
  const ownAgent = Boolean(access.agent?.id) && !access.ownerSession;
  const form = vault.openCaptureForm(
    {
      label,
      type: kind,
      profile: access.profile,
      agentId: ownAgent ? access.agent.id : '',
      purpose,
      key,
      ...(destination ? { destination } : {}),
    },
    { now },
  );
  return {
    saved: false,
    status: 'input_required',
    label,
    ...(labelAdjusted ? { labelAdjusted: true } : {}),
    key,
    use: receiptUse(key),
    ...(destination ? { destination } : {}),
    formUrl: vaultFormUrl(access.dashboardUrl, form),
    expiresAt: new Date(now + INTAKE_TTL_MS).toISOString(),
    expiresInHours: Math.round(INTAKE_TTL_MS / 3_600_000),
    nextStep: [
      'Give the user this link, and ask them to type the credential there, not in chat. You never see it.',
      ownAgent
        ? `They can allow this agent${destination ? ' and bind the destination website' : ''} right on the form (at another time, ${allowVaultItemHint(access, { secret: key })}). Then use ${receiptUse(key)} in tool arguments.`
        : `When it is saved, use ${receiptUse(key)} in tool arguments.`,
      'Until the user fills in the form, a call with this key stops and gives the link again.',
    ].join(' '),
  };
}
