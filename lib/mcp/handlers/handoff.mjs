// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// `loop__handoff`: explicit, impossible-to-confuse human & external handoffs:
//   - capture_secret          (Vault one-time formUrl or direct capture of user-supplied credential)
//   - connect_friend_account  (single-use Connect Link for another person to connect THEIR account)
//   - connect_my_agent        (owner-approved 10-min one-prompt link for THIS owner's own AI agent)
//   - preview_profile_install (read-only preview of a portable loop.profile.v1 bundle + owner installUrl)
//   - referral_link           (personal Loop signup invite link)
//   - owner_link              (exact verified Loop dashboard URL for owner-only jobs)

import { HANDOFF_ACTIONS } from '../surface-registry.mjs';
import { textResult } from '../tool-naming.mjs';
import { ownerPagesFor } from './owner-pages.mjs';

const VAULT_TYPES = new Set(['api_key', 'login', 'payment', 'note']);

const TOPIC_MAP = Object.freeze({
  people: { key: 'people', label: 'People (share your own accounts with another person)' },
  plan: { key: 'plan', label: 'Plan & Billing' },
  computers: { key: 'computers', label: 'Paired Computers' },
  add_computer: { key: 'addComputer', label: 'Add a Computer' },
  approval_rules: { key: 'approvalRules', label: 'Approval Rules & Guard PIN' },
  agents: { key: 'agents', label: 'Connected Agents' },
  activity: { key: 'activity', label: 'Activity Log' },
  vault: { key: 'vault', label: 'Vault' },
  memory: { key: 'memory', label: 'Memory Settings' },
  catalog: { key: 'catalog', label: 'App Catalog' },
  home: { key: 'home', label: 'Loop Home' },
});

export async function handleHandoff({ args = {}, access, runSave }) {
  const action = typeof args?.action === 'string' ? args.action.trim().toLowerCase() : '';
  if (!HANDOFF_ACTIONS.includes(action)) {
    return textResult(
      `Invalid handoff action "${action}". Use one of: ${HANDOFF_ACTIONS.map((a) => `"${a}"`).join(', ')}.`,
      true,
    );
  }

  const common = {
    ...(args.approvalId !== undefined ? { approvalId: args.approvalId } : {}),
    ...(args.waitForApproval !== undefined ? { waitForApproval: args.waitForApproval } : {}),
    ...(args.waitForApprovalSeconds !== undefined ? { waitForApprovalSeconds: args.waitForApprovalSeconds } : {}),
    ...(args.waitMode !== undefined ? { waitMode: args.waitMode } : {}),
    ...(args.actor !== undefined ? { actor: args.actor } : {}),
  };

  if (action === 'owner_link') {
    const pages = ownerPagesFor(access);
    if (!pages) {
      return textResult('Only the owner of this Loop can open dashboard settings pages.', true);
    }
    const topic = typeof args.topic === 'string' && args.topic.trim() ? args.topic.trim().toLowerCase() : 'all';
    if (topic === 'all') {
      return textResult({
        ownerPages: pages,
        nextStep: 'Give the user the exact matching URL from ownerPages on its own line.',
      });
    }
    const entry = TOPIC_MAP[topic];
    if (!entry || !pages[entry.key]) {
      return textResult(`Unknown owner_link topic "${topic}". Use one of: ${Object.keys(TOPIC_MAP).join(', ')}, or "all".`, true);
    }
    return textResult({
      topic,
      label: entry.label,
      url: pages[entry.key],
      nextStep: `Give the user ${pages[entry.key]} on its own line so they can manage ${entry.label} in Loop.`,
    });
  }

  if (action === 'capture_secret') {
    const secretType = typeof args.secretType === 'string' && args.secretType.trim()
      ? args.secretType.trim().toLowerCase()
      : 'api_key';
    if (!VAULT_TYPES.has(secretType)) {
      return textResult('secretType must be "api_key", "login", "payment", or "note".', true);
    }
    const label = typeof args.label === 'string' ? args.label.trim() : '';
    const hasValue = typeof args.value === 'string' && args.value.length > 0;
    if (args.description !== undefined && (typeof args.description !== 'string' || args.description.length > 500)) {
      return textResult('description must be a string of at most 500 characters.', true);
    }
    // What the secret is for, in public words: the Vault form and the approval card show it (never a secret).
    const description = typeof args.description === 'string' ? args.description.trim() : '';
    const data = {
      ...(hasValue ? { value: args.value } : {}),
      ...(description ? { description } : {}),
    };
    return runSave({
      ...common,
      type: secretType,
      action: 'capture',
      ...(label ? { id: label } : {}),
      ...(Object.keys(data).length > 0 ? { data } : {}),
    });
  }

  if (action === 'connect_friend_account') {
    const connectionId = typeof args.connectionId === 'string' ? args.connectionId.trim() : '';
    const catalogId = typeof args.catalogId === 'string' ? args.catalogId.trim() : '';
    if (!connectionId && !catalogId) {
      return textResult('connect_friend_account requires connectionId or catalogId.', true);
    }
    const data = {
      ...(catalogId ? { catalogId } : {}),
      ...(typeof args.accountLabel === 'string' && args.accountLabel.trim() ? { accountLabel: args.accountLabel.trim() } : {}),
      ...(args.ttlMinutes !== undefined ? { ttlMinutes: args.ttlMinutes } : {}),
      ...(typeof args.mode === 'string' && args.mode.trim() ? { mode: args.mode.trim() } : {}),
    };
    return runSave({
      ...common,
      type: 'connection',
      action: 'invite',
      ...(connectionId ? { id: connectionId } : {}),
      data,
    });
  }

  if (action === 'connect_my_agent') {
    const data = {
      ...(typeof args.name === 'string' && args.name.trim() ? { name: args.name.trim() } : {}),
      ...(typeof args.profile === 'string' && args.profile.trim() ? { profile: args.profile.trim() } : {}),
      ...(Array.isArray(args.allowedConnections) ? { allowedConnections: args.allowedConnections } : {}),
      ...(typeof args.kind === 'string' && args.kind.trim() ? { kind: args.kind.trim() } : {}),
      ...(typeof args.memoryAccess === 'string' && args.memoryAccess.trim() ? { memoryAccess: args.memoryAccess.trim() } : {}),
      ...(typeof args.canManage === 'boolean' ? { canManage: args.canManage } : {}),
    };
    return runSave({
      ...common,
      type: 'agent',
      action: 'invite',
      data,
    });
  }

  if (action === 'preview_profile_install') {
    const data = {
      ...(args.bundle !== undefined ? { bundle: args.bundle } : {}),
      ...(typeof args.link === 'string' && args.link.trim() ? { link: args.link.trim() } : {}),
    };
    return runSave({
      ...common,
      type: 'profile',
      action: 'install',
      data,
    });
  }

  if (action === 'referral_link') {
    const data = {
      ...(typeof args.inviterName === 'string' && args.inviterName.trim() ? { inviterName: args.inviterName.trim() } : {}),
      ...(typeof args.slug === 'string' && args.slug.trim() ? { slug: args.slug.trim() } : {}),
    };
    return runSave({
      ...common,
      type: 'invite',
      action: 'save',
      data,
    });
  }

  return textResult(`Unsupported handoff action "${action}".`, true);
}
