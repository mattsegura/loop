// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Centralized deployment and per-workspace capability policies for Loop.
// Separates deployment mode (hosted vs local, public vs owner computer, storage/service roles)
// from per-workspace security boundaries without duplicating ad-hoc boolean checks.

import { isPublicDeployment as detectPublicDeployment } from '../owner-computer.mjs';
import { parseEnabledServices } from '../services/index.mjs';

function normalizeAllowedHosts(raw) {
  if (Array.isArray(raw) || raw instanceof Set) {
    return Array.from(raw, (entry) => String(entry ?? '').trim()).filter(Boolean);
  }
  if (typeof raw === 'string') {
    return raw
      .split(',')
      .map((entry) => entry.trim())
      .filter(Boolean);
  }
  return [];
}

function normalizeTrustProxyInput(raw) {
  if (raw === true) return '1';
  if (raw === false || raw === null || raw === undefined) return '';
  return String(raw).trim();
}

function normalizeNodeEnv(raw) {
  const value = String(raw ?? '').trim();
  return value.toLowerCase() === 'production' ? 'production' : value;
}

function freezeSet(set) {
  const rejectMutation = () => {
    throw new TypeError('Cannot mutate frozen capability set.');
  };
  for (const method of ['add', 'delete', 'clear']) {
    Object.defineProperty(set, method, {
      value: rejectMutation,
      enumerable: false,
      writable: false,
      configurable: false,
    });
  }
  return Object.freeze(set);
}

export function createDeploymentCapabilities({
  hosted = false,
  clerkMode = false,
  publicOrigin = '',
  allowedHosts = [],
  trustProxy = '',
  bindHost = '',
  nodeEnv = '',
  services = null,
} = {}) {
  const isHosted = Boolean(hosted);
  const isClerkMode = Boolean(clerkMode);
  const normalizedPublicOrigin = String(publicOrigin ?? '').trim();
  const normalizedAllowedHosts = normalizeAllowedHosts(allowedHosts);
  const normalizedTrustProxy = normalizeTrustProxyInput(trustProxy);
  const normalizedBindHost = String(bindHost ?? '').trim();
  const normalizedNodeEnv = normalizeNodeEnv(nodeEnv);

  const isPublicDeployment = detectPublicDeployment({
    LOOP_PUBLIC_ORIGIN: normalizedPublicOrigin,
    LOOP_HUB_ALLOWED_HOSTS: normalizedAllowedHosts.join(','),
    LOOP_HUB_HOST: normalizedBindHost,
    LOOP_TRUST_PROXY: normalizedTrustProxy,
    NODE_ENV: normalizedNodeEnv,
  });

  const enabledServices = freezeSet(parseEnabledServices(services ?? null));

  return Object.freeze({
    mode: isHosted ? 'hosted' : 'local',
    hosted: isHosted,
    clerkMode: isClerkMode,
    isPublicDeployment,
    allowHostDiscovery: !isHosted,
    allowLocalDeviceWorkspace: !isHosted,
    allowUnauthenticatedLocalOnly: !isHosted && !isClerkMode,
    requireBillingForHostedWrites: isHosted,
    disableActivityJsonlDoubleWrite: isHosted,
    shrinkInspectorTraces: isHosted,
    services: enabledServices,
  });
}

export function createWorkspaceCapabilities(
  deploymentCaps,
  { personal = false, isLocalOwnerComputer = false, directLoopbackRequest = false } = {},
) {
  if (!deploymentCaps || typeof deploymentCaps !== 'object') {
    throw new TypeError('createWorkspaceCapabilities requires a deploymentCaps policy object.');
  }

  const isHosted = deploymentCaps.hosted === true;
  // Fail closed when isPublicDeployment is omitted on a hand-crafted object, matching lib/owner-computer.mjs.
  const isPublicDeployment = deploymentCaps.isPublicDeployment !== false;
  const isPersonal = Boolean(personal);
  const allowOwnerComputerDirect =
    isLocalOwnerComputer === true && directLoopbackRequest === true && !isPublicDeployment;

  return Object.freeze({
    personal: isPersonal,
    allowStdio: !isPersonal || allowOwnerComputerDirect,
    allowHostImport: !isHosted && !isPersonal,
    allowArbitraryLocalExec: !isHosted && !isPersonal,
    enforcePublicHttpsOnly: isPersonal && !allowOwnerComputerDirect,
    enforceHostedQuotas: isHosted && isPersonal,
  });
}
