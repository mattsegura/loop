// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Non-Bypassable Layer 0 Security & Hook Pipeline for Loop Connect.
//
// Every local and remote capability/service invocation flows through one fixed pipeline:
//   1. Identity & Grant verification (for remote calls)
//   2. remoteAccess & Approval gate (`local_only` / `ask_approval` / `remote_auto`)
//   3. Scoped Vault secret injection (`{{vault:KEY}}` resolved inside Layer 0 only)
//   4. Add-on `beforeCall` hooks (fail-closed)
//   5. Execution (capability `run` or service `handleStream`)
//   6. Add-on `afterCall` hooks
//   7. Floor secret redaction (`Vault.redactorForAllItems()` + used-secret redactor) + activity log

import { randomBytes } from 'node:crypto';
import { approvalFingerprint } from '../policy/policies.mjs';
import {
  createRedactor,
  fillSecretRefs,
  findSecretRefs,
  isInternalVaultKey,
} from '../policy/secret-refs.mjs';
import { verifyGrant } from './grants.mjs';
import { matchesCapabilityPattern } from './scopes.mjs';

const MAX_ACTIVITY_ENTRIES = 500;

/** Format an owner command for the instance that owns the capability. */
export function connectCommand(parts, dir) {
  const words = ['loop', ...parts, ...(dir ? ['--dir', dir] : [])];
  return words.map((word) => {
    const value = String(word);
    return /^[a-z0-9_./:-]+$/i.test(value) ? value : "'" + value.replaceAll("'", "'\\''") + "'";
  }).join(' ');
}

export class CoreGateError extends Error {
  constructor(message, code = 'CORE_GATE_DENIED', status = 403, extra = {}) {
    super(message);
    this.name = 'CoreGateError';
    this.code = code;
    this.status = status;
    Object.assign(this, extra);
  }
}

function deepRedact(value, redactors) {
  const apply = (str) => {
    let out = str;
    for (const r of redactors) {
      if (r) out = r.redact(out);
    }
    return out;
  };
  if (typeof value === 'string') return apply(value);
  if (Buffer.isBuffer(value)) return value;
  if (Array.isArray(value)) return value.map((item) => deepRedact(item, redactors));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = deepRedact(v, redactors);
    }
    return out;
  }
  return value;
}

/**
 * Layer 0 Hook & Guardrail Pipeline.
 * Combines non-bypassable core security invariants with Pi-inspired composable add-on hooks.
 */
export class CorePipeline {
  constructor({
    vault,
    approvalQueue,
    deviceId,
    deviceName = deviceId,
    instanceDir = null,
    getIssuerPublicKey,
    getIssuerPublicKeys = null,
    replayCache = null,
    hasApprovalRule = null,
  }) {
    this.vault = vault;
    this.approvals = approvalQueue;
    this.deviceId = deviceId;
    this.deviceName = deviceName;
    this.instanceDir = instanceDir;
    this._getIssuerPublicKey = getIssuerPublicKey;
    this._getIssuerPublicKeys = getIssuerPublicKeys;
    this._replayCache = replayCache;
    this._hasApprovalRule = hasApprovalRule;
    this._beforeCall = []; // Array<{ addonId, fn }>
    this._afterCall = []; // Array<{ addonId, fn }>
    this._activity = [];
  }

  _ownerAction(parts) {
    const command = connectCommand(parts, this.instanceDir);
    return {
      ownerAction: { deviceId: this.deviceId, deviceName: this.deviceName, dir: this.instanceDir },
      nextStep: `On "${this.deviceName}", run ${command}`,
    };
  }

  registerHook(addonId, event, fn) {
    if (typeof fn !== 'function') {
      throw new Error(`Hook handler for "${event}" must be a function.`);
    }
    const list = event === 'beforeCall' ? this._beforeCall : event === 'afterCall' ? this._afterCall : null;
    if (!list) throw new Error(`Unsupported pipeline hook "${event}".`);
    const entry = { addonId, fn };
    list.push(entry);
    return () => {
      const idx = list.indexOf(entry);
      if (idx !== -1) list.splice(idx, 1);
    };
  }

  removeAddonHooks(addonId) {
    this._beforeCall = this._beforeCall.filter((h) => h.addonId !== addonId);
    this._afterCall = this._afterCall.filter((h) => h.addonId !== addonId);
  }

  recordActivity(entry) {
    this._activity.unshift({
      id: `act_${randomBytes(6).toString('hex')}`,
      at: new Date().toISOString(),
      ...entry,
    });
    if (this._activity.length > MAX_ACTIVITY_ENTRIES) {
      this._activity.length = MAX_ACTIVITY_ENTRIES;
    }
  }

  recentActivity(limit = 50) {
    return this._activity.slice(0, Math.max(1, Math.min(MAX_ACTIVITY_ENTRIES, Number(limit) || 50)));
  }

  /**
   * Verifies peer identity, SignedGrant, and remoteAccess/approval gates for an inbound call.
   * Returns `{ caller, remote, grant }` or throws `CoreGateError` (including pending approvalId).
   */
  checkAccess({
    serviceId,
    capabilityId = '*',
    remoteAccess = 'ask_approval',
    remote = false,
    remoteDeviceId = null,
    remotePublicKey = null,
    grantToken = null,
    verifiedGrant = null,
    approvalId = null,
    args = {},
    caller = null,
  }) {
    if (!remote) {
      return { remote: false, grant: null, caller: caller || { actor: 'local-agent', deviceId: this.deviceId } };
    }

    // 1. Fail closed on remote grant verification (supports rotated issuer keysets).
    let grant = verifiedGrant;
    if (!grant) {
      const issuerKeys = this._getIssuerPublicKeys?.() || [];
      const issuerPublicKey = this._getIssuerPublicKey?.();
      if (!issuerPublicKey && issuerKeys.length === 0) {
        throw new CoreGateError('No control-plane trust root configured to verify remote calls.', 'NO_TRUST_ROOT', 403);
      }
      grant = verifyGrant(grantToken, {
        issuerPublicKey,
        issuerPublicKeys: issuerKeys,
        expectedTargetDeviceId: this.deviceId,
        expectedCallerDeviceId: remoteDeviceId,
        expectedCallerPublicKey: remotePublicKey,
        serviceId,
        capability: capabilityId,
        replayCache: this._replayCache,
      });
    }

    // 1b. Enforce cryptographic per-peer capability allowlist embedded in the SignedGrant.
    if (
      capabilityId
      && capabilityId !== '*'
      && Array.isArray(grant?.allowedCapabilities)
      && grant.allowedCapabilities.length > 0
      && !grant.allowedCapabilities.some((pat) => matchesCapabilityPattern(pat, { target: capabilityId, capabilityId, serviceId }))
    ) {
      throw new CoreGateError(
        `Peer "${remoteDeviceId}" is not authorized to call "${capabilityId}" (allowed: ${grant.allowedCapabilities.join(', ')}).`,
        'CAPABILITY_DENIED',
        403,
      );
    }

    // 2. Enforce remoteAccess mode on the target service/capability.
    if (remoteAccess === 'local_only') {
      throw new CoreGateError(
        `Service "${serviceId}" is local_only and cannot be called from remote machine "${remoteDeviceId}".`,
        'LOCAL_ONLY',
        403,
      );
    }

    if (remoteAccess === 'ask_approval' && !grant.ownerApproved) {
      if (this._hasApprovalRule?.({ remoteDeviceId, serviceId, capabilityId })) {
        return {
          remote: true,
          grant,
          caller: grant.caller || { actor: 'remote-peer', deviceId: remoteDeviceId },
          approvedByRule: true,
        };
      }
      const target = `${serviceId}:${capabilityId}`;
      const displayTarget = capabilityId === '*' ? serviceId : capabilityId;
      const fp = approvalFingerprint({
        kind: 'remote_capability',
        target,
        agentId: remoteDeviceId,
        args,
      });

      if (approvalId) {
        const rec = this.approvals.get(approvalId);
        if (rec && rec.status === 'approved' && rec.target === target) {
          const consumed = this.approvals.consume(approvalId, fp, { agentId: remoteDeviceId });
          if (consumed?.ok) {
            return {
              remote: true,
              grant,
              caller: grant.caller || { actor: 'remote-peer', deviceId: remoteDeviceId },
              approvedById: approvalId,
            };
          }
          throw new CoreGateError(
            consumed?.error || `Approval "${approvalId}" could not be consumed for this call.`,
            'APPROVAL_MISMATCH',
            403,
            { approvalId },
          );
        }
        if (rec && rec.status === 'denied') {
          throw new CoreGateError(`Owner denied approval "${approvalId}".`, 'APPROVAL_DENIED', 403, { approvalId });
        }
        if (rec && rec.status === 'pending') {
          throw new CoreGateError(
            `Approval "${approvalId}" is still waiting for the owner.`,
            'APPROVAL_REQUIRED',
            202,
            { approvalId, ...this._ownerAction(['approve', approvalId]) },
          );
        }
      }

      const pending = this.approvals.create({
        kind: 'remote_capability',
        target,
        title: `${this.deviceName}/${displayTarget}`,
        detail: { serviceId, capabilityId, remoteDeviceId, args },
        reason: `Remote machine ${remoteDeviceId} requested ${this.deviceName}/${displayTarget}`,
        agentId: remoteDeviceId,
        fingerprint: fp,
      });
      throw new CoreGateError(
        `Owner approval required for remote call to "${this.deviceName}/${displayTarget}".`,
        'APPROVAL_REQUIRED',
        202,
        {
          approvalId: pending.id,
          ...this._ownerAction(['approve', pending.id]),
        },
      );
    }

    return {
      remote: true,
      grant,
      caller: grant.caller || { actor: 'remote-peer', deviceId: remoteDeviceId },
    };
  }

  /**
   * Resolves any `{{vault:KEY}}` placeholders in `args` right before execution, returning
   * both the resolved arguments and the list of secret values to add to the redactor.
   */
  async resolveVaultArgs(args) {
    const keys = findSecretRefs(args);
    if (!keys.length) return { resolvedArgs: args, usedSecrets: [] };

    const values = new Map();
    const usedSecrets = [];
    for (const key of keys) {
      if (isInternalVaultKey(key)) {
        throw new CoreGateError(`Vault key "${key}" is reserved and cannot be used in calls.`, 'RESERVED_SECRET', 403);
      }
      const val = await this.vault.get(key);
      if (val === null) {
        throw new CoreGateError(
          `Vault key "${key}" is not set.`,
          'MISSING_SECRET',
          400,
          { key, ...this._ownerAction(['vault', 'set', key]) },
        );
      }
      values.set(key, val);
      usedSecrets.push(val);
    }
    return {
      resolvedArgs: fillSecretRefs(args, values),
      usedSecrets,
    };
  }

  /**
   * Executes a capability through the full 7-step Layer 0 pipeline.
   */
  async executeCapability({
    capability,
    args = {},
    remote = false,
    remoteDeviceId = null,
    remotePublicKey = null,
    grantToken = null,
    verifiedGrant = null,
    approvalId = null,
    caller = null,
    buildContext,
  }) {
    const startedAt = Date.now();
    const serviceId = capability.serviceId || capability.addonId;
    const capabilityId = capability.id;
    const remoteAccess = capability.remoteAccess || 'ask_approval';

    let usedSecrets = [];
    try {
      // Steps 1 & 2: Identity, Grant, and remoteAccess / Approval gate.
      const access = this.checkAccess({
        serviceId,
        capabilityId,
        remoteAccess,
        remote,
        remoteDeviceId,
        remotePublicKey,
        grantToken,
        verifiedGrant,
        approvalId,
        args,
        caller,
      });

      // Step 3: Vault secret injection (never leaves this process unredacted).
      const { resolvedArgs, usedSecrets: secrets } = await this.resolveVaultArgs(args);
      usedSecrets = secrets;

      const ctx = buildContext({
        caller: access.caller,
        remote: access.remote,
        remoteDeviceId,
        grant: access.grant,
        trackSecret: (secretVal) => {
          if (typeof secretVal === 'string' && secretVal) usedSecrets.push(secretVal);
        },
      });

      // Step 4: Add-on `beforeCall` hooks (fail-closed on throw or `{ block: true }`).
      let call = {
        serviceId,
        capabilityId,
        addonId: capability.addonId,
        args: resolvedArgs,
        remote: access.remote,
        remoteDeviceId,
        caller: access.caller,
      };
      for (const hook of this._beforeCall) {
        const verdict = await hook.fn(call, ctx);
        if (verdict && typeof verdict === 'object') {
          if (verdict.block) {
            throw new CoreGateError(
              String(verdict.reason || `Blocked by add-on hook (${hook.addonId}).`),
              'HOOK_BLOCKED',
              403,
            );
          }
          if (verdict.args !== undefined) {
            call = { ...call, args: verdict.args };
          }
        }
      }

      // Step 5: Execute capability.
      let result = await capability.run(call.args, ctx);

      // Step 6: Add-on `afterCall` hooks.
      for (const hook of this._afterCall) {
        const modified = await hook.fn(call, result, ctx);
        if (modified !== undefined) result = modified;
      }

      // Step 7: Floor secret redaction + activity log.
      const allRedactor = await this.vault.redactorForAllItems();
      const callRedactor = usedSecrets.length ? createRedactor(usedSecrets) : null;
      const safeResult = deepRedact(result, [callRedactor, allRedactor]);

      this.recordActivity({
        outcome: 'ok',
        serviceId,
        capabilityId,
        addonId: capability.addonId,
        remote: access.remote,
        remoteDeviceId,
        durationMs: Date.now() - startedAt,
      });
      return safeResult;
    } catch (err) {
      const allRedactor = await this.vault.redactorForAllItems().catch(() => null);
      const callRedactor = usedSecrets.length ? createRedactor(usedSecrets) : null;
      const safeMessage = deepRedact(String(err?.message || err), [callRedactor, allRedactor]);
      this.recordActivity({
        outcome: err?.code === 'APPROVAL_REQUIRED' ? 'waiting' : 'error',
        code: err?.code || 'EXECUTION_ERROR',
        serviceId,
        capabilityId,
        addonId: capability.addonId,
        remote,
        remoteDeviceId,
        error: safeMessage,
        durationMs: Date.now() - startedAt,
      });
      if (err instanceof CoreGateError) {
        err.message = safeMessage;
        throw err;
      }
      throw new CoreGateError(safeMessage, err?.code || 'EXECUTION_ERROR', Number(err?.status) || 500);
    }
  }
}
