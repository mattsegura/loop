// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The one Guard check of a connection write that moves bound Vault items (`rebindSecrets: true`). Each route
// that lets the owner confirm such a move (POST /api/mcps, PATCH /api/mcps/:id, POST /api/mcps/import-api) asks
// here BEFORE it calls admitConnectionWrite.
import { checkConnectionWrite } from '../connection-admission.mjs';

/**
 * @param {{ writes: Array<{ input: object, existing?: object|null, optional?: boolean }>, policy: object, store: object,
 *   vault: object, password?: string, vaultGuardRefusal: (key: string, body: object) => Promise<null|{status:number, body:object}> }} args
 *   `optional`: a write that its own step refuses later (a sibling account) does not stop the others here.
 * @returns {Promise<null|{status:number, body:object}>} null to go on, or what to send back.
 */
export async function rebindGuardRefusal({ writes, policy, store, vault, password, vaultGuardRefusal }) {
  if (typeof vaultGuardRefusal !== 'function') throw new Error('rebindGuardRefusal needs the Guard check of the workspace.');
  const keys = new Set();
  for (const { input, existing = null, optional = false } of writes) {
    try {
      const preview = await checkConnectionWrite({
        actor: { kind: 'owner' }, policy, existing, input, allowVaultRefs: true, rebindSecrets: true, store, vault,
      });
      for (const { key } of preview.rebindKeys || []) keys.add(key);
    } catch (err) {
      if (!optional) throw err;
    }
  }
  for (const key of keys) {
    const refusal = await vaultGuardRefusal(key, { allowedSinks: true, password });
    if (refusal) return refusal;
  }
  return null;
}
