// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The Vault page "From 1Password" (lib/one-password.mjs):
//   GET    /api/vault/sources/1password        what Loop knows, without a question to 1Password
//   POST   /api/vault/sources/1password        asks 1Password what is in a vault: { vault? }
//   PATCH  /api/vault/sources/1password        on or off for the agents: { on }
//   POST   /api/vault/sources/1password/items  lets agents use one secret { item, on: true }, or stops that
//                                              { key, on: false, password? }
//   DELETE /api/vault/sources/1password        disconnects it: { password? }

import { randomBytes } from 'node:crypto';
import { readJsonBody, sendJson } from '../http/transport.mjs';
import { sourceError } from '../one-password.mjs';
import { removeWithUndo } from '../undo.mjs';
import { isProtectedVaultItem } from './vault-and-settings.mjs';

const STATE_KEY = '__one_password'; // which vault of 1Password the owner chose, and if agents may use it

export async function onePasswordState(vault) {
  try {
    return JSON.parse((await vault.getInternal(STATE_KEY)) || '{}');
  } catch {
    return {};
  }
}

const ENDS = { login: 'LOGIN', api_key: 'KEY' };
/** The name of a secret for agents: "Vercel team" → "VERCEL_TEAM_LOGIN". */
function freeKey(title, type, taken) {
  const base = title.normalize('NFKD').replace(/\p{M}/gu, '').toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 80) || `SECRET_${randomBytes(4).toString('hex').toUpperCase()}`;
  const end = ENDS[type];
  const name = end && !/(LOGIN|PASSWORD|KEY|TOKEN|SECRET)$/.test(base) ? `${base}_${end}` : base;
  let key = name;
  for (let n = 2; taken.has(key); n += 1) key = `${name}_${n}`;
  return key;
}

export async function handleOnePasswordRoute(req, res, ctx) {
  const { pathname, method, vault, store, policyStore, onePassword, onePasswordHere, guardPasswordRefusal, broadcastSse } = ctx;
  const whole = pathname === '/api/vault/sources/1password';
  const oneItem = pathname === '/api/vault/sources/1password/items';
  const save = (state) => vault.set(STATE_KEY, JSON.stringify(state));
  const changed = () => broadcastSse('vault', { at: Date.now() });

  /** The PIN, when one of these secrets is on Guard. True when Loop already answered. */
  async function pinMissing(keys, body) {
    const policies = await policyStore.get();
    for (const key of keys) {
      if (!isProtectedVaultItem(policies, await vault.getMeta(key))) continue;
      const refusal = await guardPasswordRefusal(body, `vault:${key}`);
      if (refusal) sendJson(res, refusal.status, refusal.body);
      return Boolean(refusal);
    }
    return false;
  }

  async function answer() {
    const state = await onePasswordState(vault);
    if (method === 'GET' && whole) {
      const linked = await vault.linked('1password');
      return { here: onePasswordHere(), program: onePasswordHere() && Boolean(await onePassword.program()), on: state.off !== true, vault: state.vault || null, count: linked.length, problem: onePassword.problem };
    }
    const body = await readJsonBody(req).catch(() => ({}));

    if (method === 'PATCH' && whole) {
      if (typeof body.on !== 'boolean') throw Object.assign(new Error('"on" must be true or false.'), { status: 400 });
      await save({ ...state, off: !body.on });
      if (!body.on) onePassword.forget();
      changed();
      return { on: body.on };
    }

    if (method === 'DELETE' && whole) {
      const keys = (await vault.linked('1password')).map(({ key }) => key);
      if (await pinMissing(keys, body)) return null;
      for (const key of keys) await removeWithUndo(store, 'secret', key, () => vault.delete(key));
      await vault.delete(STATE_KEY);
      onePassword.forget();
      changed();
      return { removed: keys.length };
    }

    if (method !== 'POST' || !(whole || oneItem)) return undefined;
    if (!onePasswordHere()) throw sourceError('elsewhere');

    if (whole) {
      const vaults = await onePassword.vaults();
      if (!vaults.length) throw sourceError('no_vault');
      const chosen = vaults.find((v) => v.id === (body.vault || state.vault?.id)) || vaults[0];
      const [items, linked] = [await onePassword.items(chosen.id), await vault.linked('1password')];
      if (chosen.id !== state.vault?.id || chosen.name !== state.vault?.name) await save({ ...state, vault: chosen });
      const keyOf = new Map(linked.filter(({ ref }) => ref.vault === chosen.id).map(({ key, ref }) => [ref.item, key]));
      const shown = items.map((item) => ({ ...item, vault: chosen.id, key: keyOf.get(item.id) || '' }));
      // The agents use these, too: from another vault of 1Password, or not there any more.
      for (const { key, ref } of linked) {
        if (shown.some((item) => item.key === key)) continue;
        const { description, type } = await vault.getMeta(key);
        shown.push({ id: ref.item, vault: ref.vault, title: description || key, type, site: '', key, ...(ref.vault === chosen.id ? { gone: true } : {}) });
      }
      return { vaults, vault: chosen, on: state.off !== true, items: shown };
    }

    if (oneItem) {
      const linked = await vault.linked('1password');
      if (body.on !== true) {
        const there = linked.find((one) => one.key === body.key);
        if (!there) return { removed: false };
        if (await pinMissing([there.key], body)) return null;
        const { undo } = await removeWithUndo(store, 'secret', there.key, () => vault.delete(there.key));
        changed();
        return { removed: true, ...(undo ? { undo } : {}) };
      }
      const ref = { vault: String(state.vault?.id || ''), item: String(body.item || '') };
      const there = linked.find((one) => one.ref.vault === ref.vault && one.ref.item === ref.item);
      if (there) return { secret: await vault.getMeta(there.key) };
      const got = await onePassword.read(ref, { fresh: true });
      const last = got.type === 'payment' ? JSON.parse(got.value).lastFour : '';
      const key = freeKey(got.title, got.type, new Set((await vault.list({ includeInternal: true })).map((s) => s.key)));
      const secret = await vault.link(key, '1password', ref, {
        hasCode: Boolean(got.otp),
        type: got.type,
        description: last && !got.title.endsWith(last) ? `${got.title} ${last}` : got.title,
        ...(got.username ? { username: got.username } : {}),
      });
      changed();
      return { secret };
    }
    return undefined;
  }

  try {
    const out = await answer();
    if (out === undefined) return false;
    if (out) sendJson(res, 200, out);
  } catch (err) {
    if (err?.code !== 'VAULT_SOURCE') throw err;
    sendJson(res, err.status, { code: `1password_${err.reason}`, error: err.message });
  }
  return true;
}
