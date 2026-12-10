// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// What was removed in the last 30 days (lib/undo.mjs):
//   GET    /api/removed                the list
//   POST   /api/removed/:id/restore    brings one back; a Guard secret needs the PIN: { password }
//   DELETE /api/removed[/:id]          deletes one, or all, for ever

import { readJsonBody, sendJson } from '../http/transport.mjs';
import { isProtectedVaultItem } from './vault-protection.mjs';

// What the open pages hear when a thing comes back.
const LIVE = { note: 'memory', secret: 'vault', app: 'connections', agent: 'agents', skill: 'reload', profile: 'reload' };

export async function handleRemovedRoute(req, res, ctx) {
  const { pathname, method, undo, policyStore, guardPasswordRefusal, broadcastSse, notifyCatalogChange, appIsBack } = ctx;

  if (pathname === '/api/removed' && method === 'GET') {
    sendJson(res, 200, { removed: undo.removed.list() });
    return true;
  }
  if (pathname === '/api/removed' && method === 'DELETE') {
    sendJson(res, 200, { deleted: undo.removed.clear() });
    return true;
  }

  const [, id, restore] = pathname.match(/^\/api\/removed\/(rem_[0-9a-f]{24})(\/restore)?$/) || [];
  if (id && !restore && method === 'DELETE') {
    const deleted = undo.removed.drop(id);
    sendJson(res, deleted ? 200 : 404, deleted ? { deleted: 1 } : { error: 'That is not in Loop any more.' });
    return true;
  }
  if (!restore || method !== 'POST') return false;

  const body = await readJsonBody(req);
  try {
    const back = await undo.restore(id, {
      allow: async (secret) => {
        if (!isProtectedVaultItem(await policyStore.get(), secret)) return;
        const refusal = await guardPasswordRefusal(body, `vault:${secret.key}`);
        if (refusal) throw Object.assign(new Error(refusal.body.error), { status: refusal.status, refusal: refusal.body });
      },
    });
    broadcastSse(LIVE[back.kind], { at: Date.now() });
    if (['app', 'skill', 'profile'].includes(back.kind)) {
      notifyCatalogChange({ ...(back.kind === 'skill' ? { skillId: back.id } : {}), toolsChanged: true, resourcesChanged: true, promptsChanged: true });
    }
    if (back.kind === 'app') await appIsBack(back.id);
    sendJson(res, 200, back);
  } catch (err) {
    if (!(err?.status >= 400 && err.status < 500)) throw err;
    sendJson(res, err.status, err.refusal || { error: err.message, ...(err.code ? { code: err.code } : {}) });
  }
  return true;
}
