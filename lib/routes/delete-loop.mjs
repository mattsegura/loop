// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// "Delete your Loop" in Settings (lib/deleted-loop.mjs). For the signed-in owner only.
//   GET  /api/auth/delete-loop                      what goes, and what Loop wants to see first: asks = pin, password or sign-in
//   POST /api/auth/delete-loop { password }         checks the PIN, the password or the sign-in, and does nothing else
//   POST /api/auth/delete-loop { password, word }   stops this Loop

import { DELETE_WORD, deleteLoop, deletedLoop } from '../deleted-loop.mjs';
import { readJsonBody, sendJson } from '../http/transport.mjs';

export async function handleDeleteLoopRoute(req, res, ctx) {
  const { method, id, legacy, identity, paired, dataDir, owner, store, skillStore, memoryStore, vault, activity, guardPasswordRefusal, sharedSearch, stopHere } = ctx;
  if (paired) return sendJson(res, 409, { code: 'USE_CLOUD_WORKSPACE', cloudUrl: paired.cloudUrl, error: `Open ${paired.cloudUrl} to delete your Loop.` });
  // An account that uses the Loop on its own computer: the data is in a folder of that computer.
  if (!legacy && !id) return sendJson(res, 409, { code: 'loop_on_computer', error: 'This Loop is on your own computer.' });

  const asks = (await owner.hasPin()) ? 'pin' : legacy ? 'password' : 'sign-in';
  const planRuns = Boolean(await sharedSearch?.planRuns?.(id || 'local'));

  if (method === 'GET') {
    const [accounts, skills, notes, secrets, agents] = await Promise.all([store.list(), skillStore.list(), memoryStore.list(), vault.list(), store.listAgents()]);
    return sendJson(res, 200, {
      asks,
      planRuns,
      goes: {
        accounts: accounts.length,
        skills: skills.filter((s) => s.namespace !== 'system').length,
        notes: notes.length,
        secrets: secrets.length,
        agents: agents.length,
      },
    });
  }
  if (method !== 'POST') return sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET, POST' });

  const body = await readJsonBody(req);
  if (planRuns) return sendJson(res, 409, { code: 'plan_runs', error: 'Your plan still runs. End it first.' });
  const refusal = asks === 'pin' ? await guardPasswordRefusal(body, 'loop')
    : asks === 'password' ? await passwordRefusal(owner, body)
      : (await sharedSearch?.freshSignIn?.(identity)) ? null
        : { status: 403, body: { code: 'fresh_sign_in', error: 'Sign out and sign in again. Then you can delete your Loop.' } };
  if (refusal) return sendJson(res, refusal.status, refusal.body);
  if (body.word === undefined) return sendJson(res, 200, { deleted: false });
  if (String(body.word).trim().toLowerCase() !== DELETE_WORD) {
    return sendJson(res, 400, { code: 'delete_word', error: `Type the word ${DELETE_WORD}.` });
  }

  await deleteLoop(dataDir);
  sharedSearch?.shareLinks?.evictWorkspace?.(id || 'local');
  activity.record({ agentId: null, agentName: 'Owner (dashboard)', method: 'loop/delete', target: 'loop', ok: true });
  // The Loop is deleted now. A session that comes back after a restart could bring it back with no password,
  // so a sign-out that the disk did not get (lib/owner.mjs, _saveSignOut) is an error that the owner reads.
  let signOutSaved = true;
  if (legacy) {
    try {
      owner.signOutOthers(req);
    } catch (err) {
      if (err?.code !== 'sign_out_not_saved') throw err;
      signOutSaved = false;
    }
    if (!owner.logout(req)) signOutSaved = false;
  }
  const until = deletedLoop(dataDir).until;
  const headers = legacy ? { 'Set-Cookie': owner.clearCookie() } : {};
  if (signOutSaved) sendJson(res, 200, { deleted: true, until }, headers);
  else {
    sendJson(res, 500, {
      code: 'sign_out_not_saved',
      deleted: true,
      until,
      error: 'Your Loop is deleted, but Loop could not save the sign-out on its disk. If Loop starts again, a browser that was signed in can be signed in again. Make sure that the disk is not full.',
    }, headers);
  }
  await stopHere();
}

async function passwordRefusal(owner, body) {
  const password = typeof body.password === 'string' ? body.password : '';
  if (!password) return { status: 403, body: { code: 'password', error: 'Type your password.' } };
  return (await owner.verify(password)) ? null : { status: 403, body: { code: 'password', error: 'This is not your password.' } };
}
