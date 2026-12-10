// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Where the owner is signed in, for a Loop with a password (lib/sign-in-places.mjs). With Clerk, Clerk has the list.
//   GET    /api/auth/places                    the list
//   DELETE /api/auth/places/:id                signs out one
//   POST   /api/auth/places/sign-out-others    signs out all but this one
// A sign-out that the disk did not get (lib/owner.mjs, _saveSignOut) answers 500: after a restart the place could be back.

import { sendJson } from '../http/transport.mjs';

export function handleSignInPlacesRoute(req, res, { pathname, method, owner, broadcastSse }) {
  const signedOut = (count) => {
    const here = owner.isSignedIn(req);
    if (!count) sendJson(res, 404, { error: 'That place is signed out already.' });
    else sendJson(res, 200, { signedOut: count }, here ? {} : { 'Set-Cookie': owner.clearCookie() });
    if (count) broadcastSse('settings', { at: Date.now() }); // it also ends the open pages of that place
    return true;
  };

  if (pathname === '/api/auth/places' && method === 'GET') {
    sendJson(res, 200, { places: owner.places(req) });
    return true;
  }
  // The sign-out is in memory, but the disk does not have it: the owner must know that it can be undone by a restart.
  const notSaved = (err) => {
    if (err?.code !== 'sign_out_not_saved') throw err;
    const here = owner.isSignedIn(req);
    sendJson(res, 500, { code: err.code, error: err.message, signedOut: err.signedOut || 0 }, here ? {} : { 'Set-Cookie': owner.clearCookie() });
    if (err.signedOut) broadcastSse('settings', { at: Date.now() });
    return true;
  };

  if (pathname === '/api/auth/places/sign-out-others' && method === 'POST') {
    let count;
    try { count = owner.signOutOthers(req); } catch (err) { return notSaved(err); }
    if (count) return signedOut(count);
    sendJson(res, 200, { signedOut: 0 });
    return true;
  }
  const [, id] = pathname.match(/^\/api\/auth\/places\/([0-9a-f]{24})$/) || [];
  if (id && method === 'DELETE') {
    let count;
    try { count = owner.signOutPlace(id); } catch (err) { return notSaved(err); }
    return signedOut(count);
  }
  return false;
}
