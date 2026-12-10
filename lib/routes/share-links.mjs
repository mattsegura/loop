// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Share links (lib/share-links.mjs).
//   the owner:              GET /api/shares?kind=&id= · POST /api/shares { kind, id } · PATCH /api/shares/:token { on, listed }
//   anyone with the link:   GET /api/share/:token
//   anyone:                 GET /api/share   (what the page of everybody shows: nothing where Loop has no such page)
//   a person with a Loop:   GET /api/share/:token/bundle · POST /api/share/:token/added

import { readJsonBody, sendJson, sendJsonPacked } from '../http/transport.mjs';
import { normalizeProfileTag } from '../profiles.mjs';
import { bundleToAdd, publicView } from '../share-links.mjs';

const ENDED = { error: 'This link ended.', ended: true };

/** GET /api/share and GET /api/share/:token, with no sign-in. False for another address. `mayLook()` is false for too many looks. */
export async function handlePublicShare(req, res, { pathname, shareLinks, mayLook }) {
  const [, token] = /^\/api\/share\/([^/]+)$/.exec(pathname) || [];
  if (!token && pathname !== '/api/share') return false;
  if (req.method !== 'GET') sendJson(res, 405, { error: 'Method not allowed.' }, { Allow: 'GET' });
  else if (!(await mayLook())) sendJson(res, 429, { error: 'That was too fast. Wait a minute, then try again.' });
  else if (!token) await sendJsonPacked(req, res, 200, { items: shareLinks?.page ? await shareLinks.everyone() : [] });
  else {
    const found = await shareLinks?.open(token);
    if (found) await sendJsonPacked(req, res, 200, publicView(found));
    else sendJson(res, 404, ENDED);
  }
  return true;
}

export async function handleShareLinksRoute(req, res, { pathname, url, method, origin, workspaceId, shareLinks, copyHere }) {
  if (!shareLinks) {
    sendJson(res, 404, { error: 'Links need Loop on the web. Send the file.', code: 'NO_SHARE_LINKS' });
    return true;
  }
  const { links } = shareLinks;
  const answer = (link) => {
    const { token, at, on, added, listed } = link || {};
    sendJson(res, 200, { share: link ? { token, url: `${origin}/s/${token}`, at, on, added, ...(shareLinks.page ? { listed } : {}) } : null });
    return true;
  };
  const refuse = (status, error) => {
    sendJson(res, status, { error });
    return true;
  };

  const [, token, what] = pathname.match(/^\/api\/share\/([^/]+)\/(bundle|added)$/) || [];
  if (what === 'bundle' && method === 'GET') {
    const found = await shareLinks.open(token);
    if (found?.copy) await sendJsonPacked(req, res, 200, { bundle: bundleToAdd(found), changedAt: found.copy.changedAt });
    else sendJson(res, 404, ENDED);
    return true;
  }
  // A person added the skill of a link. (The import of a profile counts by itself.)
  if (what === 'added' && method === 'POST') {
    if (links.get(token)?.on) links.countAdd(token, workspaceId);
    sendJson(res, 200, { ok: true });
    return true;
  }

  const [, mine] = pathname.match(/^\/api\/shares\/([^/]+)$/) || [];
  if (mine && method === 'PATCH') {
    const link = links.get(mine);
    if (link?.workspaceId !== workspaceId) return refuse(404, 'That link is not yours.');
    const { on, listed } = await readJsonBody(req);
    if ([on, listed].some((v) => v !== undefined && typeof v !== 'boolean')) return refuse(400, 'Send on or listed as true or false.');
    if (listed === true && shareLinks.page !== true) return refuse(400, 'This Loop has no public page.');
    if (listed === true && (!link.on || on === false)) return refuse(400, 'Turn the link on before showing it on the public page.');
    if (on && !(await copyHere({ ...link, on })).bundle) return refuse(404, `That ${link.kind} is not in your Loop any more.`);
    const changed = links.change(mine, { on, listed });
    if (listed && !changed.listed) return refuse(403, 'Loop took this off the public page. Write to sales@useloop.sh.');
    if (listed) await shareLinks.describe(changed);
    return answer(changed);
  }

  if (pathname !== '/api/shares' || !['GET', 'POST'].includes(method)) return false;
  const given = method === 'GET' ? Object.fromEntries(url.searchParams) : await readJsonBody(req);
  const kind = ['profile', 'skill'].find((k) => k === given.kind);
  const id = kind === 'profile' ? normalizeProfileTag(given.id) : String(given.id || '');
  if (!kind || !id) return refuse(400, 'Loop can share a profile or a skill.');
  if (method === 'GET') return answer(links.find(workspaceId, kind, id));
  if (kind === 'profile' && id === 'all') return refuse(400, 'General is everything in your Loop. Choose a profile.');
  if (!(await copyHere({ kind, id })).bundle) return refuse(404, `Loop cannot find that ${kind}.`);
  return answer(links.make(workspaceId, kind, id));
}
