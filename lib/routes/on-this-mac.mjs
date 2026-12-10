// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The skills and notes of the agent apps on this computer (lib/on-this-mac.mjs), only where Loop runs on it:
//   GET  /api/on-this-mac        what Loop does not have yet
//   POST /api/on-this-mac/add    brings some of it in: { skills: [ids], notes: [ids] }

import { readJsonBody, sendJson } from '../http/transport.mjs';
import { addFromThisMac, listOnThisMac } from '../on-this-mac.mjs';

const MAX_IDS = 500;

export async function handleOnThisMacRoute(req, res, ctx) {
  const { pathname, method, here, searchIndex, broadcastSse, broadcastMcpNotification } = ctx;

  if (pathname === '/api/on-this-mac' && method === 'GET') {
    sendJson(res, 200, await listOnThisMac(here));
    return true;
  }
  if (pathname !== '/api/on-this-mac/add' || method !== 'POST') return false;

  const body = await readJsonBody(req);
  const ids = (list) => (Array.isArray(list) ? list.slice(0, MAX_IDS).map(String) : []);
  const wanted = { skills: ids(body?.skills), notes: ids(body?.notes) };
  if (!wanted.skills.length && !wanted.notes.length) {
    sendJson(res, 400, { error: 'Choose what to bring in.' });
    return true;
  }
  const { skills, notes, problem } = await addFromThisMac(here, wanted);
  for (const skill of skills) await searchIndex.upsertSkillImmediate(skill).catch(() => {});
  if (skills.length) {
    broadcastSse('reload', { at: Date.now() });
    broadcastMcpNotification('notifications/tools/list_changed');
    broadcastMcpNotification('notifications/prompts/list_changed');
  }
  // The words of an error with a status are for a person. Each other one is about a folder that Loop cannot read.
  const say = problem && (problem.status ? problem.message : 'Loop cannot read one of these skills.');
  if (skills.length || notes) sendJson(res, 200, { added: { skills: skills.length, notes }, ...(say ? { problem: say } : {}) });
  else sendJson(res, problem?.status || 409, { error: say || 'Loop has these already.', ...(problem?.code ? { code: problem.code } : {}) });
  return true;
}
