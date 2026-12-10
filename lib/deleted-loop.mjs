// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// A Loop that its owner deleted. It stops at once: no agent, no computer, no page and no other person gets
// anything from it. Its data stays where it is, so the owner can sign in and bring it back. Nothing here removes
// data: after KEPT_DAYS the operator can, by hand, one Loop at a time (scripts/deleted-loops.mjs).
//
// The sign of it is one file in the data folder of that Loop. While the file is there the Loop is closed, also
// when the file cannot be read.

import { lstatSync, readFileSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import path from 'node:path';
import { atomicWriteFile } from './json-file-store.mjs';

export const KEPT_DAYS = 30;
/** The word that the owner types. */
export const DELETE_WORD = 'delete';

const SIGN = 'deleted.json';

/** When the owner deleted the Loop in this folder, and until when Loop keeps it: { at, until }, or null. */
export function deletedLoop(dir) {
  const file = path.join(dir, SIGN);
  const info = lstatSync(file, { throwIfNoEntry: false });
  if (!info) return null;
  let at = 0;
  try { at = Number(JSON.parse(readFileSync(file, 'utf8')).at); } catch { /* its own time, below */ }
  if (!(at > 0)) at = info.mtimeMs;
  return { at, until: at + KEPT_DAYS * 24 * 60 * 60 * 1000 };
}

export const deleteLoop = (dir, at = Date.now()) =>
  atomicWriteFile(path.join(dir, SIGN), `${JSON.stringify({ version: 1, at })}\n`);

export const bringLoopBack = (dir) => rm(path.join(dir, SIGN), { force: true });

const SIGN_IN = /^\/api\/auth\/(?:status|login|logout|bring-back)$/;
const SERVER = /^\/(?:health|ready|metrics|api\/billing\/webhook)$/;
const FILE = /^\/(?!(?:api|w|oauth|connect|share)\/)(?:[\w./-]+\.(?:html|js|mjs|css|svg|png|ico|json|webmanifest|woff2?|txt))?$/;

/** What a Loop with a password still answers when it is deleted: its sign-in, and the files of its pages (no data). */
export const staysOpen = (method, pathname) =>
  SIGN_IN.test(pathname) || SERVER.test(pathname) || ((method === 'GET' || method === 'HEAD') && FILE.test(pathname));
