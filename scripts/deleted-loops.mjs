#!/usr/bin/env node
// For the operator of a hosted Loop: the Loops that their owners deleted (lib/deleted-loop.mjs). Loop removes no
// data by itself. This script removes the data of one Loop, for ever, when the operator asks for it by its name.
//
//   node scripts/deleted-loops.mjs list   --data <dir>                  the deleted Loops whose 30 days are over
//   node scripts/deleted-loops.mjs remove --data <dir> <name>           says what it would remove
//   node scripts/deleted-loops.mjs remove --data <dir> <name> --yes     removes it
//
// <name> is the whole name of its folder in <dir>/user-workspaces, as `list` shows it. A Loop goes only when its
// owner deleted it and its 30 days are over. What is not in that folder stays: the records of payments, of invites
// and of other people in <dir>, and the copies in the backups.
import { existsSync } from 'node:fs';
import { lstat, readFile, readdir, realpath, rename, rm } from 'node:fs/promises';
import path from 'node:path';
import { deletedLoop } from '../lib/deleted-loop.mjs';
import { isMainModule } from '../lib/main-module.mjs';
import { HUB_DB_FILENAME } from '../lib/storage/token-index.mjs';
import { runDbTransaction } from '../lib/storage/workspace-db.mjs';

const NAME = /^[0-9a-f]{64}$/;
const USAGE = 'Usage: node scripts/deleted-loops.mjs <list|remove <name> [--yes]> --data <dir>';
const dayOf = (ms) => new Date(ms).toISOString().slice(0, 10);

/** The deleted Loops: [{ name, owner, at, until, over }], the oldest first. */
export async function listDeleted(root, now = Date.now()) {
  const users = path.join(root, 'user-workspaces');
  const found = [];
  for (const entry of await readdir(users, { withFileTypes: true }).catch(() => [])) {
    if (!entry.isDirectory() || !NAME.test(entry.name)) continue;
    const dir = path.join(users, entry.name);
    const sign = deletedLoop(dir);
    if (!sign) continue;
    let owner = '';
    try { owner = String(JSON.parse(await readFile(path.join(dir, 'config.json'), 'utf8')).settings?.ownerName || ''); } catch { /* it has no name */ }
    found.push({ name: entry.name, owner, ...sign, over: sign.until <= now });
  }
  return found.sort((a, b) => a.at - b.at);
}

function purgeWorkspaceShareLinks(root, workspaceId) {
  const dbFile = path.join(path.resolve(root), HUB_DB_FILENAME);
  if (!existsSync(dbFile)) return;
  runDbTransaction(dbFile, (db) => {
    const tables = new Set(
      db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('public_links', 'public_link_about', 'public_link_adds', 'public_link_hidden')")
        .all()
        .map((row) => row.name),
    );
    if (!tables.has('public_links')) return;
    if (tables.has('public_link_about')) {
      db.prepare('DELETE FROM public_link_about WHERE token IN (SELECT token FROM public_links WHERE workspace = ?)').run(workspaceId);
    }
    if (tables.has('public_link_adds')) {
      db.prepare('DELETE FROM public_link_adds WHERE workspace = ? OR token IN (SELECT token FROM public_links WHERE workspace = ?)').run(workspaceId, workspaceId);
    }
    if (tables.has('public_link_hidden')) {
      db.prepare('DELETE FROM public_link_hidden WHERE token IN (SELECT token FROM public_links WHERE workspace = ?)').run(workspaceId);
    }
    db.prepare('DELETE FROM public_links WHERE workspace = ?').run(workspaceId);
  });
}

/** Removes the data of one Loop. Throws, and removes nothing, when anything is not as it must be. → the folder. */
export async function removeLoop(root, name, { yes = false, now = Date.now() } = {}) {
  if (!NAME.test(String(name || ''))) throw new Error('Give the whole name of one Loop: 64 letters and numbers.');
  const users = await realpath(path.join(root, 'user-workspaces'));
  const dir = path.join(users, name);
  const info = await lstat(dir).catch(() => null);
  if (!info?.isDirectory()) throw new Error('There is no Loop with this name.'); // a link is not a folder
  const sign = deletedLoop(dir);
  if (!sign) throw new Error('Its owner did not delete this Loop.');
  if (sign.until > now) throw new Error(`Its owner can bring it back until ${dayOf(sign.until)}.`);
  if (!yes) return dir;
  // It moves aside in one step, so its owner cannot bring it back in the middle of the removal.
  const aside = `${dir}.removed-${now}`;
  await rename(dir, aside);
  if (!deletedLoop(aside)) {
    await rename(aside, dir);
    throw new Error('Its owner brought it back just now.');
  }
  await rm(aside, { recursive: true });
  purgeWorkspaceShareLinks(root, name);
  return dir;
}

async function main(args) {
  const at = args.indexOf('--data');
  const root = at === -1 ? '' : args[at + 1];
  const [command, name] = args.filter((a, i) => !a.startsWith('--') && i !== at + 1);
  if (!root || !['list', 'remove'].includes(command)) throw new Error(USAGE);
  if (command === 'list') {
    const all = await listDeleted(root);
    const over = all.filter((loop) => loop.over);
    for (const loop of over) console.log(`${loop.name}  ${loop.owner || '(no name)'}  deleted ${dayOf(loop.at)}, kept until ${dayOf(loop.until)}`);
    console.log(`${over.length} can be removed. ${all.length - over.length} can still come back.`);
    return;
  }
  const yes = args.includes('--yes');
  const dir = await removeLoop(root, name, { yes });
  console.log(yes ? `Removed ${dir}` : `This removes ${dir} for ever. Add --yes to do it.`);
}

if (isMainModule(import.meta.url)) {
  await main(process.argv.slice(2)).catch((err) => {
    console.error(err.message);
    process.exitCode = 1;
  });
}
