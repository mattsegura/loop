// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Jobs that Loop asks a paired computer to do for its owner (lib/loop-connect.mjs runComputerJob), for the
// accounts that the agents of this computer have in their own settings. The owner is signed in on the page of
// Loop; the computer reads its own files and keeps what it adds. No key leaves the computer: the scan gives
// what the dashboard of this computer shows (publicSources), never the raw settings.

import { discoverSources, homeRelativePath, importCandidates, publicSources } from './importers.mjs';
import { syncInBackground } from './app/helpers.mjs';
import { defaultRemoteAccessFor } from './tool-setups.mjs';

/**
 * { scan, apply } for one workspace on this computer.
 *   scan()            -> { sources }: each agent's settings file and the accounts in it
 *   apply({ keys })   -> { added, updated, skipped, secretsMoved }: adds the chosen accounts to this Loop
 */
export function computerImportJobs({
  store,
  vault,
  pool,
  resolvePort,
  stdioPath,
  getOutboundPolicy,
  track = null,
  broadcastMcpNotification = null,
  // The home folder, the platform and the environment of the agents (a test gives its own).
  home = undefined,
  platform = undefined,
  env = undefined,
}) {
  const discover = () => discoverSources(store, {
    loopPort: resolvePort(), loopStdioPath: stdioPath, vault,
    ...(home ? { home } : {}), ...(platform ? { platform } : {}), ...(env ? { env } : {}),
  });
  const brief = (entry) => ({ id: entry.id, name: entry.name });
  return {
    // What the page of Loop gets: for each agent its settings file (the path from the home folder) and, for
    // each account in it, the name, the kind, if Loop has it, and the level of "Other computers" that it
    // starts with. No address, no command and no key: they stay on this computer.
    async scan() {
      const raw = await discover();
      const shown = publicSources(raw, home ? { home } : {});
      return {
        sources: shown.map((source, i) => ({
          id: source.id,
          label: source.label,
          found: Boolean(source.found),
          displayPath: source.displayPath || '',
          ...(source.error ? { error: String(source.error).slice(0, 200) } : {}),
          servers: source.servers.map((server, k) => {
            const candidate = raw[i]?.servers?.[k]?.candidate || null;
            return {
              key: server.key,
              name: server.name,
              status: server.status,
              reason: server.reason || null,
              kind: String(server.transport || '').toLowerCase() === 'stdio' ? 'program' : server.kind,
              enabled: server.enabled !== false,
              agent: server.agent,
              configPath: server.configPath,
              ...(candidate ? { remoteAccess: defaultRemoteAccessFor({ name: server.name, ...candidate }) } : {}),
            };
          }),
        })),
      };
    },
    async apply({ keys } = {}) {
      const wanted = new Set((Array.isArray(keys) ? keys : []).map(String));
      if (wanted.size === 0) throw new Error('Choose one account or more to add.');
      const items = [];
      for (const source of await discover()) {
        for (const server of source.servers) {
          if (!wanted.has(server.key)) continue;
          if (server.status === 'self' || server.status === 'unsupported') {
            items.push({ name: server.name, label: `${source.label} ${server.name}`, skipReason: server.reason });
            continue;
          }
          items.push({
            name: server.name,
            label: `${source.label} ${server.name}`,
            candidate: server.candidate,
            enabled: server.enabled,
            warnings: server.warnings,
            ...(server.updateTargetId ? { updateTargetId: server.updateTargetId } : {}),
            // Where Loop found it (home-relative; never the full path of the user).
            source: { agent: source.label, path: home ? homeRelativePath(source.path, home) : homeRelativePath(source.path) },
          });
        }
      }
      const { added, updated = [], skipped } = await importCandidates(store, vault, items, {
        profile: 'all',
        policy: getOutboundPolicy(resolvePort()),
        updateExisting: true,
      });
      for (const u of updated) {
        if (u.entry.enabled === false) await pool.invalidate(u.entry.id);
        else await pool.retire(u.entry.id);
      }
      const syncIds = [...added, ...updated].filter((a) => a.entry.enabled !== false).map((a) => a.entry.id);
      if (syncIds.length) {
        const syncing = syncInBackground(pool, syncIds);
        if (typeof track === 'function') track(syncing);
      }
      if (added.length > 0 || updated.length > 0) broadcastMcpNotification?.('notifications/tools/list_changed');
      return {
        added: added.map((a) => brief(a.entry)),
        updated: updated.map((u) => brief(u.entry)),
        skipped,
        secretsMoved: [...added, ...updated].reduce((n, a) => n + (Number(a.secretsMoved) || 0), 0),
      };
    },
  };
}
