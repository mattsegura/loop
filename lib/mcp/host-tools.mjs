// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The host tools read the MCP servers and skills of the agent apps on this computer, and copy the chosen ones
// into Loop. They never edit or remove the files of an agent app: each app keeps its own copy.
import { resolveTransportLoose, secretArgs, sinkDisplay, sinkOf } from '../connection-admission.mjs';
import { connectionReadiness } from '../connection-readiness.mjs';
import {
  candidatesFromMcpJson,
  discoverSources,
  importCandidates,
  publicSources,
} from '../importers.mjs';
import { escapeMarkdown, formatCodeList, pluralize } from '../markdown.mjs';
import { approvalFingerprint } from '../policies.mjs';
import { PROFILE_CONTROL_RE, connectionMatchesProfile, itemMatchesProfile } from '../profiles.mjs';
import { importSkillsFromAgents } from '../skills.mjs';
import {
  allowAgentHint,
  buildConnectionUrl,
  buildConnectionsUrl,
  buildSignInUrl,
  catalogProfile,
  mcpActor,
} from './access-control.mjs';
import { enforceApproval } from './execution-gateway.mjs';
import { canSignInFromLink, isTokenRejected, summarizeConnection } from './sign-in.mjs';
import {
  VALID_HOST_SCOPES,
  isPlainObject,
  normalizeProfile,
  normalizeScope,
  textResult,
} from './tool-naming.mjs';

export function snapshotLoopConnections(list, { personal = false, localPrograms = false } = {}) {
  let local = 0;
  let cloud = 0;
  let ready = 0;
  let needsSignIn = 0;
  let failed = 0;
  let unsupported = 0;
  let off = 0;
  let tools = 0;
  for (const c of list) {
    if ((c.transport || (c.command ? 'stdio' : 'http')) === 'stdio') local += 1;
    else cloud += 1;
    const r = connectionReadiness(c, { tokenRejected: isTokenRejected(c), personal, localPrograms });
    tools += r.enabledTools;
    if (r.state === 'disabled') off++;
    else if (r.state === 'unsupported_workspace') unsupported++;
    else if (r.state === 'needs_sign_in' || r.state === 'setup_required') needsSignIn++;
    else if (r.state === 'error' || r.state === 'token_rejected') failed++;
    else if (r.ready) ready++;
  }
  return { connections: list.length, local, cloud, ready, needsSignIn, failed, ...(unsupported > 0 ? { unsupported } : {}), off, tools };
}

// A short Markdown summary of what Loop holds: the counts, then the names.
function renderLoopSummary(stats = {}, connections = [], skills = [], { title = '### In Loop' } = {}) {
  const n = (v) => Number(v) || 0;
  const out = [
    title,
    '',
    `**${pluralize(n(stats.connections), 'connection')}** (${n(stats.local)} Local, ${n(stats.cloud)} Cloud · ${pluralize(n(stats.tools), 'tool')}) · **${pluralize(skills.length, 'skill')}**`,
  ];
  if (n(stats.connections) > 0) {
    const parts = [`${n(stats.ready)} ready`];
    if (n(stats.needsSignIn) > 0) parts.push(`${n(stats.needsSignIn)} ${n(stats.needsSignIn) === 1 ? 'needs' : 'need'} sign-in`);
    if (n(stats.failed) > 0) parts.push(pluralize(n(stats.failed), 'error'));
    if (n(stats.off) > 0) parts.push(`${n(stats.off)} off`);
    out.push(parts.join(' · '));
  }
  out.push('');
  const names = (list) => list.map((x) => x?.name || x?.id).filter(Boolean);
  if (connections.length > 0) out.push(`- Connections: ${formatCodeList(names(connections), 8)}`);
  if (skills.length > 0) out.push(`- Skills: ${formatCodeList(names(skills), 8)}`);
  if (connections.length === 0 && skills.length === 0) out.push('_No connections or skills yet._');
  return out;
}

// What discover found in the agent apps, then what Loop will hold. Nothing in an agent app changes.
export function buildDiscoverVisual(agentRows, loopStats, { dryRun = false, connections = [], skills = [] } = {}) {
  const active = agentRows.filter((a) => a.names.length > 0);
  const total = active.reduce((sum, a) => sum + a.names.length, 0);
  const lines = [`### Found in your apps — ${pluralize(total, 'connection')} in ${pluralize(active.length, 'app')}`, ''];
  if (active.length === 0) lines.push('- No connections found.');
  for (const a of active) lines.push(`- **${escapeMarkdown(a.label)}** (${a.names.length}): ${formatCodeList(a.names, 5)}`);
  lines.push('', '_Each app keeps its own copy: Loop does not change its files._', '');
  lines.push(...renderLoopSummary(loopStats, connections, skills, { title: `### In Loop${dryRun ? ' (preview)' : ''}` }));
  return lines.join('\n');
}

export async function handleHostTool({
  store,
  vault,
  pool,
  skillStore,
  policyStore,
  approvalQueue,
  toolName,
  hostArgs,
  approvalId,
  waitMs = 0,
  waitForApproval = false,
  waitMode = 'sync',
  signal = null,
  access,
  record,
  hostCtx = {},
  outboundPolicy = null,
  onCatalogMutation = null,
}) {
  if (access.personal) return textResult('Host tools are unavailable in personal workspaces.', true);
  if (!access.canManage) {
    return textResult(
      `This agent is not allowed to manage Loop or host agent configs. Turn on "It can change your Loop" for ${access.agent?.name || 'it'} on the Agents page of Loop.${allowAgentHint(access)}`,
      true,
    );
  }
  if (catalogProfile(access) !== 'all') {
    return textResult(
      `Host tools require workspace-wide management permission and are unavailable from project "${catalogProfile(access)}".`,
      true,
    );
  }

  if (hostArgs?.scope !== undefined) {
    if (
      typeof hostArgs.scope !== 'string' ||
      !VALID_HOST_SCOPES.has(hostArgs.scope.trim().toLowerCase())
    ) {
      return textResult('Invalid scope. Use "all", "connections", or "skills".', true);
    }
  }
  if (hostArgs?.source !== undefined && typeof hostArgs.source !== 'string') {
    return textResult('source must be a string.', true);
  }
  const scope = normalizeScope(hostArgs?.scope);
  const sourceFilter =
    typeof hostArgs?.source === 'string' && hostArgs.source.trim()
      ? hostArgs.source.trim().toLowerCase()
      : '';
  const connectionsUrl = buildConnectionsUrl(access);

  if (toolName === 'loop_host__discover') {
    const [rawExistingConns, rawExistingSkills] = await Promise.all([
      store.list(),
      skillStore && typeof skillStore.list === 'function'
        ? skillStore.list({ profile: catalogProfile(access) }).catch(() => [])
        : Promise.resolve([]),
    ]);
    const existingConns = rawExistingConns.filter((c) =>
      connectionMatchesProfile(c, catalogProfile(access), { requireEnabled: false }),
    );
    const existingSkills = (Array.isArray(rawExistingSkills) ? rawExistingSkills : []).filter((s) =>
      itemMatchesProfile(s, catalogProfile(access)),
    );
    const beforeConns = snapshotLoopConnections(existingConns);

    let connectionsSection = null;
    let previewConnRows = [];
    const projectedConns = [...existingConns];
    let newLocal = 0;
    let newCloud = 0;

    if (scope === 'all' || scope === 'connections') {
      const sources = await discoverSources(store, hostCtx);
      const filtered = sourceFilter
        ? sources.filter(
            (src) =>
              src.id.toLowerCase() === sourceFilter ||
              src.label.toLowerCase().includes(sourceFilter),
          )
        : sources;

      previewConnRows = filtered.map((src) => ({
        label: src.label,
        names: (src.servers || []).filter((s) => s.status !== 'self').map((s) => s.name),
      }));

      const seenNew = new Set();
      for (const src of filtered) {
        for (const s of src.servers || []) {
          if (s.status !== 'new' || !s.candidate) continue;
          const dedupeKey =
            s.candidate.url ||
            `${s.candidate.command || ''}:${(s.candidate.args || []).join(' ')}:${s.name}`;
          if (seenNew.has(dedupeKey)) continue;
          seenNew.add(dedupeKey);
          const transport = s.candidate.transport || (s.candidate.command ? 'stdio' : 'http');
          if (transport === 'stdio') newLocal += 1;
          else newCloud += 1;
          projectedConns.push({
            id: s.name,
            name: s.candidate.name || s.name,
            transport,
            url: s.candidate.url || null,
            command: s.candidate.command || null,
            args: s.candidate.args || [],
            enabled: s.candidate.enabled !== false,
            tools: [],
          });
        }
      }

      connectionsSection = {
        newCount: seenNew.size,
        newLocal,
        newCloud,
        sources: publicSources(filtered),
      };
    }

    let skillsSection = null;
    let skillsVisual = null;
    const projectedSkills = [...existingSkills];
    if (scope === 'all' || scope === 'skills') {
      const report = await importSkillsFromAgents(skillStore, {
        source: sourceFilter || undefined,
        dryRun: true,
      });
      const existingSkillIds = new Set(existingSkills.map((s) => s.id.toLowerCase()));
      for (const src of report.sources || []) {
        for (const sk of src.skills || []) {
          if (sk.status !== 'new') continue;
          const lower = String(sk.id || '').toLowerCase();
          if (existingSkillIds.has(lower)) continue;
          existingSkillIds.add(lower);
          projectedSkills.push({
            id: sk.id,
            name: sk.name || sk.id,
            description: sk.description || '',
          });
        }
      }
      skillsSection = {
        summary: report.summary,
        sources: report.sources,
      };
      skillsVisual = report.visual || null;
    }

    const projectedStats = {
      ...beforeConns,
      connections: beforeConns.connections + (connectionsSection ? connectionsSection.newCount : 0),
      local: beforeConns.local + newLocal,
      cloud: beforeConns.cloud + newCloud,
    };

    const visualParts = [];
    if (scope === 'all' || scope === 'connections') {
      const connVisual = buildDiscoverVisual(previewConnRows, projectedStats, {
        dryRun: true,
        connections: projectedConns,
        skills: projectedSkills,
      });
      visualParts.push(scope === 'all' ? `## Connections\n\n${connVisual}` : connVisual);
    }
    if (scope === 'all' || scope === 'skills') {
      const loopBox = renderLoopSummary(projectedStats, projectedConns, projectedSkills, { title: '### In Loop (preview)' }).join('\n');
      const fullSkillVisual =
        scope === 'skills'
          ? skillsVisual
            ? `${skillsVisual}\n\n${loopBox}`
            : loopBox
          : skillsVisual;
      if (fullSkillVisual) {
        visualParts.push(scope === 'all' ? `## Skills\n\n${fullSkillVisual}` : fullSkillVisual);
      }
    }

    return textResult({
      scope,
      before: { ...beforeConns, skills: existingSkills.length },
      connections: connectionsSection,
      skills: skillsSection,
      visualFormat: 'markdown',
      visual: visualParts.join('\n\n'),
      nextStep: 'Confirm the exact Connections and Skills to import, with source-specific discovery keys. Import copies them into Loop; each app keeps its own copy.',
      displayHint:
        'Render the `visual` field directly as Markdown at the top of your reply (do not wrap it in a code block) so the user sees what Loop found (read-only discovery; no app changes), then confirm which specific items the user wants imported.',
    });
  }

  if (toolName === 'loop_host__import') {
    const allowedImportKeys = new Set(['scope', 'source', 'project', 'profile', 'keys', 'mcpJson']);
    const unknownImportKeys = hostArgs && typeof hostArgs === 'object'
      ? Object.keys(hostArgs).filter((k) => !allowedImportKeys.has(k))
      : [];
    if (unknownImportKeys.length > 0) {
      return textResult(
        `loop_host__import does not accept ${unknownImportKeys.map((k) => `"${k}"`).join(', ')}. Allowed arguments: scope, source, project, keys, mcpJson. Nothing was imported.`,
        true,
      );
    }
    if (hostArgs?.keys !== undefined) {
      if (!Array.isArray(hostArgs.keys) || hostArgs.keys.some((k) => typeof k !== 'string')) {
        return textResult('keys must be an array of strings.', true);
      }
    }
    if (hostArgs?.mcpJson !== undefined && typeof hostArgs.mcpJson !== 'string') {
      return textResult('mcpJson must be a JSON string.', true);
    }
    const wantedProject = hostArgs?.project ?? hostArgs?.profile;
    if (wantedProject !== undefined && (typeof wantedProject !== 'string' || PROFILE_CONTROL_RE.test(wantedProject))) {
      return textResult('project must be a valid string.', true);
    }
    const requestedProfile = normalizeProfile(wantedProject) || 'all';
    const importProfile = access.profile !== 'all' ? access.profile : requestedProfile;
    const wantedKeys = hostArgs?.keys ?? null;
    const requested = wantedKeys ? [...new Set(wantedKeys)] : null;
    const matched = new Set();
    const imported = new Set();
    if (requested?.length === 0) return textResult({ scope, keys: [], requested, imported: [], skipped: [], unmatched: [], status: 'no_op', reason: 'Nothing selected to import.' });
    if (wantedKeys && hostArgs?.mcpJson?.trim()) return textResult('Discovery keys cannot select raw mcpJson entries.', true);
    const [rawBeforeConns, rawBeforeSkills] = await Promise.all([
      store.list(),
      skillStore && typeof skillStore.list === 'function'
        ? skillStore.list({ profile: catalogProfile(access) }).catch(() => [])
        : Promise.resolve([]),
    ]);
    const beforeList = rawBeforeConns.filter((c) =>
      connectionMatchesProfile(c, catalogProfile(access), { requireEnabled: false }),
    );
    const beforeConns = snapshotLoopConnections(beforeList);
    const beforeSkills = (Array.isArray(rawBeforeSkills) ? rawBeforeSkills : []).filter((s) =>
      itemMatchesProfile(s, catalogProfile(access)),
    ).length;

    const classify = (c) => {
      if (c.enabled === false) {
        return { status: 'disabled', statusLabel: 'Imported (Off)', detail: 'Saved as Off in Loop (was disabled)' };
      }
      if (isTokenRejected(c)) {
        return { status: 'token_rejected', statusLabel: 'Token rejected', detail: `Update the key in Loop Connections: ${buildConnectionUrl(access, c.id)}` };
      }
      if (c.authRequired) {
        return { status: 'needs_sign_in', statusLabel: 'Needs sign-in', detail: canSignInFromLink(c, access) ? `Sign in: ${buildSignInUrl(access, c.id)}` : 'Click Sign in in Loop Connections' };
      }
      if (c.lastError) return { status: 'failed', statusLabel: 'Failed', detail: c.lastError };
      const count = Array.isArray(c.tools) ? c.tools.length : 0;
      return {
        status: 'successful',
        statusLabel: 'Successful',
        detail: `${count} tool${count === 1 ? '' : 's'} ready`,
      };
    };

    let secretsMoved = 0;
    let connectionsResult = null;
    if (scope === 'all' || scope === 'connections') {
      let picked = [];
      const preSkipped = [];
      const sourceByKey = new Map();

      if (typeof hostArgs?.mcpJson === 'string' && hostArgs.mcpJson.trim()) {
        const fromJson = candidatesFromMcpJson(hostArgs.mcpJson, {
          personal: access.personal,
          outboundPolicy,
        });
        for (const s of fromJson) {
          if (s.candidate) {
            sourceByKey.set(s.name, 'JSON');
            picked.push(s);
          } else {
            preSkipped.push({
              name: s.name,
              source: 'JSON',
              status: 'skipped',
              statusLabel: 'Skipped',
              reason: s.error || s.skipReason || 'Unsupported',
            });
          }
        }
      } else {
        const sources = await discoverSources(store, { ...hostCtx, vault });
        const filtered = sourceFilter
          ? sources.filter(
              (src) =>
                src.id.toLowerCase() === sourceFilter ||
                src.label.toLowerCase().includes(sourceFilter),
            )
          : sources;
        const keySet = requested ? new Set(requested) : null;
        for (const src of filtered) {
          for (const s of src.servers || []) {
            if (keySet && !keySet.has(s.key)) continue;
            if (keySet) matched.add(s.key);
            if (s.candidate && (keySet || s.status === 'new' && s.enabled !== false)) {
              sourceByKey.set(s.candidate.name, src.label);
              picked.push(keySet ? { ...s, label: s.key } : s);
            } else if (keySet || s.status !== 'new' || s.enabled === false) {
              preSkipped.push({
                name: s.name,
                source: src.label,
                status: 'skipped',
                statusLabel: 'Skipped',
                reason: s.enabled === false ? 'Disabled in source agent' : s.reason || s.status,
              });
            }
          }
        }
      }

      // G3a-13: Importing any stdio (Local command) candidate by an agent, or by an owner session over MCP, requires explicit
      // owner approval.
      const stdioPicked = access.agent || access.ownerSession
        ? picked.filter((item) => item?.candidate && resolveTransportLoose(item.candidate) === 'stdio')
        : [];
      if (stdioPicked.length > 0) {
        // Owner-only settings: only the owner adds a program that runs
        // on a computer, on the Loop page. A model gets the next step, not an approval card.
        const names = stdioPicked.map((item) => item.name || item.candidate?.name || item.key || 'local program').slice(0, 8);
        return textResult(
          `Only the owner can add local programs that run on this computer (${names.join(', ')}). Ask the user to add them in Loop, with the + button, or pass keys excluding local stdio programs.`,
          true,
        );
      }

      const importActor = {
        ...mcpActor(access),
        ...(typeof hostArgs?.mcpJson === 'string' && hostArgs.mcpJson.trim() ? {} : { addedBy: { kind: 'import' } }),
      };
      const { added, updated, skipped: importSkipped } = await importCandidates(store, vault, picked, {
        profile: importProfile,
        personal: access.personal,
        policy: outboundPolicy,
        actor: importActor,
      });
      const writes = [...added, ...updated];
      secretsMoved = writes.reduce((n, item) => n + (item.secretsMoved || 0), 0);

      const results = [];
      for (const item of writes) {
        const updated =
          item.entry.enabled === false
            ? item.entry
            : (await pool.sync(item.entry.id).catch(() => null)) || item.entry;
        const summary = summarizeConnection(updated);
        const cls = classify(updated);
        results.push({
          name: summary.name,
          id: summary.id,
          source: sourceByKey.get(item.entry.name) || 'Imported',
          transport: summary.transport,
          location: summary.location,
          locationLabel: summary.locationLabel,
          status: cls.status,
          statusLabel: cls.statusLabel,
          toolCount: summary.toolCount,
          detail: cls.detail,
        });
      }
      if (writes.length > 0) {
        onCatalogMutation?.({
          action: 'import',
          toolsChanged: true,
          resourcesChanged: true,
          promptsChanged: true,
        });
      }

      const pickedByKey = new Map(picked.map((item) => [item.key, item]));
      if (requested) {
        const skippedKeys = new Set(importSkipped.map((item) => item.name));
        for (const key of pickedByKey.keys()) if (!skippedKeys.has(key)) imported.add(key);
      }
      const skipped = [
        ...importSkipped.map((s) => ({
          name: pickedByKey.get(s.name)?.name || s.name,
          source: sourceByKey.get(pickedByKey.get(s.name)?.candidate?.name || s.name) || 'Unknown',
          status: 'skipped',
          statusLabel: 'Skipped',
          reason: s.reason || 'Skipped',
        })),
        ...preSkipped,
      ];

      connectionsResult = {
        summary: {
          successful: results.filter((r) => r.status === 'successful').length,
          importedOff: results.filter((r) => r.status === 'disabled').length,
          needsSignIn: results.filter((r) => r.status === 'needs_sign_in').length,
          tokenRejected: results.filter((r) => r.status === 'token_rejected').length,
          failed: results.filter((r) => r.status === 'failed').length,
          skipped: skipped.length,
        },
        secretsMoved,
        results,
        skipped,
      };
    }

    let skillsResult = null;
    if ((scope === 'all' || scope === 'skills') && !(typeof hostArgs?.mcpJson === 'string' && hostArgs.mcpJson.trim())) {
      const importSkillTarget =
        importProfile !== 'all'
          ? Object.assign(Object.create(skillStore), {
              list: (...listArgs) => skillStore.list(...listArgs),
              saveFromDir: (slug, srcDir, saveOpts = {}) =>
                skillStore.saveFromDir(slug, srcDir, { ...saveOpts, profiles: [importProfile] }),
            })
          : skillStore;
      // The importer reports skipped skills by slug, while selection also accepts source-qualified keys.
      const selection = requested ? await importSkillsFromAgents(importSkillTarget, {
        source: sourceFilter || undefined, dryRun: true, keys: requested, ctx: hostCtx,
      }) : null;
      skillsResult = await importSkillsFromAgents(importSkillTarget, {
        source: sourceFilter || undefined,
        dryRun: false,
        keys: wantedKeys ?? undefined,
        ctx: hostCtx,
      });
      if (requested) {
        const wanted = new Set(requested);
        for (const source of selection.sources) {
          for (const skill of source.skills) {
            for (const key of [skill.key, skill.id]) if (wanted.has(key)) matched.add(key);
          }
        }
        for (const skill of skillsResult.imported) {
          for (const key of [skill.key, skill.id]) if (wanted.has(key)) imported.add(key);
        }
      }
    }

    const [rawConnsAfter, rawSkillsAfter] = await Promise.all([
      store.list(),
      skillStore && typeof skillStore.list === 'function'
        ? skillStore.list({ profile: catalogProfile(access) }).catch(() => [])
        : Promise.resolve([]),
    ]);
    const allConnsAfter = rawConnsAfter.filter((c) =>
      connectionMatchesProfile(c, catalogProfile(access), { requireEnabled: false }),
    );
    const allSkillsAfter = (Array.isArray(rawSkillsAfter) ? rawSkillsAfter : []).filter((s) =>
      itemMatchesProfile(s, catalogProfile(access)),
    );
    const afterConns = snapshotLoopConnections(allConnsAfter);

    const loopBox = renderLoopSummary(afterConns, allConnsAfter, allSkillsAfter).join('\n');
    const visualParts = [];
    if (skillsResult?.visual) {
      const skillVis = scope === 'skills' ? `${skillsResult.visual}\n\n${loopBox}` : skillsResult.visual;
      visualParts.push(scope === 'all' ? `## Skills\n\n${skillVis}` : skillVis);
    }
    if (scope !== 'skills') visualParts.unshift(loopBox);
    const visual = visualParts.join('\n\n') || loopBox;

    const importedCount = (connectionsResult?.results.length || 0) + (skillsResult?.imported.length || 0);
    const status = !importedCount ? 'no_op' : requested?.some((key) => !imported.has(key)) ? 'partial' : 'imported';
    return textResult({
      scope,
      status,
      ...(requested ? {
        requested, imported: requested.filter((key) => imported.has(key)),
        skipped: requested.filter((key) => matched.has(key) && !imported.has(key)),
        unmatched: requested.filter((key) => !matched.has(key) && !imported.has(key)),
      } : {}),
      before: { ...beforeConns, skills: beforeSkills },
      after: { ...afterConns, skills: allSkillsAfter.length },
      secretsMoved,
      connections: connectionsResult,
      skills: skillsResult
        ? {
            summary: skillsResult.summary,
            imported: skillsResult.imported,
            skipped: skillsResult.skipped,
          }
        : null,
      connectionsUrl,
      visualFormat: 'markdown',
      visual,
      nextStep: importedCount
        ? `Imported ${pluralize(importedCount, 'item')}. Each agent app keeps its own copy.`
        : 'Nothing was imported. Use loop_host__discover to check the available items and keys.',
      displayHint:
        'Render the `visual` field directly as Markdown (do not wrap it in a code block), show the Local/Cloud status table (Successful / Imported (Off) / Needs sign-in / Token rejected / Failed / Skipped), and note secretsMoved.',
    });
  }

  return textResult(`Unknown Loop host tool: ${toolName}`, true);
}
