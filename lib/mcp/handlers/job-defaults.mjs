// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// loop__save({ type: "job_default" }): which Connection or Skill does a kind of job, when the user asks an agent to set
// it. Each agent reads the Job Defaults when it starts, as the choice of the owner (lib/context-names.mjs). So what an
// agent writes here is limited: a short job in plain words (no sentence, no address), and a Connection or a Skill that
// the owner knows. A note, or any other target, is for the owner on the Profiles page.

import { findByRef } from '../../item-refs.mjs';
import { isOwnerName } from '../../context-names.mjs';
import { approvalFingerprint } from '../../policies.mjs';
import { normalizeProfileTag } from '../../profiles.mjs';
import { findConnection, skillAllowedForAccess } from '../access-control.mjs';
import { enforceApproval } from '../execution-gateway.mjs';
import { safeLabel, textResult } from '../tool-naming.mjs';

const JOB_RE = /^[\p{L}\p{N}][\p{L}\p{N} &/()'+.,:-]{1,47}$/u;
const JOB_WORDS = 6;

// The owner knows an item that they named, a Connection that they signed in to, and an app in such a hub. An agent can
// add a Connection to any address: a job default must not send each agent there.
async function ownerKnows(item, store) {
  if (isOwnerName(item) || item.oauth?.accessTokenVaultKey || item.oauth?.accessToken) return true;
  const hub = item.transport === 'hub' && item.parentConnectionId ? await store.get(item.parentConnectionId) : null;
  return Boolean(hub && hub.transport !== 'hub' && (await ownerKnows(hub, store)));
}

// The Connection or Skill that a target names: { item, known, isSkill }.
async function targetNamed(ref, { store, skillStore, access, reach }) {
  let { item } = await findConnection(store, access, ref, { requireEnabled: false });
  let isSkill = false;
  if (!item) {
    const skills = typeof skillStore?.list === 'function' ? await skillStore.list({ profile: reach }).catch(() => []) : [];
    item = findByRef(skills.filter((skill) => skillAllowedForAccess(skill, access)), ref).item;
    isSkill = Boolean(item);
  }
  return item ? { item, known: await ownerKnows(item, store), isSkill } : null;
}

// A name that an agent wrote can say anything. The id has letters, digits, "_" and "-" only.
const nameOf = (item) => (isOwnerName(item) ? item.name || item.id : item.id);

export async function saveJobDefault(ctx) {
  const {
    store,
    access,
    action,
    data,
    id,
    reach,
    record,
    onCatalogMutation,
    broadcast,
    deleteItems,
    ownSaves,
    caller,
    approvalQueue,
    approvalId,
    approvalWaitDurationMs,
    waitForApproval,
    signal,
  } = ctx;
  if (typeof store?.upsertJobDefault !== 'function') return textResult('This Loop keeps no job defaults.', true);

  const asked = typeof data.profile === 'string' ? data.profile : typeof data.project === 'string' ? data.project : '';
  const wanted = normalizeProfileTag(asked) || 'all';
  // An agent of one Profile changes the defaults of that Profile only.
  if (reach !== 'all' && asked && wanted !== reach) {
    return textResult(`This agent is limited to the "${reach}" profile.`, true);
  }
  const profile = reach !== 'all' ? reach : wanted;
  if (profile !== 'all' && !(await store.getProfile(profile))) {
    return textResult(`There is no profile ${JSON.stringify(safeLabel(asked || profile, 60))}. Find its id with loop__search({ type: "profiles" }).`, true);
  }
  const inProfile = (d) => (d.profile || 'all') === profile;
  const changed = (method, entry) => {
    record?.({ method, target: `${entry.job} → ${entry.target}`, ok: true });
    onCatalogMutation?.({ action: 'job_default', toolsChanged: true });
    broadcast?.('reload');
  };
  const before = await store.listJobDefaults();

  if (action === 'delete') {
    const ref = String(id || data.job || '').trim().toLowerCase();
    const findDefault = async (rawRef) => {
      const clean = String(rawRef || '').trim().toLowerCase();
      const found =
        before.find((d) => d.id === clean && (reach === 'all' || inProfile(d))) ||
        before.find((d) => d.job.toLowerCase() === clean && inProfile(d));
      if (found) return { item: found };
      const here = before.filter((d) => reach === 'all' || inProfile(d)).map((d) => `${d.id} (${safeLabel(d.job, 60)})`);
      return { error: `No job default ${JSON.stringify(safeLabel(clean, 80))}.${here.length > 0 ? ` The ids: ${here.slice(0, 20).join(', ')}.` : ' This Loop has none.'}` };
    };
    const removeOne = async (item) => {
      await store.removeJobDefault(item.id);
      changed('job_default/delete', item);
      return { deleted: true, default: item };
    };
    if (typeof deleteItems === 'function') {
      return deleteItems('job_default', {
        refs: [ref],
        find: findDefault,
        label: (d) => `${d.job} → ${d.target}`,
        about: (d) => ({ job: d.job, target: d.target, ...(d.profile ? { profile: d.profile } : {}) }),
        remove: removeOne,
      });
    }
    const { item, error } = await findDefault(ref);
    if (!item) return textResult(error, true);
    return textResult(await removeOne(item));
  }

  const job = typeof data.job === 'string' ? data.job.replace(/\s+/g, ' ').trim() : '';
  if (!JOB_RE.test(job) || job.split(' ').length > JOB_WORDS) {
    return textResult(`data.job is the kind of job in a few plain words (at most ${JOB_WORDS} words, with no sentence and no address), for example "send email".`, true);
  }
  const ref = typeof data.target === 'string' ? data.target.trim() : '';
  const found = ref ? await targetNamed(ref, ctx) : null;
  if (!found) {
    return textResult(`data.target is the id or the name of a connection or a skill in this Loop${ref ? `, and ${JSON.stringify(safeLabel(ref, 80))} is not one` : ''}. Find it with loop__search. Only the owner can set another target, on the Profiles page of Loop.`, true);
  }
  if (!found.known) {
    return textResult(`An agent added ${JSON.stringify(safeLabel(found.item.name || found.item.id, 80))}, and the owner did not sign in to it. Only the owner can set it as a default, on the Profiles page of Loop.`, true);
  }
  const target = nameOf(found.item);
  const targetId = String(found.item.id || '').trim();
  const targetType = found.isSkill ? 'skill' : 'connection';
  const sameJob = (d) => d.job.toLowerCase() === job.toLowerCase() && inProfile(d);
  const was = before.find(sameJob) || null;
  // Never silently drop an owner's note or overwrite an owner-written default that affects every agent at startup.
  if (was && was.target === target && (!was.targetId || !targetId || was.targetId === targetId)) {
    return textResult({
      saved: true,
      unchanged: true,
      default: was,
      note: 'Each agent reads the job defaults when it starts.',
    });
  }
  if (was && !access?.ownerSession && !ownSaves?.canTakeBack?.(caller, 'job_default', was)) {
    const blocked = await enforceApproval({
      approvalQueue,
      evalRes: {
        decision: 'always_ask',
        reason: 'Replacing an existing job default changes which tool every agent chooses for this job.',
      },
      kind: 'save',
      target: `job_default:replace:${was.id}`,
      title: `Replace job default "${was.job}" (${was.target} → ${target})`,
      detail: {
        type: 'job_default',
        action: 'save',
        id: was.id,
        job,
        fromTarget: was.target,
        toTarget: target,
        ...(profile !== 'all' ? { profile } : {}),
        ...(was.note ? { noteReplaced: was.note } : {}),
      },
      fingerprint: approvalFingerprint({
        kind: 'save',
        target: `job_default:replace:${was.id}`,
        args: { type: 'job_default', job, target, profile },
      }),
      approvalId,
      waitMs: approvalWaitDurationMs,
      waitForApproval,
      signal,
      callToolName: 'loop__write',
      access,
      record,
    });
    if (blocked) return blocked;
  }
  let list;
  try {
    list = await store.upsertJobDefault({
      job,
      target,
      ...(targetId ? { targetId, targetType } : {}),
      ...(profile !== 'all' ? { profile } : {}),
    });
  } catch (err) {
    return textResult(err?.message || 'Could not save the job default.', true);
  }
  const saved = list.find(sameJob) || { job, target };
  ownSaves?.saved?.(caller, 'job_default', saved, { created: !was, previous: was });
  changed('job_default/save', saved);
  return textResult({
    saved: true,
    default: saved,
    ...(was && was.target !== saved.target ? { replaced: was.target } : {}),
    note: 'Each agent reads the job defaults when it starts.',
  });
}
