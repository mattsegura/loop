// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// "Your data" in Settings: the profiles, the skills and the notes of a Loop go into the file that its owner
// downloads (GET /api/export), and come back from it (POST /api/restore). A secret never goes along: a text says
// [secret] in its place. What is in Loop now stays as it is: the file only adds what is not there.

import { isUtf8 } from 'node:buffer';
import { isPlainObject, isRawInternalError } from './http/transport.mjs';
import { vaultCover } from './mcp/handlers/shared.mjs';
import { containsSecretValue, secretsIn } from './memory.mjs';
import { memoryConnectionOfScope } from './memory-provider.mjs';
import { hasSecretInBytes, secretInSkill, textsOfBytes } from './skill-secrets.mjs';

const SKILLS_BYTES = 16 * 1024 * 1024; // of all the skills in one file
/** Of a whole file that comes back. */
export const DATA_BYTES = 32 * 1024 * 1024;

const PROFILE = ['id', 'name', 'description', 'instructions', 'repositoryUrl', 'repositoryUrls', 'sharePreferences', 'icon', 'color'];
const NOTE = ['id', 'key', 'title', 'content', 'profile', 'alsoIn', 'kind', 'tags', 'pinned', 'pinnedBy', 'source', 'writtenBy', 'writerId', 'createdAt', 'updatedAt', 'validFrom', 'validUntil', 'archived', 'unshared'];
const only = (thing, fields) => Object.fromEntries(fields.filter((field) => thing[field] !== undefined).map((field) => [field, thing[field]]));

/** A text without its secrets; null when one of them would stay. */
async function cleanerOf(vault) {
  const cover = await vaultCover(vault);
  return (text) => {
    let clean = cover ? cover(text) : text;
    for (const { value } of secretsIn(clean)) clean = clean.replaceAll(value, '[secret]');
    return containsSecretValue(clean) ? null : clean;
  };
}
const cleanFields = (thing, clean) => Object.fromEntries(Object.entries(thing).map(([field, value]) => [
  field,
  typeof value === 'string'
    ? clean(value) ?? '[secret]'
    : Array.isArray(value)
      ? value.map((item) => (typeof item === 'string' ? clean(item) ?? '[secret]' : item))
      : value,
]));

/** → { profiles, skills, notes, leftOut: the names of the skills that the file does not have } */
export async function packData({ store, skillStore, memoryStore, vault }) {
  const clean = await cleanerOf(vault);
  const skills = [];
  const leftOut = [];
  let bytes = 0;
  for (const skill of await skillStore.list()) {
    if (skill.namespace === 'system') continue; // Loop's own
    const packed = await skillStore.packed(skill.id);
    const files = packed?.files.map(({ path, data }) => {
      const buffer = Buffer.from(data, 'base64');
      if (isUtf8(buffer) && !buffer.includes(0)) return { path, text: clean(buffer.toString('utf8')) };
      // Bytes that are no text go as they are, so Loop cannot take a secret out of them: with one in them, the skill
      // stays out of the file. (One NUL byte in a text with a key makes it such a file.)
      return textsOfBytes(buffer).some((text) => clean(text) !== text) ? { path, text: null } : { path, data };
    });
    const size = files?.reduce((sum, { text, data }) => sum + (text ?? data ?? '').length, 0);
    if (!files || files.some((file) => file.text === null) || bytes + size > SKILLS_BYTES) {
      leftOut.push(clean(skill.name || skill.id) ?? '[secret]');
      continue;
    }
    bytes += size;
    skills.push({ ...only(skill, ['id', 'profiles', 'pinned', 'needs']), files });
  }
  return {
    profiles: (await store.listProfileRecords()).map((profile) => cleanFields(only(profile, PROFILE), clean)),
    skills,
    notes: (await memoryStore.list({ includeArchived: true })).map((note) => cleanFields(only(note, NOTE), clean)),
    ...(leftOut.length ? { leftOut } : {}),
  };
}

const listOf = (file, part) => (Array.isArray(file[part]) ? file[part].filter(isPlainObject).slice(0, 2000) : []);
/** Whether a file has something for unpackData. */
export const hasData = (file) => ['profiles', 'skills', 'notes'].some((part) => listOf(file, part).length > 0);

/** → { profiles, skills, notes: how many came back, there: how many were here already, skipped: [{ name, reason }] } */
export async function unpackData(file, { store, skillStore, memoryStore, onSkill = async () => {} }) {
  const done = { profiles: 0, skills: 0, notes: 0, there: 0, skipped: [] };
  const take = async (part, isHere, bring) => {
    for (const thing of listOf(file, part)) {
      if (isHere(thing)) { done.there += 1; continue; }
      try {
        await bring(thing);
        done[part] += 1;
      } catch (err) {
        if (isRawInternalError(err)) throw err;
        const label = String(thing.name || thing.title || thing.id || part);
        done.skipped.push({ name: containsSecretValue(label) ? '[secret]' : label.slice(0, 80), reason: err?.message || 'Loop could not add it.' });
      }
    }
  };

  const profiles = new Set((await store.listProfileRecords()).map((profile) => profile.id));
  await take('profiles', ({ id }) => profiles.has(id), async ({ instructions, ...profile }) => {
    if (containsSecretValue(only({ instructions, ...profile }, PROFILE))) throw new Error('There is a secret in it.');
    const { id } = await store.createProfile(only(profile, PROFILE));
    profiles.add(id);
    if (instructions) await store.updateProfile(id, { instructions });
  });

  const skills = new Set((await skillStore.list()).map((skill) => skill.id));
  await take('skills', ({ id }) => skills.has(id), async ({ id, files, profiles: places, pinned, needs }) => {
    // The bytes that Loop will keep, and then the look for a key: a file can come as `data` (base64) with no `text`.
    const all = (Array.isArray(files) ? files.filter(isPlainObject) : []).map(({ path, text, data }) => (
      { path, buffer: typeof text === 'string' ? Buffer.from(text, 'utf8') : Buffer.from(String(data ?? ''), 'base64') }));
    if (hasSecretInBytes(all.map((one) => one.buffer))) throw secretInSkill();
    await onSkill(await skillStore.saveSkillFiles(String(id || ''), all, {
      profiles: Array.isArray(places) ? places : ['all'],
      pinned: pinned === true,
      needs,
      addedBy: { kind: 'owner', name: 'Owner' },
    }));
    skills.add(id);
  });

  const notes = await memoryStore.list({ includeArchived: true });
  const ids = new Set(notes.map((note) => note.id));
  const texts = new Set(notes.map((note) => note.content));
  const back = new Set();
  await take('notes', ({ id, content }) => ids.has(id) || texts.has(content), async (note) => {
    if (containsSecretValue(note)) throw new Error('There is a secret in it.');
    const { id, content } = await memoryStore.putBack(only(note, NOTE));
    ids.add(id);
    texts.add(content);
    back.add(id);
  });
  // When the notes are in another app, the ones that came back wait to go there (POST /api/memory/move-waiting).
  const config = await memoryStore.getConfig();
  if (back.size && config.mode === 'external') {
    await memoryStore.setWaiting((note) => (back.has(note.id) && !note.pinned && !note.alsoIn && memoryConnectionOfScope(config, note.profile || 'all')) || undefined);
  }
  return done;
}
