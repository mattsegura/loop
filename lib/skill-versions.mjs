// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The versions of the skills of a workspace: the last 20 of each skill, with who saved it and when. The newest one is
// the skill as it is now. lib/skills.mjs adds one at each save that changes something.

import { randomBytes } from 'node:crypto';
import { hasSecretInBytes } from './skill-secrets.mjs';
import { openUnifiedWorkspaceDb } from './storage/workspace-db.mjs';

const MAX_VERSIONS = 20;
const MAX_BYTES_OF_SKILL = 2 * 1024 * 1024;
const MAX_BYTES = 40 * 1024 * 1024; // of a workspace

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS skill_versions (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  skill TEXT NOT NULL,
  at INTEGER NOT NULL,
  who TEXT NOT NULL,
  hash TEXT NOT NULL,
  whole INTEGER NOT NULL,
  bytes INTEGER NOT NULL,
  files TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS skill_versions_of_skill ON skill_versions (skill, seq);
`;

const shown = (row) => row && { ...row, whole: row.whole === 1, files: JSON.parse(row.files) };

export class SkillVersions {
  constructor(dir) {
    this.dir = dir;
  }

  _db() {
    return openUnifiedWorkspaceDb(this.dir, { initSql: SCHEMA_SQL });
  }

  /** Adds a version, if the skill is not the same as in its newest one. `whole`: `files` are all the files of the skill. */
  add(skill, { at, who, hash, whole, files }) {
    if (this.newest(skill)?.hash === hash) return;
    const text = JSON.stringify(files);
    this._insert({ id: `ver_${randomBytes(12).toString('hex')}`, skill, at, who, hash, whole: whole ? 1 : 0, bytes: Buffer.byteLength(text, 'utf8'), files: text });
    this._forgetOld();
  }

  newest(skill) {
    return this._db().prepare('SELECT id, at, hash FROM skill_versions WHERE skill = ? ORDER BY seq DESC LIMIT 1').get(skill);
  }

  /** The id of the newest version of a skill with this hash, or null. */
  withHash(skill, hash) {
    return this._db().prepare('SELECT id FROM skill_versions WHERE skill = ? AND hash = ? ORDER BY seq DESC LIMIT 1').get(skill, hash)?.id || null;
  }

  /** The versions of a skill, newest first: [{ id, at, who, whole, files }]. */
  list(skill) {
    return this._db().prepare('SELECT id, at, who, whole, files FROM skill_versions WHERE skill = ? ORDER BY seq DESC').all(skill).map(shown);
  }

  get(skill, id) {
    return shown(this._db().prepare('SELECT id, at, who, whole, files FROM skill_versions WHERE skill = ? AND id = ?').get(skill, String(id)));
  }

  /** Takes one version of a skill out. */
  remove(skill, id) {
    this._db().prepare('DELETE FROM skill_versions WHERE skill = ? AND id = ?').run(skill, String(id));
  }

  forget(skill) {
    this._db().prepare('DELETE FROM skill_versions WHERE skill = ?').run(skill);
  }

  /** The versions of a skill that is about to be removed, as plain JSON, and back (lib/undo.mjs). */
  packed(skill) {
    return this._db().prepare('SELECT id, skill, at, who, hash, whole, bytes, files FROM skill_versions WHERE skill = ? ORDER BY seq').all(skill);
  }

  putBack(skill, rows) {
    this.forget(skill);
    for (const row of rows) {
      const files = JSON.parse(row.files);
      if (hasSecretInBytes(files.map(({ data }) => Buffer.from(data, 'base64')))) continue;
      this._insert({ ...row, skill });
    }
    this._forgetOld();
  }

  _insert({ id, skill, at, who, hash, whole, bytes, files }) {
    this._db().prepare('INSERT INTO skill_versions (id, skill, at, who, hash, whole, bytes, files) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
      .run(id, skill, at, who, hash, whole, bytes, files);
  }

  // Past the limits, the oldest first. The newest version of a skill stays.
  _forgetOld() {
    this._db().prepare(`
      DELETE FROM skill_versions WHERE seq IN (
        SELECT seq FROM (
          SELECT seq, ROW_NUMBER() OVER mine AS n, SUM(bytes) OVER mine AS of_skill, SUM(bytes) OVER everything AS of_all FROM skill_versions
          WINDOW mine AS (PARTITION BY skill ORDER BY seq DESC), everything AS (ORDER BY seq DESC)
        ) WHERE n > ? OR (n > 1 AND (of_skill > ? OR of_all > ?))
      )`).run(MAX_VERSIONS, MAX_BYTES_OF_SKILL, MAX_BYTES);
  }
}
