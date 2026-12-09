// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The records of a hub store as rows in `hub.db` (docs/arch-v2/PLAN.md, step 2.4): the Shares
// (lib/shares.mjs), the Teams (lib/team.mjs) and the people of each Loop (lib/people.mjs). Before, each of
// them kept one JSON file and wrote the whole file again on each change.
//
// A store keeps working on its state in memory, as before. `load()` reads the rows (in the order they came
// in); `save(state)` writes only the rows that changed and deletes the rows that are gone, in one
// transaction. A failed save changes no row, so the store reads the rows again and goes on from what is on
// disk. Each table has one row per record: its key, its workspace (for an operator who looks at the file),
// and the record as JSON.
import { importJsonFileOnce } from './json-import.mjs';
import { openWorkspaceDb, runDbTransaction } from './workspace-db.mjs';

const TABLE_RE = /^[a-z][a-z0-9_]{0,40}$/;

/** CREATE TABLE statements for these tables (key, workspace_id, record). */
export function hubRowsSchemaSql(names) {
  return names
    .map((name) => {
      if (!TABLE_RE.test(name)) throw new TypeError(`Bad table name: ${name}`);
      return `CREATE TABLE IF NOT EXISTS ${name} (
  key TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL DEFAULT '',
  record TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ${name}_workspace ON ${name}(workspace_id);`;
    })
    .join('\n');
}

export class HubRows {
  /**
   * `tables`: { [name]: (state) => Iterable<[key, workspaceId, record]> }, the rows of each table for a state.
   * `fromRows`: ({ [name]: [{ key, workspaceId, record }] }) => state, the state for the rows.
   */
  constructor({ dbFile, tables, fromRows }) {
    this.dbFile = dbFile;
    this.tables = tables;
    this.names = Object.keys(tables);
    this.fromRows = fromRows;
    this.initSql = hubRowsSchemaSql(this.names);
    this._saved = null; // name -> Map(key -> JSON of the row as it is on disk)
  }

  _db() {
    return openWorkspaceDb(this.dbFile, { initSql: this.initSql });
  }

  _rowsOf(state) {
    const out = new Map();
    for (const name of this.names) {
      const rows = new Map();
      for (const [key, workspaceId, record] of this.tables[name](state)) {
        // Two records with one key would become one row, and the other record would be lost without a word.
        if (rows.has(String(key))) throw new Error(`Two records of ${name} have the same key.`);
        rows.set(String(key), { workspaceId: String(workspaceId || ''), json: JSON.stringify(record) });
      }
      out.set(name, rows);
    }
    return out;
  }

  /**
   * Imports the old JSON file once (`validate` checks its shape, `toState` turns it into a state). Returns
   * false when the file is there but Loop cannot read it: the caller then refuses to work, and the next try
   * reads the file again. A missing file imports nothing.
   *
   * The file replaces all rows of the tables. Rows are there before an import only after a rollback:
   * scripts/hub-export-json.mjs wrote the file for the older release and removed the mark of the import, and
   * the older release then kept the file up to date. A merge would bring back what it removed (a link that
   * the owner ended would work again).
   */
  importOnce({ file, name, validate, toState }) {
    const res = importJsonFileOnce({
      dbFile: this.dbFile,
      file,
      name,
      initSql: this.initSql,
      // A file whose records do not make rows (two records with one key) is a file that Loop cannot read.
      validate: (raw) => {
        if (validate && !validate(raw)) return false;
        try {
          this._rowsOf(toState(raw));
          return true;
        } catch {
          return false;
        }
      },
      apply: (db, data) => {
        const rows = this._rowsOf(toState(data));
        for (const [table, byKey] of rows) {
          db.prepare(`DELETE FROM ${table}`).run();
          const put = db.prepare(`INSERT INTO ${table} (key, workspace_id, record) VALUES (?, ?, ?)`);
          for (const [key, row] of byKey) put.run(key, row.workspaceId, row.json);
        }
      },
    });
    return !res.unreadable;
  }

  /** The state of the rows on disk. A row that does not parse throws: the store does not work on a part. */
  load() {
    const db = this._db();
    const rows = {};
    const saved = new Map();
    for (const name of this.names) {
      const list = db.prepare(`SELECT key, workspace_id, record FROM ${name} ORDER BY rowid`).all();
      rows[name] = list.map((r) => {
        let record;
        try {
          record = JSON.parse(r.record);
        } catch {
          // The text of the row stays out of the error: it can hold names and addresses.
          throw new Error(`A row of ${name} in hub.db cannot be read.`);
        }
        return { key: r.key, workspaceId: r.workspace_id, record };
      });
      saved.set(name, new Map(list.map((r) => [r.key, r.record])));
    }
    const state = this.fromRows(rows);
    this._saved = saved;
    return state;
  }

  /** Writes the rows of `state` that differ from the rows on disk, in one transaction. Returns the count. */
  save(state) {
    if (!this._saved) throw new Error('HubRows.save before load.');
    const next = this._rowsOf(state);
    let changed = 0;
    runDbTransaction(this.dbFile, (db) => {
      for (const [name, rows] of next) {
        const before = this._saved.get(name) || new Map();
        // An upsert keeps the rowid of a row that is there, so the order of the rows stays the order of the state.
        const put = db.prepare(`INSERT INTO ${name} (key, workspace_id, record) VALUES (?, ?, ?)
          ON CONFLICT(key) DO UPDATE SET workspace_id = excluded.workspace_id, record = excluded.record`);
        const drop = db.prepare(`DELETE FROM ${name} WHERE key = ?`);
        for (const [key, row] of rows) {
          if (before.get(key) === row.json) continue;
          put.run(key, row.workspaceId, row.json);
          changed += 1;
        }
        for (const key of before.keys()) {
          if (rows.has(key)) continue;
          drop.run(key);
          changed += 1;
        }
      }
    }, { initSql: this.initSql });
    this._saved = new Map([...next].map(([name, rows]) => [name, new Map([...rows].map(([key, row]) => [key, row.json]))]));
    return changed;
  }
}
