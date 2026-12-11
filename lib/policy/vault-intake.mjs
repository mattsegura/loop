// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Capture forms of the Vault: a link that lets the signed-in owner type a credential into a new Vault
// item, so that a secret never goes through a chat.
//
// The forms live in the workspace database, not in memory: a link still works after Loop restarts,
// and after the hosted pool drops an idle workspace. A form is open for 24 hours and works once. The
// database keeps only a hash of the form id, so a copy of the database cannot open a form. A form
// holds no secret: the value goes straight into the encrypted Vault.
//
// A form that an Agent asked for keeps the id of that Agent and its purpose (loop__save capture
// without a value), so the form tells the Owner who asks and why. It can also keep the Vault key
// of the new item, so that the Agent knows the name of the item before the Owner types it. One Agent can
// keep only MAX_OPEN_FORMS_PER_AGENT forms open, so it cannot use up the forms of the Workspace.
import { createHash, randomBytes } from 'node:crypto';
import { normalizeAllowedSinkEntry } from './sink.mjs';
import { openUnifiedWorkspaceDb } from '../storage/workspace-db.mjs';

export const INTAKE_TTL_MS = 24 * 60 * 60 * 1000;
export const MAX_OPEN_INTAKE_FORMS = 256;
export const MAX_OPEN_FORMS_PER_AGENT = 10;
export const MAX_CONNECTION_DRAFT_BYTES = 32 * 1024;
// The most Vault keys that one connection setup page asks for (one row each).
export const MAX_SETUP_KEYS = 5;
export const INTAKE_ID_RE = /^[0-9a-f]{48}$/;
// A form key is made by Loop and random, in the capture_ namespace: capture_<32 hex>, or capture_<slug of the label>_<16 hex>
// (lib/policy/vault.mjs: newCaptureKey). Never a key that an owner or agent names (acme_api).
export const CAPTURE_KEY_RE = /^capture_(?:[0-9a-f]{32}|[a-z0-9](?:[a-z0-9_]{0,22}[a-z0-9])?_[0-9a-f]{16})$/;
export const CAPTURE_SLUG_MAX = 24;
// The label of a form, or of an item, that got no name.
export const DEFAULT_VAULT_LABEL = 'Credential';
// The reference of an open form on the Loop page: the hash of its id. It does not open the form.
export const INTAKE_REF_RE = /^[0-9a-f]{64}$/;

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS vault_intake (
  id_hash TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  type TEXT NOT NULL,
  profile TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  taken_at INTEGER,
  agent_id TEXT NOT NULL DEFAULT '',
  purpose TEXT NOT NULL DEFAULT '',
  vault_key TEXT NOT NULL DEFAULT '',
  destination TEXT NOT NULL DEFAULT '',
  connection_draft TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS vault_intake_expires ON vault_intake(expires_at);
`;

// A database from before 2.6c has no agent_id, purpose, vault_key, destination, or connection_draft.
// Two processes can add a column at the same time.
const NEW_COLUMNS = Object.freeze([
  ['agent_id', "TEXT NOT NULL DEFAULT ''"],
  ['purpose', "TEXT NOT NULL DEFAULT ''"],
  ['vault_key', "TEXT NOT NULL DEFAULT ''"],
  ['destination', "TEXT NOT NULL DEFAULT ''"],
  ['connection_draft', "TEXT NOT NULL DEFAULT ''"],
  // The hash of a second id of the same form, for the owner on the Loop page ("Needs you": reopen). The link that
  // the agent gave keeps working.
  ['alt_id_hash', "TEXT NOT NULL DEFAULT ''"],
]);
const columnsReady = new WeakSet();

function addNewColumns(db) {
  const have = new Set(db.prepare('PRAGMA table_info(vault_intake)').all().map((c) => c.name));
  for (const [name, type] of NEW_COLUMNS) {
    if (have.has(name)) continue;
    try {
      db.exec(`ALTER TABLE vault_intake ADD COLUMN ${name} ${type}`);
    } catch (err) {
      if (!/duplicate column/i.test(String(err?.message))) throw err;
    }
  }
  db.exec('CREATE INDEX IF NOT EXISTS vault_intake_alt ON vault_intake(alt_id_hash)');
}

const hashId = (id) => createHash('sha256').update(String(id)).digest('hex');

function tooManyForms(text = 'Too many open capture forms.', code = 'TOO_MANY_FORMS') {
  return Object.assign(new Error(text), { status: 400, code });
}

export class VaultIntake {
  constructor(dir) {
    this.dir = dir;
  }

  _db() {
    const db = openUnifiedWorkspaceDb(this.dir, { initSql: SCHEMA_SQL });
    if (!columnsReady.has(db)) {
      addNewColumns(db);
      columnsReady.add(db);
    }
    return db;
  }

  /**
   * Opens a form and returns its id (48 hex characters). Old forms are removed first. `agentId` and `purpose`
   * tell the Owner which Agent asks for the credential and why; `key` is the Vault key of the new item.
   * Optional `destination` (normalized origin/api sink) and `connectionDraft` let the Owner save, grant,
   * bind, and connect on one screen.
   */
  open(
    { label, type, profile, agentId = '', purpose = '', key = '', destination = '', connectionDraft = null },
    { now = Date.now(), ttlMs = INTAKE_TTL_MS } = {},
  ) {
    if (key && !CAPTURE_KEY_RE.test(key)) throw Object.assign(new Error('Invalid capture key.'), { status: 400 });
    let normalizedDest = '';
    if (destination) {
      const norm = normalizeAllowedSinkEntry(String(destination));
      if (!norm || (!norm.startsWith('origin:') && !norm.startsWith('api:'))) {
        throw Object.assign(new Error('Invalid capture destination.'), { status: 400 });
      }
      normalizedDest = norm;
    }
    let draftJson = '';
    if (connectionDraft !== null && connectionDraft !== undefined) {
      if (typeof connectionDraft !== 'object' || Array.isArray(connectionDraft)) {
        throw Object.assign(new Error('Invalid capture connection draft.'), { status: 400 });
      }
      const asks = [connectionDraft.missingKeys, connectionDraft.rebindKeys].filter(Array.isArray);
      if (asks.some((list) => list.length > MAX_SETUP_KEYS)) {
        throw Object.assign(new Error(`A setup form asks for at most ${MAX_SETUP_KEYS} keys.`), { status: 400 });
      }
      draftJson = JSON.stringify(connectionDraft);
      if (Buffer.byteLength(draftJson, 'utf8') > MAX_CONNECTION_DRAFT_BYTES) {
        throw Object.assign(new Error('Capture connection draft is too large.'), { status: 400 });
      }
    }
    const db = this._db();
    db.prepare('DELETE FROM vault_intake WHERE expires_at <= ?').run(now);
    const open = db.prepare('SELECT COUNT(*) AS n FROM vault_intake WHERE taken_at IS NULL').get().n;
    if (open >= MAX_OPEN_INTAKE_FORMS) throw tooManyForms();
    // One open form for each key: two forms that make the same item would race for it.
    if (key && db.prepare('SELECT 1 FROM vault_intake WHERE vault_key = ? AND taken_at IS NULL').get(key)) {
      throw Object.assign(new Error('Capture key is held by an open form.'), { status: 409, code: 'CAPTURE_KEY_HELD' });
    }
    const agent = String(agentId || '');
    if (agent) {
      const mine = db.prepare('SELECT COUNT(*) AS n FROM vault_intake WHERE taken_at IS NULL AND agent_id = ?').get(agent).n;
      if (mine >= MAX_OPEN_FORMS_PER_AGENT) {
        throw tooManyForms(`This agent has ${mine} open forms, the most it can have. Ask the user to fill one in, or wait until they end (24 hours).`, 'TOO_MANY_AGENT_FORMS');
      }
    }
    const id = randomBytes(24).toString('hex');
    db.prepare(`INSERT INTO vault_intake (id_hash, label, type, profile, created_at, expires_at, agent_id, purpose, vault_key, destination, connection_draft)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
      hashId(id),
      String(label),
      String(type),
      String(profile),
      now,
      now + ttlMs,
      agent,
      String(purpose || ''),
      key,
      normalizedDest,
      draftJson,
    );
    return id;
  }

  /** The options of an open form ({ label, type, profile }, plus agentId, purpose, key, destination, connectionDraft when set), or null. */
  get(id, { now = Date.now() } = {}) {
    if (!INTAKE_ID_RE.test(String(id || ''))) return null;
    const row = this._db()
      .prepare('SELECT label, type, profile, agent_id, purpose, vault_key, destination, connection_draft FROM vault_intake WHERE (id_hash = ? OR alt_id_hash = ?) AND taken_at IS NULL AND expires_at > ?')
      .get(hashId(id), hashId(id), now);
    if (!row) return null;
    let parsedDraft = null;
    if (row.connection_draft) {
      try {
        const obj = JSON.parse(row.connection_draft);
        if (obj && typeof obj === 'object' && !Array.isArray(obj)) parsedDraft = obj;
      } catch {
        parsedDraft = null;
      }
    }
    return {
      label: row.label,
      type: row.type,
      profile: row.profile,
      ...(row.agent_id ? { agentId: row.agent_id } : {}),
      ...(row.purpose ? { purpose: row.purpose } : {}),
      ...(row.vault_key ? { key: row.vault_key } : {}),
      ...(row.destination ? { destination: row.destination } : {}),
      ...(parsedDraft ? { connectionDraft: parsedDraft } : {}),
    };
  }

  /**
   * The open form that will make the Vault item `key`, or null: { label, type, expiresAt, agentId? }. An agent that
   * uses {{vault:KEY}} before the user filled in the form learns that the form still waits.
   */
  openForKey(key, { now = Date.now() } = {}) {
    if (!CAPTURE_KEY_RE.test(String(key || ''))) return null;
    const row = this._db()
      .prepare('SELECT label, type, expires_at, agent_id FROM vault_intake WHERE vault_key = ? AND taken_at IS NULL AND expires_at > ? ORDER BY created_at DESC LIMIT 1')
      .get(String(key), now);
    if (!row) return null;
    return {
      label: row.label,
      type: row.type,
      expiresAt: new Date(row.expires_at).toISOString(),
      ...(row.agent_id ? { agentId: row.agent_id } : {}),
    };
  }

  /** Takes an open form for one submit. Only one caller gets it, also across processes. */
  take(id, { now = Date.now() } = {}) {
    const options = this.get(id, { now });
    if (!options) return null;
    const res = this._db()
      .prepare('UPDATE vault_intake SET taken_at = ? WHERE (id_hash = ? OR alt_id_hash = ?) AND taken_at IS NULL AND expires_at > ?')
      .run(now, hashId(id), hashId(id), now);
    return res.changes === 1 ? options : null;
  }

  /** The submit failed before the value was saved: the form is open again. */
  giveBack(id) {
    this._db().prepare('UPDATE vault_intake SET taken_at = NULL WHERE id_hash = ? OR alt_id_hash = ?').run(hashId(id), hashId(id));
  }

  /** The value is saved: the form is removed. */
  finish(id) {
    this._db().prepare('DELETE FROM vault_intake WHERE id_hash = ? OR alt_id_hash = ?').run(hashId(id), hashId(id));
  }

  /**
   * The open forms for the owner's "Needs you" list, newest first. `ref` is the hash of the form id: it names the
   * form on the Loop page and does not open it (reopen gives a new id for that).
   */
  listOpen({ now = Date.now(), limit = 100 } = {}) {
    const rows = this._db()
      .prepare(`SELECT id_hash, label, type, profile, agent_id, purpose, vault_key, destination, connection_draft, created_at, expires_at
        FROM vault_intake WHERE taken_at IS NULL AND expires_at > ? ORDER BY created_at DESC LIMIT ?`)
      .all(now, Math.max(1, Math.min(500, Number(limit) || 100)));
    return rows.map((row) => {
      let mode = null;
      if (row.connection_draft) {
        try {
          const draft = JSON.parse(row.connection_draft);
          mode = draft?.mode === 'rebind' ? 'rebind' : 'setup';
        } catch {
          mode = null;
        }
      }
      return {
        ref: row.id_hash,
        label: row.label,
        type: row.type,
        profile: row.profile,
        agentId: row.agent_id || null,
        purpose: row.purpose || '',
        key: row.vault_key || null,
        destination: row.destination || null,
        setup: mode,
        createdAt: new Date(row.created_at).toISOString(),
        expiresAt: new Date(row.expires_at).toISOString(),
      };
    });
  }

  /** A new id for the open form `ref`, for the owner on the Loop page; the old id keeps working. Null when it is gone. */
  reopen(ref, { now = Date.now() } = {}) {
    if (!INTAKE_REF_RE.test(String(ref || ''))) return null;
    const id = randomBytes(24).toString('hex');
    const res = this._db()
      .prepare('UPDATE vault_intake SET alt_id_hash = ? WHERE id_hash = ? AND taken_at IS NULL AND expires_at > ?')
      .run(hashId(id), String(ref), now);
    return res.changes === 1 ? id : null;
  }

  /** An agent that asked for the same thing two times: the other open forms are removed too. Not the form of an app. */
  dismissSame({ agentId, label, type, destination }) {
    if (!agentId || label === DEFAULT_VAULT_LABEL) return 0; // two forms with no name can be two things
    return this._db()
      .prepare("DELETE FROM vault_intake WHERE agent_id = ? AND label = ? AND type = ? AND destination = ? AND connection_draft = '' AND taken_at IS NULL")
      .run(agentId, String(label), String(type), destination || '').changes;
  }

  /** The owner says no to an open form: it is removed, and its link stops working. */
  dismiss(ref) {
    if (!INTAKE_REF_RE.test(String(ref || ''))) return false;
    return this._db().prepare('DELETE FROM vault_intake WHERE id_hash = ? AND taken_at IS NULL').run(String(ref)).changes === 1;
  }
}
