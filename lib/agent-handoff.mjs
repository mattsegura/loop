// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Single-use, short-lived agent onboarding handoff tickets for Loop.
//
// Lets an already-connected agent (like Loop Text) or the owner generate a one-prompt
// setup link + claim code for another agent (Claude Code, Cursor, Codex, etc.).
//
// Security invariants:
// - Raw bearer tokens NEVER appear in URLs, setup pages, or SMS transcripts.
// - Claim codes carry 60 bits of entropy (12 chars from an unambiguous 32-char alphabet),
//   are stored only as SHA-256 hashes, verified in constant time, and burned atomically on first claim.
// - Setup pages (/a/<id>) never reveal the claim code or workspace id.
// - Tickets default to least privilege (canManage: false, memoryAccess: 'read_write') and expire in 10 minutes.
// - A link for one agent that the owner already made (agentId) carries no access of its own: the
//   agent's record decides. It lasts 24 hours, is one per agent, and is kept on disk as a hash.

import { isMemoryAccess, normalizeMemoryAccess } from './memory.mjs';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import path from 'node:path';
import { importJsonFileOnce } from './storage/json-import.mjs';
import { openWorkspaceDb } from './storage/workspace-db.mjs';
import { INSTALLABLE_HARNESSES } from './agent-installer.mjs';
import { normalizeProfileTag } from './profiles.mjs';
import { HOST_KINDS } from '../public/host-setup.js';
import { limitOf } from './limits.mjs';

export const AGENT_HANDOFF_TTL_MS = 10 * 60 * 1000; // 10 minutes
export const AGENT_LINK_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const ID_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';
const MAX_ACTIVE_TICKETS = 200;
const MAX_LINKS = 20_000;
const MAX_CLAIMS_PER_IP = 30;
const LINK_PRUNE_INTERVAL_MS = 60 * 1000;

const APPROVAL_STRICTNESS = Object.freeze({ allow: 0, ask: 1, guard: 2 });

/**
 * The approval mode, Access Set and connections that a link gives the new Agent. The link of an Agent gives at
 * most what that Agent has, like its Trust level (lib/trust.mjs): no fewer approvals, no other Access Set, and no
 * connection that it cannot use. When the link gives no value, the new Agent gets the value of the Agent that asks,
 * if that value limits it. The Owner (no Agent) can give any value. `access` is the access of the caller
 * (lib/mcp/access-control.mjs: resolveAccess). Gives { approvalMode, accessSet, allowedConnections } (null: no
 * limit), or { error } for a link that would give more.
 */
export function linkRightsFor(access, data = {}) {
  let approvalMode = Object.hasOwn(APPROVAL_STRICTNESS, data?.approvalMode) ? data.approvalMode : null;
  let accessSet = typeof data?.accessSet === 'string' && data.accessSet.trim()
    ? data.accessSet.trim().toLowerCase().slice(0, 64)
    : null;
  let allowedConnections = Array.isArray(data?.allowedConnections)
    ? [...new Set(data.allowedConnections.filter((id) => typeof id === 'string' && id.trim()).map((id) => id.trim().slice(0, 80)))].slice(0, 200)
    : null;
  if (!access?.agent) return { approvalMode, accessSet, allowedConnections };

  const ownMode = Object.hasOwn(APPROVAL_STRICTNESS, access.approvalMode) ? access.approvalMode : 'allow';
  if (approvalMode && APPROVAL_STRICTNESS[approvalMode] < APPROVAL_STRICTNESS[ownMode]) {
    return { error: `An agent cannot give a new agent fewer approvals than it has. Your approval mode is "${ownMode}": ask for "${ownMode}" or stricter, or leave approvalMode out.` };
  }
  if (!approvalMode && ownMode !== 'allow') approvalMode = ownMode;

  const ownSet = access.accessSetRecord && access.accessSetRecord.kind !== 'all' ? access.accessSetRecord.id : null;
  if (ownSet) {
    if (accessSet && accessSet !== ownSet) {
      return { error: `An agent cannot give a new agent another Access Set. Yours is "${ownSet}": ask for it, or leave accessSet out.` };
    }
    accessSet = ownSet;
  }

  const ownConnections = access.allowedConnections instanceof Set ? access.allowedConnections : null;
  if (ownConnections) {
    const outside = (allowedConnections || []).filter((id) => !ownConnections.has(id));
    if (outside.length) {
      return { error: `An agent cannot give a new agent a connection that it cannot use: ${outside.slice(0, 5).join(', ')}${outside.length > 5 ? ', ...' : ''}.` };
    }
    if (!allowedConnections) allowedConnections = [...ownConnections].slice(0, 200);
  }
  return { approvalMode, accessSet, allowedConnections };
}

// Links of agents that the owner made live in hub.db (arch-v2 step 1.8), next to the token routes.
// Only the hash of a claim code is stored. A claim is on disk before the agent gets its token, so a
// stop of Loop can never make a used code valid again.
const LINKS_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS agent_links (
  id TEXT PRIMARY KEY,
  workspace_id TEXT,
  agent_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  claimed_at INTEGER,
  claim_code_hash TEXT,
  record TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS agent_links_expires ON agent_links(expires_at);
`;

const migratedLinkDbs = new WeakSet();

function ensureLinksSchema(db) {
  if (migratedLinkDbs.has(db)) return;
  db.exec(LINKS_SCHEMA_SQL);
  const cols = new Set(db.prepare('PRAGMA table_info(agent_links)').all().map((c) => c.name));
  let needsBackfill = false;
  if (!cols.has('claimed_at')) {
    try {
      db.exec('ALTER TABLE agent_links ADD COLUMN claimed_at INTEGER');
    } catch {
      // Another replica added the column concurrently.
    }
    needsBackfill = true;
  }
  if (!cols.has('claim_code_hash')) {
    try {
      db.exec('ALTER TABLE agent_links ADD COLUMN claim_code_hash TEXT');
    } catch {
      // Another replica added the column concurrently.
    }
    needsBackfill = true;
  }
  db.exec('CREATE INDEX IF NOT EXISTS agent_links_claim_hash ON agent_links(claim_code_hash)');
  if (needsBackfill) {
    const rows = db.prepare('SELECT id, claimed_at, claim_code_hash, record FROM agent_links').all();
    const update = db.prepare('UPDATE agent_links SET claimed_at = ?, claim_code_hash = ? WHERE id = ?');
    for (const row of rows) {
      try {
        const rec = JSON.parse(row.record);
        const claimedAt = row.claimed_at ?? (rec?.claimedAt ? Number(rec.claimedAt) || 1 : null);
        const claimCodeHash = row.claim_code_hash || (typeof rec?.claimCodeHash === 'string' ? rec.claimCodeHash : null);
        if (claimedAt !== row.claimed_at || claimCodeHash !== row.claim_code_hash) {
          update.run(claimedAt, claimCodeHash, row.id);
        }
      } catch {
        // Ignore malformed legacy row.
      }
    }
  }
  migratedLinkDbs.add(db);
}

function storableLink(rec, now) {
  return Boolean(
    rec && typeof rec.id === 'string' && rec.id && rec.agentId &&
    /^[0-9a-f]{64}$/.test(rec.claimCodeHash || '') && Number(rec.expiresAt) > now,
  );
}

function writeLink(db, rec, { orIgnore = false } = {}) {
  const claimedAt = rec.claimedAt ? Number(rec.claimedAt) : null;
  db.prepare(`
    INSERT ${orIgnore ? 'OR IGNORE' : 'OR REPLACE'} INTO agent_links
      (id, workspace_id, agent_id, expires_at, claimed_at, claim_code_hash, record)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(
    rec.id,
    rec.workspaceId || null,
    String(rec.agentId),
    Number(rec.expiresAt),
    claimedAt,
    rec.claimCodeHash || null,
    JSON.stringify(rec),
  );
}
const RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000;
const MAX_RATE_LIMIT_IPS = 10_000;
const ALLOWED_KINDS = new Set([...INSTALLABLE_HARNESSES, 'other']);

const KIND_ALIASES = new Map([
  ['claude duet', 'claude-duet'],
  ['claude-duet', 'claude-duet'],
  ['meta muse', 'meta-muse'],
  ['meta-muse', 'meta-muse'],
  ['grok bot', 'grok-bot'],
  ['grok-bot', 'grok-bot'],
  ['openmausbot', 'openmausbot'],
  ['openbot', 'openbot'],
  ['openclaw', 'openclaw'],
  ['open claw', 'openclaw'],
  ['orca', 'orca'],
  ['claude', 'claude-code'],
  ['claude code', 'claude-code'],
  ['claude-code', 'claude-code'],
  ['claudecode', 'claude-code'],
  ['cursor', 'cursor'],
  ['codex', 'codex'],
  ['openai codex', 'codex'],
  ['gemini', 'gemini'],
  ['gemini cli', 'gemini'],
  ['gemini-cli', 'gemini'],
  ['antigravity', 'antigravity'],
  ['agy', 'antigravity'],
  ['pi', 'pi'],
  ['opencode', 'opencode'],
  ['muse', 'muse'],
  ['vscode', 'vscode'],
  ['vs code', 'vscode'],
  ['windsurf', 'windsurf'],
  ['zed', 'zed'],
  ['kimi', 'kimi-code'],
  ['hermes', 'hermes'],
]);

function handoffError(message, status = 400, code = 'AGENT_HANDOFF_ERROR') {
  return Object.assign(new Error(message), { status, code, publicMessage: message });
}

function cleanText(raw, fallback = 'Agent', max = 80) {
  const clean = String(raw ?? '')
    .replace(/[\u0000-\u001f\u007f<>]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);
  return clean || fallback;
}

function randomFromAlphabet(alphabet, len) {
  const bytes = randomBytes(len);
  let out = '';
  for (let i = 0; i < len; i += 1) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

function generateTicketId() {
  return randomFromAlphabet(ID_ALPHABET, 14);
}

function generateClaimCode() {
  const raw = randomFromAlphabet(CODE_ALPHABET, 12);
  return `LPAG-${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`;
}

export function normalizeClaimCode(raw) {
  const cleaned = String(raw || '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '');
  const stripped = cleaned.startsWith('LPAG') && cleaned.length === 16 ? cleaned.slice(4) : cleaned;
  if (stripped.length !== 12) return null;
  for (const ch of stripped) {
    if (!CODE_ALPHABET.includes(ch)) return null;
  }
  return `LPAG-${stripped.slice(0, 4)}-${stripped.slice(4, 8)}-${stripped.slice(8, 12)}`;
}

export function normalizeAgentKind(rawKind, fallbackName = '') {
  const k = String(rawKind || '').trim().toLowerCase();
  if (k && KIND_ALIASES.has(k)) return KIND_ALIASES.get(k);
  if (k && ALLOWED_KINDS.has(k)) return k;
  const n = String(fallbackName || '').trim().toLowerCase();
  if (n && KIND_ALIASES.has(n)) return KIND_ALIASES.get(n);
  for (const [alias, id] of KIND_ALIASES) {
    if (n.includes(alias)) return id;
  }
  return 'other';
}

function hashCode(code) {
  return createHash('sha256').update(String(code), 'utf8').digest('hex');
}

export function formatAgentHandoff(ticket, claimCode, origin) {
  const cleanOrigin = String(origin || '').replace(/\/+$/, '');
  const setupUrl = `${cleanOrigin}/a/${ticket.id}`;
  const claimUrl = `${cleanOrigin}/api/agent-handoff/claim`;
  const agentFlag = ticket.agentKind && ticket.agentKind !== 'other' ? ` --agents ${ticket.agentKind}` : '';
  const cliCommand = ticket.agentKind === 'other' || INSTALLABLE_HARNESSES.includes(ticket.agentKind)
    ? `curl -fsSL ${cleanOrigin}/connect.mjs | node - --claim ${claimCode}${agentFlag}` : null;
  const inviteUrl = HOST_KINDS.includes(ticket.agentKind) ? `${setupUrl}#${claimCode}` : null;
  const onePrompt = inviteUrl ? null :
    `Connect to my Loop workspace: fetch ${setupUrl} in full and follow it with claim code ${claimCode}` +
    (cliCommand ? ` (or run \`${cliCommand}\`).` : '.');
  return {
    id: ticket.id,
    name: ticket.name,
    agentKind: ticket.agentKind,
    profile: ticket.profile,
    canManage: ticket.canManage,
    memoryAccess: ticket.memoryAccess,
    expiresAt: new Date(ticket.expiresAt).toISOString(),
    expiresInSeconds: Math.max(0, Math.round((ticket.expiresAt - Date.now()) / 1000)),
    setupUrl,
    claimUrl,
    claimCode,
    ...(inviteUrl ? { inviteUrl } : {}),
    cliCommand,
    onePrompt,
  };
}

export class AgentHandoffStore {
  // `file`: agent-links.json of an older Loop. Its folder holds hub.db, where the links live now.
  constructor({ ttlMs = AGENT_HANDOFF_TTL_MS, linkTtlMs = AGENT_LINK_TTL_MS, file = null } = {}) {
    this.ttlMs = Number.isFinite(ttlMs) && ttlMs > 0 ? ttlMs : AGENT_HANDOFF_TTL_MS;
    this.linkTtlMs = Number.isFinite(linkTtlMs) && linkTtlMs > 0 ? linkTtlMs : AGENT_LINK_TTL_MS;
    this.byId = new Map();
    this.byHash = new Map();
    this._claimHits = new Map();
    this.file = file;
    this.dbFile = file ? path.join(path.dirname(path.resolve(file)), 'hub.db') : null;
    this._nextStorePruneAt = 0;
    if (file) this._loadLinks();
  }

  _db() {
    const db = openWorkspaceDb(this.dbFile, { initSql: LINKS_SCHEMA_SQL });
    ensureLinksSchema(db);
    return db;
  }

  // Links live 24 hours, so a restart must not end them. Only their hash is on disk.
  _loadLinks(now = Date.now()) {
    try {
      this._db();
    } catch {
      return;
    }
    try {
      importJsonFileOnce({
        dbFile: this.dbFile,
        file: this.file,
        initSql: LINKS_SCHEMA_SQL,
        validate: (d) => Boolean(d && typeof d === 'object' && Array.isArray(d.links)),
        apply: (db, data) => {
          ensureLinksSchema(db);
          for (const rec of data.links) {
            if (storableLink(rec, now)) writeLink(db, rec, { orIgnore: true });
          }
        },
      });
    } catch {
      // Loop starts with the links that the database holds; the next start tries the import again.
    }
    let rows;
    try {
      rows = this._db().prepare('SELECT claimed_at, record FROM agent_links WHERE expires_at > ?').all(now);
    } catch {
      return;
    }
    for (const row of rows) {
      let rec;
      try {
        rec = JSON.parse(row.record);
      } catch {
        continue;
      }
      if (!storableLink(rec, now)) continue;
      if (row.claimed_at && !rec.claimedAt) rec.claimedAt = Number(row.claimed_at) || now;
      this.byId.set(rec.id, rec);
      if (!rec.claimedAt) this.byHash.set(rec.claimCodeHash, rec);
    }
  }

  _loadLinkFromDb({ id = '', claimCodeHash = '' } = {}, now = Date.now()) {
    if (!this.dbFile) return null;
    try {
      const db = this._db();
      let row = null;
      if (id) {
        row = db.prepare('SELECT claimed_at, record FROM agent_links WHERE id = ?').get(id);
      } else if (claimCodeHash) {
        row = db.prepare('SELECT claimed_at, record FROM agent_links WHERE claim_code_hash = ?').get(claimCodeHash);
      }
      if (!row) return null;
      let rec;
      try {
        rec = JSON.parse(row.record);
      } catch {
        return null;
      }
      if (!rec || typeof rec !== 'object' || typeof rec.id !== 'string' || !rec.id || !rec.agentId) return null;
      if (!/^[0-9a-f]{64}$/.test(rec.claimCodeHash || '')) return null;
      if (row.claimed_at && !rec.claimedAt) rec.claimedAt = Number(row.claimed_at) || now;
      if (Number(rec.expiresAt) > now) {
        this.byId.set(rec.id, rec);
        if (rec.claimedAt) this.byHash.delete(rec.claimCodeHash);
        else this.byHash.set(rec.claimCodeHash, rec);
      }
      return rec;
    } catch {
      return null;
    }
  }

  /**
   * Writes one link of an agent now. When `atomicClaim` is true, executes an atomic SQLite
   * conditional UPDATE and returns true iff this caller won the claim (changes === 1).
   * Throws when the database write fails.
   */
  _saveLink(rec, { atomicClaim = false, now = Date.now() } = {}) {
    if (!this.dbFile || !rec.agentId) return true;
    const db = this._db();
    if (atomicClaim) {
      const result = db.prepare(`
        UPDATE agent_links
        SET claimed_at = ?, record = ?
        WHERE id = ? AND (claimed_at IS NULL OR claimed_at = '') AND expires_at > ?
      `).run(Number(rec.claimedAt) || now, JSON.stringify(rec), rec.id, now);
      return Number(result?.changes || 0) === 1;
    }
    writeLink(db, rec);
    return true;
  }

  _forgetLinks(ids) {
    if (!this.dbFile || ids.length === 0) return;
    try {
      const remove = this._db().prepare('DELETE FROM agent_links WHERE id = ?');
      for (const id of ids) remove.run(id);
    } catch {
      // An ended link that stays on disk is not loaded again once it expires.
    }
  }

  /** Each change is written at once; nothing waits. */
  async flush() {}

  _prune(now = Date.now()) {
    for (const [id, rec] of this.byId) {
      if (rec.expiresAt <= now) {
        this.byId.delete(id);
        this.byHash.delete(rec.claimCodeHash);
      }
    }
    if (this.dbFile && now >= this._nextStorePruneAt) {
      this._nextStorePruneAt = now + LINK_PRUNE_INTERVAL_MS;
      try {
        this._db().prepare('DELETE FROM agent_links WHERE expires_at <= ?').run(now);
      } catch {
        // The next prune tries again.
      }
    }
  }

  _consumeIpRateLimit(clientIp, now = Date.now()) {
    if (typeof clientIp !== 'string' || !clientIp.trim()) return true;
    const ip = clientIp.trim();
    const cutoff = now - RATE_LIMIT_WINDOW_MS;
    const prev = this._claimHits.get(ip);
    const hits = prev ? prev.filter((ts) => ts > cutoff) : [];
    if (hits.length >= MAX_CLAIMS_PER_IP) {
      this._claimHits.set(ip, hits);
      return false;
    }
    if (!this._claimHits.has(ip) && this._claimHits.size >= MAX_RATE_LIMIT_IPS) {
      const oldest = this._claimHits.keys().next().value;
      if (oldest !== undefined) this._claimHits.delete(oldest);
    }
    hits.push(now);
    this._claimHits.set(ip, hits);
    return true;
  }

  create({
    workspaceId = null,
    name = 'Agent',
    agentKind = '',
    profile = 'all',
    canManage = false,
    memoryAccess = 'read_write',
    accountChoice = null,
    accessSet = null,
    approvalMode = null,
    allowedConnections = null,
    createdBy = 'Owner',
    agentId = null,
    from = '',
    origin = 'https://useloop.sh',
    now = Date.now(),
  } = {}) {
    this._prune(now);
    const unclaimedLinks = [...this.byId.values()].filter((rec) => rec.agentId && !rec.claimedAt);
    if (agentId) {
      this.revokeLink(workspaceId, agentId);
      const own = unclaimedLinks.filter((rec) => rec.workspaceId === (workspaceId ? String(workspaceId) : null) && rec.agentId !== agentId);
      if (own.length >= limitOf('openAgentLinksPerWorkspace') || unclaimedLinks.length >= MAX_LINKS) {
        throw handoffError('Too many open agent links. Wait until some of them end.', 429, 'TOO_MANY_HANDOFFS');
      }
    } else {
      const unclaimedTickets = [...this.byId.values()].filter((rec) => !rec.agentId && !rec.claimedAt);
      if (unclaimedTickets.length >= MAX_ACTIVE_TICKETS) {
        throw handoffError('Too many pending agent connect codes. Wait a few minutes and try again.', 429, 'TOO_MANY_HANDOFFS');
      }
    }

    const cleanName = cleanText(name, 'Agent', 80);
    const resolvedKind = normalizeAgentKind(agentKind, cleanName);
    const cleanProfile = normalizeProfileTag(profile) || 'all';
    const cleanMemory = isMemoryAccess(memoryAccess) ? normalizeMemoryAccess(memoryAccess) : 'read_write';

    let id = generateTicketId();
    while (this.byId.has(id)) id = generateTicketId();
    const claimCode = generateClaimCode();
    const claimCodeHash = hashCode(claimCode);

    const cleanAccountChoice = accountChoice && typeof accountChoice === 'object' && !Array.isArray(accountChoice)
      ? Object.fromEntries(
          Object.entries(accountChoice)
            .filter(([k, v]) => typeof k === 'string' && k.trim() && typeof v === 'string' && v.trim())
            .slice(0, 100)
            .map(([k, v]) => [k.trim().slice(0, 200), v.trim().slice(0, 80)]),
        )
      : null;
    const cleanAccessSet = typeof accessSet === 'string' && accessSet.trim()
      ? accessSet.trim().toLowerCase().slice(0, 64)
      : null;
    const cleanApprovalMode = approvalMode === 'ask' || approvalMode === 'allow' || approvalMode === 'guard'
      ? approvalMode
      : null;
    const cleanAllowedConns = Array.isArray(allowedConnections)
      ? [...new Set(allowedConnections.filter((id) => typeof id === 'string' && id.trim()).map((id) => id.trim().slice(0, 80)))].slice(0, 200)
      : null;

    const ticket = {
      id,
      claimCodeHash,
      workspaceId: workspaceId ? String(workspaceId) : null,
      name: cleanName,
      agentKind: resolvedKind,
      profile: cleanProfile,
      canManage: canManage === true,
      memoryAccess: cleanMemory,
      ...(cleanAccountChoice && Object.keys(cleanAccountChoice).length ? { accountChoice: cleanAccountChoice } : {}),
      ...(cleanAccessSet ? { accessSet: cleanAccessSet } : {}),
      ...(cleanApprovalMode ? { approvalMode: cleanApprovalMode } : {}),
      ...(cleanAllowedConns ? { allowedConnections: cleanAllowedConns } : {}),
      createdBy: cleanText(createdBy, 'Owner', 80),
      createdAt: now,
      expiresAt: now + (agentId ? this.linkTtlMs : this.ttlMs),
      claimedAt: null,
      claimedAgentId: null,
      ...(agentId ? { agentId: String(agentId), from: cleanText(from, '', 60) } : {}),
    };

    if (agentId) this._saveLink(ticket);
    this.byId.set(id, ticket);
    this.byHash.set(claimCodeHash, ticket);
    return formatAgentHandoff(ticket, claimCode, origin);
  }

  /** Ends the open link of one agent. True when there was one. */
  revokeLink(workspaceId, agentId) {
    const ws = workspaceId ? String(workspaceId) : null;
    const endedIds = [];
    for (const [id, rec] of this.byId) {
      if (rec.agentId !== agentId || rec.workspaceId !== ws) continue;
      this.byId.delete(id);
      this.byHash.delete(rec.claimCodeHash);
      endedIds.push(id);
    }
    this._forgetLinks(endedIds);
    let deletedInDb = 0;
    if (this.dbFile) {
      try {
        deletedInDb = Number(
          this._db()
            .prepare('DELETE FROM agent_links WHERE workspace_id IS ? AND agent_id = ?')
            .run(ws, String(agentId)).changes || 0,
        );
      } catch {
        // Best-effort cross-replica cleanup.
      }
    }
    return endedIds.length > 0 || deletedInDb > 0;
  }

  /** The link that this id and code belong to, without using it up. Wrong codes count against the address. */
  peekLink({ id = '', claimCode = '', clientIp = '', now = Date.now() } = {}) {
    this._prune(now);
    const cleanId = String(id || '').trim().toLowerCase();
    let rec = this.byId.get(cleanId) || null;
    if (this.dbFile && (!rec || rec.agentId)) {
      const fresh = this._loadLinkFromDb({ id: cleanId }, now);
      if (fresh) {
        rec = fresh;
      } else if (rec?.agentId) {
        this.byId.delete(rec.id);
        this.byHash.delete(rec.claimCodeHash);
        rec = null;
      }
    }
    if (rec && rec.expiresAt <= now) {
      this.byId.delete(rec.id);
      this.byHash.delete(rec.claimCodeHash);
      rec = null;
    }
    const normalized = normalizeClaimCode(claimCode);
    const given = Buffer.from(hashCode(normalized || ''), 'hex');
    const known = rec && (rec.agentId || HOST_KINDS.includes(rec.agentKind)) ? Buffer.from(rec.claimCodeHash, 'hex') : null;
    if (known && normalized && known.length === given.length && timingSafeEqual(known, given)) {
      return {
        id: rec.id,
        workspaceId: rec.workspaceId,
        agentId: rec.agentId || rec.claimedAgentId || null,
        pendingAgent: !rec.agentId && !rec.claimedAgentId ? {
          name: rec.name, kind: rec.agentKind, profile: rec.profile,
          canManage: rec.canManage, memoryAccess: rec.memoryAccess, secrets: [],
          // A link made before the revamp with low trust (store.mjs: normalizeAgent keeps its limits).
          ...(rec.trustLevel === 'low' ? { trustLevel: 'low' } : {}),
        } : null,
        from: rec.from || rec.createdBy || '',
        expiresAt: new Date(rec.expiresAt).toISOString(),
        claimed: Boolean(rec.claimedAt),
        claimedAt: rec.claimedAt,
      };
    }
    if (!this._consumeIpRateLimit(clientIp, now)) {
      throw handoffError('Too many attempts. Wait a few minutes and try again.', 429, 'RATE_LIMITED');
    }
    throw handoffError('This link has ended. Ask for a new one.', 404, 'HANDOFF_NOT_FOUND');
  }

  recordClaimedAgent(id, agentId) {
    const rec = this.byId.get(id);
    if (rec?.claimedAt && !rec.agentId) rec.claimedAgentId = agentId;
  }

  isCliSetupTicket(id, now = Date.now()) {
    this._prune(now);
    const cleanId = String(id || '').trim().toLowerCase();
    if (!/^[a-z0-9]{10,24}$/.test(cleanId)) return false;
    const rec = this.byId.get(cleanId);
    return Boolean(rec && !rec.agentId && !HOST_KINDS.includes(rec.agentKind));
  }

  getPublic(id, now = Date.now()) {
    this._prune(now);
    const cleanId = String(id || '').trim().toLowerCase();
    if (!/^[a-z0-9]{10,24}$/.test(cleanId)) return null;
    let rec = this.byId.get(cleanId) || null;
    if (!rec && this.dbFile) {
      rec = this._loadLinkFromDb({ id: cleanId }, now);
    }
    if (!rec || rec.expiresAt <= now) return null;
    return {
      id: rec.id,
      name: rec.name,
      agentKind: rec.agentKind,
      profile: rec.profile,
      canManage: rec.canManage,
      memoryAccess: rec.memoryAccess,
      expiresAt: new Date(rec.expiresAt).toISOString(),
      expiresInSeconds: Math.max(0, Math.round((rec.expiresAt - now) / 1000)),
      claimed: Boolean(rec.claimedAt),
    };
  }

  renderSetupMarkdown(id, origin, now = Date.now()) {
    const pub = this.getPublic(id, now);
    if (!pub) return null;
    if (pub.claimed) {
      return [
        `# Connect ${pub.name} to Loop`,
        '',
        'This one-time connect link has already been used. Ask the owner for a fresh invite if you still need to connect.',
        '',
      ].join('\n');
    }
    const cleanOrigin = String(origin || '').replace(/\/+$/, '');
    const agentFlag = pub.agentKind && pub.agentKind !== 'other' ? ` --agents ${pub.agentKind}` : '';
    const scopeLine = this.byId.get(pub.id)?.agentId
      ? 'what the owner shared with it'
      : pub.profile === 'all' ? 'full workspace' : `project "${pub.profile}"`;
    return [
      `# Connect ${pub.name} to Loop`,
      '',
      `This is a single-use Loop agent connect link (${scopeLine}, valid for ${pub.expiresInSeconds}s). You also need the claim code (\`LPAG-...\`): the user gave it to you, or it is the part of the link after \`#\`.`,
      '',
      ...(pub.agentKind === 'other' || INSTALLABLE_HARNESSES.includes(pub.agentKind) ? [
      '## Automatic CLI setup (for a local agent)',
      '',
      'Run this command with the user\'s claim code:',
      '```bash',
      `curl -fsSL ${cleanOrigin}/connect.mjs | node - --claim <CLAIM_CODE>${agentFlag}`,
      '```',
      'This exchanges the single-use code for your scoped Loop token and writes your MCP config automatically.',
      '',
      ] : []),
      '## Direct API claim',
      '',
      `1. POST JSON to \`${cleanOrigin}/api/agent-handoff/claim\`:`,
      '```json',
      JSON.stringify({ id: pub.id, claimCode: '<CLAIM_CODE>', agentName: pub.name }, null, 2),
      '```',
      '2. Read `mcp_url` and `access_token` from the JSON response. Never print `access_token` back to the user.',
      '3. Register `mcp_url` as a Streamable HTTP MCP server named `loop` with header `Authorization: Bearer <access_token>`.',
      '4. Verify the connection by calling `loop__search({ type: "connections" })`.',
      '',
      '## Working with Loop',
      '- Use `loop__search`, `loop__inspect`, `loop__run`, `loop__resume`, `loop__handoff`, and (when allowed) `loop__write`.',
      '- Read the Memory index in Loop\'s instructions, and save lasting facts with `loop__write({ type: "memory", data: { content } })`.',
      '',
    ].join('\n');
  }

  claim({ id = '', claimCode = '', agentName = '', clientId = '', clientIp = '', now = Date.now() } = {}) {
    this._prune(now);
    if (!this._consumeIpRateLimit(clientIp, now)) {
      throw handoffError('Too many claim attempts. Wait a few minutes and try again.', 429, 'RATE_LIMITED');
    }
    const normalized = normalizeClaimCode(claimCode);
    if (!normalized) {
      throw handoffError('Invalid or malformed claim code.', 400, 'INVALID_CLAIM_CODE');
    }
    const givenHash = hashCode(normalized);
    const cleanId = String(id || '').trim().toLowerCase();
    let rec = cleanId ? this.byId.get(cleanId) : this.byHash.get(givenHash);
    if (!rec && this.dbFile) {
      rec = this._loadLinkFromDb({ id: cleanId, claimCodeHash: givenHash }, now);
    }
    if (!rec) {
      throw handoffError('This connect code is invalid or expired. Ask the owner for a fresh one.', 404, 'HANDOFF_NOT_FOUND');
    }
    const expectedBuf = Buffer.from(rec.claimCodeHash, 'hex');
    const givenBuf = Buffer.from(givenHash, 'hex');
    if (expectedBuf.length !== givenBuf.length || !timingSafeEqual(expectedBuf, givenBuf)) {
      throw handoffError('This connect code is invalid or expired. Ask the owner for a fresh one.', 404, 'HANDOFF_NOT_FOUND');
    }
    if (rec.expiresAt <= now) {
      this.byId.delete(rec.id);
      this.byHash.delete(rec.claimCodeHash);
      throw handoffError('This connect code has expired. Ask the owner for a fresh one.', 410, 'HANDOFF_EXPIRED');
    }
    if (rec.claimedAt) {
      throw handoffError('This connect code was already used. Ask the owner for a fresh one.', 409, 'HANDOFF_ALREADY_CLAIMED');
    }

    // Burn atomically before returning so concurrent calls (including across replicas) can never
    // mint a second token. The link of an agent is burned atomically in SQLite first: without that
    // conditional UPDATE winning, the claim fails and the code stays open on write error.
    rec.claimedAt = now;
    this.byHash.delete(rec.claimCodeHash);
    if (rec.agentId) {
      let claimedInDb;
      try {
        claimedInDb = this._saveLink(rec, { atomicClaim: true, now });
      } catch {
        rec.claimedAt = null;
        this.byHash.set(rec.claimCodeHash, rec);
        throw handoffError('Loop could not record this claim. Try again.', 503, 'HANDOFF_UNAVAILABLE');
      }
      if (claimedInDb === false) {
        const fresh = this._loadLinkFromDb({ id: rec.id }, now);
        if (!fresh) {
          this.byId.delete(rec.id);
          throw handoffError('This connect code is invalid or expired. Ask the owner for a fresh one.', 404, 'HANDOFF_NOT_FOUND');
        }
        if (fresh.expiresAt <= now) {
          this.byId.delete(rec.id);
          this.byHash.delete(rec.claimCodeHash);
          throw handoffError('This connect code has expired. Ask the owner for a fresh one.', 410, 'HANDOFF_EXPIRED');
        }
        throw handoffError('This connect code was already used. Ask the owner for a fresh one.', 409, 'HANDOFF_ALREADY_CLAIMED');
      }
    }

    // An agent that the owner made keeps the name that the owner gave it.
    const finalName = rec.agentId ? rec.name : cleanText(agentName, rec.name, 80);
    const finalKind = clientId ? normalizeAgentKind(clientId, finalName) : rec.agentKind;
    return {
      id: rec.id,
      ...(rec.agentId ? { agentId: rec.agentId } : {}),
      workspaceId: rec.workspaceId,
      name: finalName,
      agentKind: finalKind,
      profile: rec.profile,
      canManage: rec.canManage,
      memoryAccess: rec.memoryAccess,
      ...(rec.trustLevel === 'low' ? { trustLevel: 'low' } : {}),
      ...(rec.accountChoice ? { accountChoice: rec.accountChoice } : {}),
      ...(rec.accessSet ? { accessSet: rec.accessSet } : {}),
      ...(rec.approvalMode ? { approvalMode: rec.approvalMode } : {}),
      ...(rec.allowedConnections ? { allowedConnections: rec.allowedConnections } : {}),
      createdBy: rec.createdBy,
    };
  }
}
