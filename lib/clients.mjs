// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Tracks which agent apps (Claude Code, Codex, Kimi…) have connected to Loop and
// their sessions. One app = one agent; every MCP `initialize` = one session, the
// way one connection has many tools. Stored in clients.json, never arguments.

import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { HARNESS_REGISTRY, KNOWN_CLIENT_LABELS as MANIFEST_CLIENT_LABELS, labelForClient } from './agents/manifest.mjs';
import { atomicWriteFile } from './json-file-store.mjs';
import { extractMcpSkillsCapability } from './mcp-skills.mjs';
import { defaultDataDir } from './vault.mjs';

export const ACTIVE_WINDOW_MS = 15 * 60 * 1000;
const SESSION_KEEP_MS = 7 * 24 * 60 * 60 * 1000;
const SESSIONS_PER_APP = 50;
const MAX_ACTIVE_SESSIONS_PER_APP = 500;
// Where a command hook's own session (Codex, Gemini CLI) was last seen working. Kept in memory.
const HOOK_HINT_KEEP_MS = 12 * 60 * 60 * 1000;
const MAX_HOOK_HINTS = 500;

function isSessionActive(session, now) {
  if (!session || session.closedAt) return false;
  const ts = Date.parse(session.lastSeenAt);
  return Number.isFinite(ts) && now - ts < ACTIVE_WINDOW_MS;
}

export const CLIENT_LABELS = Object.freeze(
  HARNESS_REGISTRY.flatMap((entry) =>
    (entry.clientPatterns || []).map((pattern) => Object.freeze([pattern, entry.clientLabel || entry.label])),
  ),
);

/** Apps that Loop knows by name. Any other label is text that an app chose for itself. */
export const KNOWN_CLIENT_LABELS = MANIFEST_CLIENT_LABELS;

export function clientLabel(name) {
  return labelForClient(name);
}

function appKey(clientName, agent) {
  if (agent?.id) return `agent:${agent.id}`;
  return `client:${clientLabel(clientName).toLowerCase()}`;
}

export function summarizeClientCapabilities(rawCaps, clientInfo = null) {
  const caps = rawCaps && typeof rawCaps === 'object' && !Array.isArray(rawCaps) ? rawCaps : {};
  const raw = caps.elicitation;
  let elicitation = { form: false, url: false };
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    const hasExplicit = Object.hasOwn(raw, 'form') || Object.hasOwn(raw, 'url');
    elicitation = {
      // MCP 2025-06-18 / 2025-11-25: empty `elicitation: {}` signals form support.
      form: !hasExplicit || Boolean(raw.form && typeof raw.form === 'object' && !Array.isArray(raw.form)),
      url: Boolean(raw.url && typeof raw.url === 'object' && !Array.isArray(raw.url)),
    };
  }
  const loopMeta =
    (caps.experimental && typeof caps.experimental === 'object' && caps.experimental.loop && typeof caps.experimental.loop === 'object'
      ? caps.experimental.loop
      : null) ||
    (caps.loop && typeof caps.loop === 'object' ? caps.loop : null) ||
    {};
  const rawSurface = String(loopMeta.surface || clientInfo?.surface || '').trim().toLowerCase().slice(0, 32);
  const surface = rawSurface || null;
  const isSms = surface === 'sms' || surface === 'imessage';
  return {
    elicitation,
    mcpSkills: extractMcpSkillsCapability(caps),
    surface,
    delegatedApprovals: Boolean(loopMeta.delegatedApprovals || loopMeta.approvalLink || isSms),
    compactInstructions: Boolean(loopMeta.compactInstructions || isSms),
    noVisualTrees: Boolean(loopMeta.noVisualTrees || isSms),
  };
}

export class ClientRegistry {
  constructor(dir = defaultDataDir()) {
    this.dir = dir;
    this.file = path.join(dir, 'clients.json');
    this.apps = null; // key -> app
    this.sessionIndex = new Map(); // sessionId -> app key
    this._loadPromise = null;
    this._queue = Promise.resolve();
    this._saveTimer = null;
    this._listeners = new Set();
    this.hookProjects = new Map(); // `${agentId}\n${hookSessionId}` -> { agentId, project, at }
    this.hookRepos = new Map(); // `${agentId}:${sessionId || '_default'}` -> { agentId, repo, at }
  }

  subscribe(fn) {
    if (typeof fn !== 'function') return () => {};
    this._listeners.add(fn);
    return () => {
      this._listeners.delete(fn);
    };
  }

  _notify() {
    for (const fn of this._listeners) {
      try {
        fn();
      } catch {
        // Ignore SSE listener errors.
      }
    }
  }

  async _load() {
    if (this.apps) return;
    if (!this._loadPromise) {
      this._loadPromise = (async () => {
        let data = {};
        try {
          data = JSON.parse(await readFile(this.file, 'utf8'));
        } catch (err) {
          if (err?.code !== 'ENOENT' && !(err instanceof SyntaxError)) throw err;
        }
        const apps = new Map();
        for (const app of Array.isArray(data?.apps) ? data.apps : []) {
          if (!app?.key) continue;
          app.sessions = Array.isArray(app.sessions) ? app.sessions : [];
          apps.set(app.key, app);
          for (const s of app.sessions) this.sessionIndex.set(s.id, app.key);
        }
        this.apps = apps;
      })().finally(() => {
        this._loadPromise = null;
      });
    }
    await this._loadPromise;
  }

  _scheduleSave() {
    if (this._saveTimer) return;
    this._saveTimer = setTimeout(() => {
      this._saveTimer = null;
      this._queue = this._queue.then(() => this._save()).catch(() => {});
    }, 250);
    this._saveTimer.unref?.();
  }

  async _save() {
    await atomicWriteFile(
      this.file,
      JSON.stringify({ apps: [...this.apps.values()] }, null, 2) + '\n',
      { mode: 0o600, backup: false, fsync: true },
    );
  }

  _prune(app, now) {
    const active = [];
    const inactive = [];
    for (const s of app.sessions) {
      if (isSessionActive(s, now)) {
        active.push(s);
      } else {
        const ts = Date.parse(s.lastSeenAt);
        if (Number.isFinite(ts) && now - ts < SESSION_KEEP_MS) {
          inactive.push(s);
        }
      }
    }

    // Preserve active live sessions (up to generous safety cap) and prune closed/idle
    // sessions first so a burst of sessions never evicts live ones.
    const keptActive = active.slice(-MAX_ACTIVE_SESSIONS_PER_APP);
    const inactiveBudget = Math.max(0, SESSIONS_PER_APP - keptActive.length);
    const keptInactive = inactiveBudget > 0 ? inactive.slice(-inactiveBudget) : [];

    const keptSet = new Set([...keptActive, ...keptInactive]);
    const trimmed = app.sessions.filter((s) => keptSet.has(s));
    for (const s of app.sessions) {
      if (!keptSet.has(s)) this.sessionIndex.delete(s.id);
    }
    app.sessions = trimmed;
  }

  /** Record an MCP `initialize`. Returns the new session id. */
  async startSession({
    clientInfo,
    clientCapabilities = null,
    protocolVersion = null,
    agent = null,
    transport = 'http',
    baseProfile = 'all',
    project = null,
    simulated = false,
    // The session id of the request that this session continues: Loop no longer knew it, or its Profile moved.
    recoveredFrom = null,
    requiresProfileSelection = false,
    // The capabilities of the session that this one continues, as getSession gives them (same client).
    inheritedCapabilities = null,
  } = {}) {
    await this._load();
    const now = Date.now();
    const at = new Date(now).toISOString();
    const clientName = String(clientInfo?.name || '').slice(0, 120);
    const key = appKey(clientName, agent);
    let app = this.apps.get(key);
    if (!app) {
      app = { key, name: agent?.name || clientLabel(clientName), firstSeenAt: at, sessions: [] };
      this.apps.set(key, app);
    }
    if (agent?.name) app.name = agent.name;
    app.agentId = agent?.id || null;
    if (!simulated) {
      app.clientName = clientName || app.clientName || null;
      app.clientVersion = String(clientInfo?.version || '').slice(0, 60) || null;
      app.transport = transport;
      app.lastSeenAt = at;
    }
    const capabilities = !clientCapabilities && inheritedCapabilities && typeof inheritedCapabilities === 'object'
      ? structuredClone(inheritedCapabilities)
      : summarizeClientCapabilities(clientCapabilities, clientInfo);
    const cleanProtocol = typeof protocolVersion === 'string' ? protocolVersion.trim().slice(0, 40) || null : null;
    const id = randomUUID();
    app.sessions.push({
      id,
      baseProfile,
      project: baseProfile === 'all' ? project : null,
      startedAt: at,
      lastSeenAt: at,
      closedAt: null,
      clientName: clientName || null,
      clientVersion: String(clientInfo?.version || '').slice(0, 60) || null,
      transport,
      capabilities,
      protocolVersion: cleanProtocol,
      ...(simulated ? { simulated: true } : {}),
      ...(requiresProfileSelection && { requiresProfileSelection: true }),
      ...(typeof recoveredFrom === 'string' && recoveredFrom ? { recoveredFrom: recoveredFrom.slice(0, 64) } : {}),
    });
    this.sessionIndex.set(id, key);
    this._prune(app, now);
    if (!simulated) {
      this._scheduleSave();
      this._notify();
    }
    return id;
  }

  async getSession(sessionId) {
    if (!sessionId || typeof sessionId !== 'string') return null;
    await this._load();
    const key = this.sessionIndex.get(sessionId);
    const app = key ? this.apps.get(key) : null;
    const session = app?.sessions.find((s) => s.id === sessionId);
    if (!app || !session) return null;
    const effectiveClientName = session.clientName || app.clientName || null;
    return {
      id: session.id,
      appKey: app.key,
      baseProfile: session.baseProfile ?? null,
      ...(session.requiresProfileSelection && { requiresProfileSelection: true }),
      project: session.project ?? null,
      agentId: app.agentId ?? null,
      clientName: effectiveClientName,
      clientVersion: session.clientVersion ?? null,
      transport: session.transport ?? app.transport ?? null,
      capabilities: session.capabilities || { elicitation: { form: false, url: false } },
      protocolVersion: session.protocolVersion ?? null,
      closedAt: session.closedAt ?? null,
    };
  }

  /**
   * The open session that continues `staleId` for this agent (`recoveredFrom` of startSession), or null.
   * A client that keeps the old id in its header, because it does not read the new one from the answer,
   * thus stays in one session: without this, each of its requests started another one. It follows a
   * closed session to the one that continues it, so the id that the client first had still leads there.
   */
  async recoveredSessionFor(staleId, agentId = null) {
    if (!staleId || typeof staleId !== 'string') return null;
    await this._load();
    const mine = [...this.apps.values()]
      .filter((app) => (app.agentId ?? null) === (agentId ?? null))
      .flatMap((app) => app.sessions);
    let from = new Set([staleId]);
    for (let hop = 0; hop < 8 && from.size > 0; hop += 1) {
      const next = mine.filter((s) => s.recoveredFrom && from.has(s.recoveredFrom));
      const open = next.filter((s) => !s.closedAt);
      // The newest one: Loop adds each session at the end of the list.
      if (open.length > 0) return open[open.length - 1].id;
      from = new Set(next.map((s) => s.id));
    }
    return null;
  }

  async setSessionProject(sessionId, agentId, project) {
    await this._load();
    const app = this.apps.get(this.sessionIndex.get(sessionId));
    const session = app?.sessions.find(s => s.id === sessionId);
    if (!session || session.closedAt || (app.agentId ?? null) !== agentId || session.baseProfile !== 'all') {
      throw new Error('Project switching requires an active workspace-wide session.');
    }
    session.project = project;
    delete session.requiresProfileSelection;
    this._scheduleSave();
  }

  // Sessions that had entered a project that no longer exists.
  async leaveProject(project) {
    await this._load();
    const inside = [...this.apps.values()].flatMap((app) => app.sessions).filter((s) => s.project === project);
    for (const session of inside) session.project = null;
    const hinted = [...this.apps.values()].flatMap((app) => app.sessions).filter((s) => s.repoProject === project);
    for (const session of hinted) delete session.repoProject;
    for (const [key, hint] of this.hookProjects) {
      if (hint.project === project) this.hookProjects.delete(key);
    }
    if (inside.length > 0 || hinted.length > 0) this._scheduleSave();
  }

  async ownsSession(sessionId, agentId) {
    await this._load();
    const app = this.apps.get(this.sessionIndex.get(sessionId));
    return !!app && app.agentId === agentId && app.sessions.some(s => s.id === sessionId && !s.closedAt);
  }

  async activeProjectForSession(sessionId) {
    if (!sessionId) return null;
    const session = await this.getSession(sessionId);
    if (!session || session.closedAt) return null;
    return session.project || (session.baseProfile && session.baseProfile !== 'all' ? session.baseProfile : null);
  }

  // The project of one session of this agent: the one it entered, the fixed project of a locked
  // agent, or the one that Loop worked out from the session's git repository.
  _sessionProject(session) {
    if (!session || session.closedAt) return null;
    return (
      session.project ||
      (session.baseProfile && session.baseProfile !== 'all' ? session.baseProfile : null) ||
      session.repoProject ||
      null
    );
  }

  _hookHint(agentId, hookSessionId, now, maxAgeMs) {
    if (!agentId || !hookSessionId) return null;
    const hint = this.hookProjects.get(`${agentId}\n${hookSessionId}`);
    if (!hint) return null;
    if (now - hint.at >= maxAgeMs) {
      if (now - hint.at >= HOOK_HINT_KEEP_MS) this.hookProjects.delete(`${agentId}\n${hookSessionId}`);
      return null;
    }
    return hint.project;
  }

  /**
   * Remembers the project that Loop worked out for a session from its git repository or working
   * folder. `sessionId` is an MCP session of this agent (Claude Code's paired hook), or the
   * session id of the agent's own app (Codex, Gemini CLI: a command hook has no MCP session).
   * A hint never changes what the session may reach; it only says where the session is working.
   */
  async noteResolvedProject(agentId, { sessionId = null, project = null } = {}) {
    if (!sessionId || typeof sessionId !== 'string') return;
    const clean = typeof project === 'string' && project && project !== 'all' ? project : null;
    await this._load();
    const app = this.apps.get(this.sessionIndex.get(sessionId));
    const session = app?.sessions.find((s) => s.id === sessionId);
    if (session) {
      if (session.closedAt || (app.agentId ?? null) !== (agentId ?? null)) return;
      if ((session.repoProject ?? null) !== clean) {
        if (clean) session.repoProject = clean;
        else delete session.repoProject;
        if (!session.simulated) this._scheduleSave();
      }
      return;
    }
    if (!agentId) return;
    const key = `${agentId}\n${sessionId.slice(0, 128)}`;
    if (!clean) {
      this.hookProjects.delete(key);
      return;
    }
    this.hookProjects.delete(key);
    if (this.hookProjects.size >= MAX_HOOK_HINTS) {
      const oldest = this.hookProjects.keys().next().value;
      if (oldest !== undefined) this.hookProjects.delete(oldest);
    }
    this.hookProjects.set(key, { agentId, project: clean, at: Date.now() });
  }

  /**
   * Remembers the git repository detected for a session or hook in memory only (never written to disk).
   * Used for automatic project matching and creation when saving memories.
   */
  async noteDetectedRepo(agentId, { sessionId = null, repo = null } = {}) {
    const cleanRepo = repo && typeof repo === 'object' && typeof repo.id === 'string' && repo.id.trim()
      ? {
          id: repo.id.trim().slice(0, 60),
          name: (typeof repo.name === 'string' && repo.name.trim() ? repo.name.trim() : repo.id.trim()).slice(0, 60),
          root: typeof repo.root === 'string' ? repo.root : '',
          remote: typeof repo.remote === 'string' ? repo.remote : '',
        }
      : null;

    if (sessionId && typeof sessionId === 'string') {
      await this._load();
      const app = this.apps.get(this.sessionIndex.get(sessionId));
      const session = app?.sessions.find((s) => s.id === sessionId);
      if (session && !session.closedAt && (app.agentId ?? null) === (agentId ?? null)) {
        if (cleanRepo) {
          // Non-enumerable so clients.json serialization never persists local repo paths to disk.
          Object.defineProperty(session, 'detectedRepo', {
            value: cleanRepo,
            writable: true,
            configurable: true,
            enumerable: false,
          });
        } else {
          delete session.detectedRepo;
        }
      }
    }

    if (!agentId) return;
    const key = `${agentId}:${sessionId && typeof sessionId === 'string' ? sessionId.slice(0, 128) : '_default'}`;
    if (!cleanRepo) {
      this.hookRepos.delete(key);
      return;
    }
    this.hookRepos.delete(key);
    if (this.hookRepos.size >= MAX_HOOK_HINTS) {
      const oldest = this.hookRepos.keys().next().value;
      if (oldest !== undefined) this.hookRepos.delete(oldest);
    }
    this.hookRepos.set(key, { agentId, repo: cleanRepo, at: Date.now() });
  }

  /**
   * Returns the detected git repository for this agent/session, or null if none or ambiguous.
   * Checks the matching MCP session first, then the exact hook hint, then falls back to active
   * sessions/hints for the agent only when every active hint agrees on a single repo id.
   */
  async detectedRepoForAgent(agentId, { sessionId = null } = {}) {
    await this._load();
    const now = Date.now();
    if (sessionId && typeof sessionId === 'string') {
      const owner = this.apps.get(this.sessionIndex.get(sessionId));
      const session = owner?.sessions.find((s) => s.id === sessionId);
      if (session && !session.closedAt && (!agentId || (owner.agentId ?? null) === agentId) && session.detectedRepo?.id) {
        return { ...session.detectedRepo };
      }
      if (agentId) {
        const key = `${agentId}:${sessionId.slice(0, 128)}`;
        const hint = this.hookRepos.get(key);
        if (hint) {
          if (now - hint.at >= HOOK_HINT_KEEP_MS) {
            this.hookRepos.delete(key);
          } else if (hint.repo?.id) {
            return { ...hint.repo };
          }
        }
      }
    }
    if (!agentId) return null;
    const app = this.apps.get(`agent:${agentId}`);
    const byId = new Map();
    for (const s of app?.sessions || []) {
      if (!isSessionActive(s, now)) continue;
      if (s.detectedRepo?.id) byId.set(s.detectedRepo.id, s.detectedRepo);
    }
    for (const [key, hint] of this.hookRepos) {
      if (hint.agentId !== agentId) continue;
      if (now - hint.at >= HOOK_HINT_KEEP_MS) {
        this.hookRepos.delete(key);
      } else if (now - hint.at < ACTIVE_WINDOW_MS && hint.repo?.id) {
        byId.set(hint.repo.id, hint.repo);
      }
    }
    return byId.size === 1 ? { ...[...byId.values()][0] } : null;
  }

  /**
   * The project that this agent works in now.
   *   1. With a session id: that session's own project. An agent with sessions in two or more
   *      projects therefore gets the project of the session that asks, not null.
   *   2. Without one (or when that session has no project): the one project that all of the
   *      agent's active sessions agree on. Two or more different projects give null: Loop does
   *      not guess.
   * `enteredOnly`: count only a project that a session entered (or is locked to), not one that
   * Loop worked out from a repository. For a caller that knows it is in a repository of no
   * project: what Loop worked out for the agent's other sessions says nothing about this one.
   */
  async activeProjectForAgent(agentId, { sessionId = null, enteredOnly = false } = {}) {
    await this._load();
    const now = Date.now();
    if (sessionId && typeof sessionId === 'string') {
      const owner = this.apps.get(this.sessionIndex.get(sessionId));
      const session = owner?.sessions.find((s) => s.id === sessionId);
      if (session && (!agentId || (owner.agentId ?? null) === agentId)) {
        const own = this._sessionProject(enteredOnly ? { ...session, repoProject: null } : session);
        if (own) return own;
      }
      const hinted = enteredOnly ? null : this._hookHint(agentId, sessionId.slice(0, 128), now, HOOK_HINT_KEEP_MS);
      if (hinted) return hinted;
    }
    if (!agentId) return null;
    const app = this.apps.get(`agent:${agentId}`);
    const projects = new Set();
    for (const s of app?.sessions || []) {
      if (!isSessionActive(s, now)) continue;
      const project = s.project
        || (s.baseProfile && s.baseProfile !== 'all' ? s.baseProfile : null)
        || (enteredOnly ? null : s.repoProject)
        || null;
      if (project) projects.add(project);
    }
    for (const [key, hint] of this.hookProjects) {
      if (hint.agentId !== agentId) continue;
      if (now - hint.at >= HOOK_HINT_KEEP_MS) this.hookProjects.delete(key);
      else if (!enteredOnly && now - hint.at < ACTIVE_WINDOW_MS) projects.add(hint.project);
    }
    return projects.size === 1 ? [...projects][0] : null;
  }

  async touchSession(sessionId, { used = false } = {}) {
    if (!sessionId) return;
    await this._load();
    const app = this.apps.get(this.sessionIndex.get(sessionId));
    const session = app?.sessions.find((s) => s.id === sessionId);
    if (!session || session.closedAt) return;
    const at = new Date().toISOString();
    if (used) session.used = true;
    session.lastSeenAt = at;
    if (!session.simulated) {
      app.lastSeenAt = at;
      this._scheduleSave();
    }
  }

  async endSession(sessionId) {
    if (!sessionId) return false;
    await this._load();
    const app = this.apps.get(this.sessionIndex.get(sessionId));
    const session = app?.sessions.find((s) => s.id === sessionId);
    if (!session) return false;
    session.closedAt = new Date().toISOString();
    this._scheduleSave();
    this._notify();
    return true;
  }

  async forget(key) {
    await this._load();
    const app = this.apps.get(key);
    if (!app) return false;
    for (const s of app.sessions) this.sessionIndex.delete(s.id);
    this.apps.delete(key);
    this._scheduleSave();
    this._notify();
    return true;
  }

  async list() {
    await this._load();
    const now = Date.now();
    return [...this.apps.values()]
      .map((app) => {
        const realSessions = app.sessions.filter((s) => !s.simulated);
        if (realSessions.length === 0) return null;
        // Clients open a session for every health check and never close it. Count the sessions that
        // called a tool, and the newest one, so one connected agent reads as one session, not three.
        const open = realSessions.filter(
          (s) => !s.closedAt && now - Date.parse(s.lastSeenAt) < ACTIVE_WINDOW_MS,
        );
        const newest = open[open.length - 1]; // sessions are kept in the order they started
        const active = open.filter((s) => s.used || s === newest).length;
        return {
          key: app.key,
          name: app.name,
          clientName: app.clientName || null,
          clientVersion: app.clientVersion || null,
          agentId: app.agentId || null,
          transport: app.transport || 'http',
          firstSeenAt: app.firstSeenAt,
          lastSeenAt: app.lastSeenAt || app.firstSeenAt,
          sessionsActive: active,
          sessionsTotal: realSessions.length,
        };
      })
      .filter(Boolean)
      .sort((a, b) => b.sessionsActive - a.sessionsActive || Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt));
  }

  async flush() {
    if (this._saveTimer) {
      clearTimeout(this._saveTimer);
      this._saveTimer = null;
      this._queue = this._queue.then(() => this._save()).catch(() => {});
    }
    await this._queue;
  }
}
