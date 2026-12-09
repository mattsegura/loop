// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// One Loop identity for each bot (Orca) and for each sender (OpenClaw). docs/agent-identities.md.
//
// Orca and OpenClaw each put many bots or people behind one app. With one sign-in for the app, all of them are one
// Agent in Loop: one rate limit, one set of permissions, one name in Activity. This module makes the setup that gives
// each of them its own identity. It reads and writes no file, and it never puts a key in a command: a key comes
// from an environment variable of the computer that runs the command.
//
//   Orca       a bot gets Loop as an MCP server that only it has, with its own key
//   OpenClaw   `openclaw mcp set` saves Loop, `openclaw mcp login` makes the one shared sign-in;
//              `oauth.identity: "per-requester"` makes each sender sign in (it needs gateway.publicOrigin)
import { OPENCLAW_TOKEN_VAR, localMcpEndpoint, openclawServerConfig, openclawSetCommand, publicMcpEndpoint } from '../../public/host-setup.js';

export { OPENCLAW_TOKEN_VAR };

export const OPENCLAW_IDENTITIES = Object.freeze(['shared', 'per-requester', 'key']);
export const SENDER_MAP_LIMITS = Object.freeze({ senders: 500, idChars: 200, nameChars: 80 });

const SERVER_NAME_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const ENV_VAR_RE = /^[A-Z][A-Z0-9_]{0,63}$/;
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);
// A key of Loop, or a value that looks like one. The plans refuse it where a name must be.
const SECRET_LIKE_RE = /loop_[a-z]+_[A-Za-z0-9_-]{16,}|\bBearer\s+\S|\b(?:sk|pk)-[A-Za-z0-9_-]{16,}/i;

export function hostIdentityError(message, code = 'HOST_IDENTITY_INVALID') {
  return Object.assign(new Error(message), { status: 400, code, publicMessage: message });
}

function mcpEndpoint(raw) {
  const url = publicMcpEndpoint(raw) || localMcpEndpoint(raw);
  if (!url) {
    throw hostIdentityError('Give the /mcp address of Loop: a public https:// address, or http://127.0.0.1 for a Loop on the same computer. Put no key in the address.', 'HOST_IDENTITY_URL');
  }
  return url;
}

function oneLine(value, max) {
  return String(value ?? '').replace(/\s+/g, ' ').trim().slice(0, max);
}

function refuseSecret(value, what) {
  if (SECRET_LIKE_RE.test(String(value ?? ''))) {
    throw hostIdentityError(`${what} looks like a key. Put a key in an environment variable or in the secure field of the app, never in a name or a command.`, 'HOST_IDENTITY_SECRET');
  }
}

const shellQuote = (text) => `'${String(text).replace(/'/g, `'\\''`)}'`;

/* ---------------- OpenClaw ---------------- */

/**
 * Is this value right for `gateway.publicOrigin` of OpenClaw? Per-requester sign-in sends the browser back to
 * `<publicOrigin>/oauth/mcp/callback`, so it must be the HTTPS origin of the Gateway that the browser of each
 * sender can reach. Plain HTTP is right only for a literal loopback host, for work on one computer.
 * Gives { ok, origin, callback, loopback } or { ok: false, reason }.
 */
export function checkGatewayPublicOrigin(raw) {
  const text = String(raw ?? '').trim();
  if (!text) return { ok: false, reason: 'Set gateway.publicOrigin to the HTTPS address of the OpenClaw Gateway. Per-requester sign-in does not work without it.' };
  let url;
  try { url = new URL(text); } catch { return { ok: false, reason: 'gateway.publicOrigin is not an address.' }; }
  if (url.username || url.password) return { ok: false, reason: 'gateway.publicOrigin must hold no user name and no password.' };
  if ((url.pathname && url.pathname !== '/') || url.search || url.hash) {
    return { ok: false, reason: 'gateway.publicOrigin is an origin: the scheme, the host and the port, with no path.' };
  }
  const loopback = LOOPBACK_HOSTS.has(url.hostname.toLowerCase());
  if (url.protocol === 'http:' && !loopback) {
    return { ok: false, reason: 'gateway.publicOrigin must use https://. Plain http:// is right only for localhost, 127.0.0.1 or [::1].' };
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return { ok: false, reason: 'gateway.publicOrigin must use https://.' };
  return { ok: true, origin: url.origin, callback: `${url.origin}/oauth/mcp/callback`, loopback };
}

/**
 * The setup of Loop in OpenClaw.
 *   identity "shared"         (default) one sign-in by the operator: all senders are one Agent in Loop
 *   identity "per-requester"  each sender signs in: one Loop identity for each sender; needs `publicOrigin`
 *   identity "key"            a key of Loop from the environment of the Gateway: all senders are one Agent
 * Gives { ok, identity, serverName, serverConfig, gatewayConfig, commands, env, perSender, problems, notes }.
 * `ok` is false when the setup cannot work as it is (see `problems`). No value of the result holds a key.
 */
export function openclawSetupPlan({ url, identity = 'shared', name = 'loop', publicOrigin = '' } = {}) {
  if (!OPENCLAW_IDENTITIES.includes(identity)) {
    throw hostIdentityError(`Choose one identity: ${OPENCLAW_IDENTITIES.join(', ')}.`, 'HOST_IDENTITY_MODE');
  }
  if (!SERVER_NAME_RE.test(String(name))) throw hostIdentityError('The server name is 1 to 32 lower-case letters, digits, "-" or "_", and starts with a letter.', 'HOST_IDENTITY_NAME');
  const endpoint = mcpEndpoint(url);
  const problems = [];
  const notes = [];
  const commands = [openclawSetCommand(endpoint, identity, name)];
  let gatewayConfig = null;
  const env = [];

  if (identity === 'shared') {
    commands.push(`openclaw mcp login ${name}`);
    notes.push('All senders use the one sign-in of the operator, so they are one Agent in Loop. Use "per-requester" for one identity for each sender.');
  } else if (identity === 'per-requester') {
    const origin = checkGatewayPublicOrigin(publicOrigin);
    if (!origin.ok) problems.push(origin.reason);
    else {
      gatewayConfig = { gateway: { publicOrigin: origin.origin } };
      notes.push(`After a sender approves OpenClaw in Loop, Loop sends the browser to ${origin.callback}.`);
      if (origin.loopback) notes.push('This gateway.publicOrigin is a loopback address: only a browser on the computer of the Gateway can finish the sign-in.');
    }
    notes.push('Do not run "openclaw mcp login" for this: it makes only the shared sign-in. A sender gets a sign-in link the first time that it uses a tool of Loop.');
    notes.push('A sign-in link works one time, for the person who opens it. Use per-requester sign-in only where you trust each person in the chat, or in a private chat.');
    notes.push('Scheduled work and subagents of OpenClaw do not get the account of a person.');
    notes.push('Each sender that signs in is a new read-only Agent in Loop without management rights. Use a sender map to give a known sender a name and scoped permissions.');
  } else {
    env.push(OPENCLAW_TOKEN_VAR);
    notes.push(`Set ${OPENCLAW_TOKEN_VAR} in the environment of the Gateway to a key of Loop. The command holds only the reference, so "openclaw mcp doctor" reports no literal key.`);
    notes.push('All senders use this one key, so they are one Agent in Loop. Give the key only what each sender can have, without management rights.');
  }

  return {
    ok: problems.length === 0,
    identity,
    serverName: name,
    serverConfig: openclawServerConfig(endpoint, identity),
    gatewayConfig,
    commands,
    env,
    perSender: identity === 'per-requester',
    problems,
    notes,
  };
}

/* ---------------- Orca ---------------- */

/**
 * The setup of Loop for the bots of Orca: one identity for each bot.
 *   mode "key"    (default) the Owner makes one Agent with its own key for each bot (Add agent → Orca)
 * `bots`: the names of the bots. Gives { ok, mode, url, bots: [{ name, agentName, steps }], env, notes }.
 */
export function orcaBotPlan({ url, bots = [], mode = 'key' } = {}) {
  if (mode !== 'key') throw hostIdentityError('Choose mode: key.', 'HOST_IDENTITY_MODE');
  const endpoint = mcpEndpoint(url);
  const names = [];
  for (const raw of Array.isArray(bots) ? bots : []) {
    const name = oneLine(raw, SENDER_MAP_LIMITS.nameChars);
    if (!name) continue;
    refuseSecret(name, 'The name of a bot');
    if (names.some((n) => n.toLowerCase() === name.toLowerCase())) throw hostIdentityError(`Two bots have the name "${name}". Each bot needs its own identity.`, 'HOST_IDENTITY_DUPLICATE');
    names.push(name);
  }
  if (!names.length) throw hostIdentityError('Name each bot of Orca that must use Loop.', 'HOST_IDENTITY_BOTS');
  const addServer = `In Orca, ask the bot to add an MCP server that only it gets, with the name Loop and the address ${endpoint}.`;
  const header = 'Give the key in the field that Orca shows for the Authorization header, as "Bearer <key>". Orca keeps it encrypted and adds it to each call, so the bot does not hold it.';
  const plan = names.map((name) => ({
    name,
    agentName: name,
    steps: [
      `In Loop, open Agents → Add agent → Orca, give the agent the name "${name}", and select what it can use.`,
      addServer,
      header,
    ],
  }));
  return {
    ok: true,
    mode,
    url: endpoint,
    bots: plan,
    env: [],
    notes: [
      'Do not add Loop under Settings → MCP servers of Orca: Orca signs in one time there, and every agent on that host is then the same Agent in Loop.',
      'One key is for one bot. If two bots use one key, Loop cannot tell them apart.',
    ],
  };
}

/* ---------------- The sender map ---------------- */

function normalizeSenderRow(raw, where) {
  const row = typeof raw === 'string' ? { name: raw } : raw;
  if (!row || typeof row !== 'object' || Array.isArray(row)) throw hostIdentityError(`${where}: give an object with optional name and memoryAccess.`, 'SENDER_MAP_INVALID');
  for (const key of Object.keys(row)) {
    if (!['name', 'memoryAccess', 'profile'].includes(key)) {
      throw hostIdentityError(`${where}: "${key}" is not a field of a sender. Use name, memoryAccess, and profile.`, 'SENDER_MAP_INVALID');
    }
  }
  const name = row.name === undefined ? '' : oneLine(row.name, SENDER_MAP_LIMITS.nameChars);
  refuseSecret(name, `${where}: the name`);
  const memoryAccess = row.memoryAccess === undefined ? 'read' : String(row.memoryAccess).trim().toLowerCase();
  if (!['none', 'read'].includes(memoryAccess)) {
    throw hostIdentityError(`${where}: memoryAccess for a sender must be "none" or "read".`, 'SENDER_MAP_INVALID');
  }
  const profile = row.profile === undefined ? '' : oneLine(row.profile, 64);
  return { memoryAccess, ...(name ? { name } : {}), ...(profile ? { profile } : {}) };
}

/**
 * A sender map, checked. The input:
 *   { "default": { "memoryAccess": "read" },
 *     "senders": { "<sender id>": { "name": "Ana", "memoryAccess": "read", "profile": "support" } } }
 * A sender id is the text that the gateway uses for the person (a phone number, a user id); letter case
 * and outer spaces do not count. Gives { default, senders }. Throws SENDER_MAP_INVALID.
 */
export function normalizeSenderMap(raw) {
  if (raw === undefined || raw === null) return { default: { memoryAccess: 'read' }, senders: {} };
  if (typeof raw !== 'object' || Array.isArray(raw)) throw hostIdentityError('A sender map is an object with "default" and "senders".', 'SENDER_MAP_INVALID');
  for (const key of Object.keys(raw)) {
    if (!['default', 'senders'].includes(key)) throw hostIdentityError(`"${key}" is not a field of a sender map. Use default and senders.`, 'SENDER_MAP_INVALID');
  }
  const fallback = normalizeSenderRow(raw.default === undefined ? {} : raw.default, 'default');
  if (fallback.name) throw hostIdentityError('default: the default has no name. Each sender needs its own name.', 'SENDER_MAP_INVALID');
  const input = raw.senders === undefined ? {} : raw.senders;
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw hostIdentityError('"senders" is an object: one field for each sender id.', 'SENDER_MAP_INVALID');
  const entries = Object.entries(input);
  if (entries.length > SENDER_MAP_LIMITS.senders) throw hostIdentityError(`A sender map has at most ${SENDER_MAP_LIMITS.senders} senders.`, 'SENDER_MAP_INVALID');
  const senders = {};
  for (const [rawId, row] of entries) {
    const id = senderKey(rawId);
    if (!id) throw hostIdentityError('A sender id is empty.', 'SENDER_MAP_INVALID');
    if (rawId.length > SENDER_MAP_LIMITS.idChars) throw hostIdentityError(`A sender id has at most ${SENDER_MAP_LIMITS.idChars} characters.`, 'SENDER_MAP_INVALID');
    refuseSecret(rawId, 'A sender id');
    if (Object.hasOwn(senders, id)) throw hostIdentityError(`The sender "${rawId}" is in the map twice.`, 'SENDER_MAP_INVALID');
    senders[id] = normalizeSenderRow(row, `senders.${rawId}`);
  }
  return { default: fallback, senders };
}

function senderKey(raw) {
  return String(raw ?? '').normalize('NFKC').trim().toLowerCase();
}

/**
 * The Loop identity of one sender, from a sender map (checked or not).
 *   { sender, known, memoryAccess, profile, agentName }
 */
export function resolveSenderIdentity(map, sender, { host = 'OpenClaw' } = {}) {
  const clean = normalizeSenderMap(map);
  const id = senderKey(sender);
  const known = Boolean(id) && Object.hasOwn(clean.senders, id);
  const row = known ? clean.senders[id] : clean.default;
  const label = row.name || oneLine(sender, SENDER_MAP_LIMITS.nameChars) || 'sender';
  const agentName = oneLine(`${host}: ${label}`, SENDER_MAP_LIMITS.nameChars);
  return { sender: id, known, memoryAccess: row.memoryAccess, ...(row.profile ? { profile: row.profile } : {}), agentName };
}

/**
 * What the Owner does for each sender of a map, in the sequence of the map. Gives [{ ...identity, steps }].
 */
export function planSenderIdentities(map, { host = 'OpenClaw' } = {}) {
  const clean = normalizeSenderMap(map);
  return Object.keys(clean.senders).map((id) => {
    const identity = resolveSenderIdentity(clean, id, { host });
    const steps = [
      `When ${host} gives this sender a sign-in link, open the link and approve it in Loop as the Owner.`,
      `In Loop, open Agents, select the new ${host} agent, and give it the name "${identity.agentName}".`,
      `Keep management off, set Memory to "${identity.memoryAccess}", and select only the Connections and Skills that this sender can use.`,
    ];
    return { ...identity, steps };
  });
}

/* ---------------- What Loop does by itself ---------------- */

// The kinds whose Agents read text from people outside: a new one starts restricted.
const EXTERNAL_SENDER_KINDS = new Set(['openclaw']);

/**
 * The rights of an Agent that an OAuth sign-in makes, when the consent chose none (server.mjs, issueOAuthAgentToken).
 * A new OpenClaw identity reads external messages, so it starts read-only without management rights or personal
 * credentials. The Owner can adjust its permissions under Agents. Gives null for other kinds.
 */
export function newOAuthAgentDefaults(kind) {
  return EXTERNAL_SENDER_KINDS.has(kind)
    ? { canManage: false, memoryAccess: 'read', noPersonalCredentials: true }
    : null;
}
