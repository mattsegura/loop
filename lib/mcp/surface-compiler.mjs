// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The SurfaceCompiler: the one place that decides what an app sees of Loop. It makes the instructions of
// `initialize` and the list of `tools/list`, and so of `/api/v1/tools`, which lists through `tools/list`
// (lib/rest-bridge.mjs). docs/arch-v2/PLAN.md 2.6.
//
// lib/mcp-server.mjs collects the inputs (the caller, its Connections, the Loop tools of its role); the
// functions here are pure, so each decision has a test of its own.

/**
 * The instructions before the Memory index. Claude Code keeps 4,096 characters of the instructions of a server and
 * Hermes 2,000; the Memory index follows this text (lib/mcp/handlers/jsonrpc.mjs: buildInstructions), so a short
 * core leaves it room. Stage 2A: the Capability Map replaced the separate lists, and the core went from 1,900 to
 * under 1,200 characters. The contract says "under 1,200" (docs/REVAMP_ARCHITECTURE.md), so the most is 1,199.
 */
export const INSTRUCTIONS_MAX_CHARS = 1199;
const PART_GLUE = '\n\n';

/**
 * The ranks of the parts of the instructions. A part of a lower rank gets shorter or leaves first. The fixed
 * how-to lines go first, because the descriptions of the tools say the same; the data of this user (its
 * tasks, pinned memories, sign-ins) and the rules of the notes stay longer.
 */
export const INSTRUCTION_RANK = Object.freeze({
  route: 1,
  cards: 2,
  storage: 3,
  hosted: 4,
  vault: 5,
  waiting: 6,
  skills: 7,
  memory: 8,
  tasks: 9,
  pinned: 10,
  notes: 11,
  signIns: 12,
  hubs: 13,
  repoSwitch: 13,
  library: 14,
  core: 15,
  services: 16,
  project: 17,
});

function cutText(text, max) {
  if (text.length <= max) return text;
  if (max <= 1) return '';
  const room = text.slice(0, max - 1);
  const line = room.lastIndexOf('\n');
  const space = room.lastIndexOf(' ');
  const end = line >= max / 2 ? line : space >= max / 2 ? space : room.length;
  return `${room.slice(0, end).trimEnd()}…`;
}

/**
 * Puts the parts of the instructions in at most `max` characters. A part is `{ text, rank, glue?, shrink? }`;
 * `shrink(chars)` gives a shorter text of the part, of at most `chars` characters ('' when it cannot). The
 * parts keep their order. While the text is too long:
 * 1. the lists (the parts with `shrink`) name fewer items, the lowest rank first, and each keeps at least half
 *    of its text, so that each line stays;
 * 2. the parts of the lowest rank get shorter again or leave (the route paragraph first). A part that cannot
 *    get shorter leaves whole, so before it leaves for a few characters, a list of a higher rank gives them;
 * 3. when the part of the highest rank alone is too long, Loop cuts it at a word.
 * `last` (the feedback line) always ends the text. `glue` goes before a part ('\n\n' by default).
 */
export function packInstructions(parts, { max = INSTRUCTIONS_MAX_CHARS, last = '' } = {}) {
  const items = (Array.isArray(parts) ? parts : [])
    .filter((part) => part && typeof part.text === 'string' && part.text)
    .map((part, index) => ({ ...part, index, glue: typeof part.glue === 'string' ? part.glue : PART_GLUE }));
  const tail = typeof last === 'string' ? last : '';
  const join = () => {
    let text = '';
    for (const part of items) {
      if (!part.text) continue;
      text += (text ? part.glue : '') + part.text;
    }
    return text;
  };
  const size = () => {
    const body = join();
    return body.length + (tail ? (body ? PART_GLUE.length : 0) + tail.length : 0);
  };
  const order = [...items].sort((a, b) => (a.rank ?? 0) - (b.rank ?? 0) || b.index - a.index);
  const shorter = (part, chars) => {
    if (chars <= 0 || typeof part.shrink !== 'function') return '';
    const text = String(part.shrink(chars) || '');
    return text.length <= chars ? text : '';
  };
  // 1. The lists name fewer items.
  for (const part of order) {
    const over = size() - max;
    if (over <= 0) break;
    if (typeof part.shrink !== 'function') continue;
    const text = shorter(part, Math.max(part.text.length - over, Math.ceil(part.text.length / 2)));
    if (text) part.text = text;
  }
  // 2. The parts of the lowest rank get shorter again or leave. The part of the highest rank stays: step 3
  // cuts it when it alone is too long.
  const top = order[order.length - 1];
  for (const part of order) {
    const over = size() - max;
    if (over <= 0) break;
    const text = shorter(part, part.text.length - over);
    if (!text && part !== top && over < part.text.length) {
      // This part leaves whole and frees more than the text needs. A list above it names one item less in
      // its place: without this, 4 characters too many removed the two core lines of a Profile agent while
      // 321 characters stayed free.
      const list = order.find((other) => other !== part && (other.rank ?? 0) > (part.rank ?? 0) && shorter(other, other.text.length - over));
      if (list) {
        list.text = shorter(list, list.text.length - over);
        continue;
      }
    }
    if (text || part !== top) part.text = text;
  }
  // 3. The last way. The tail stays whole.
  let body = join();
  const bodyMax = max - (tail ? (body ? PART_GLUE.length : 0) + tail.length : 0);
  if (body.length > bodyMax) body = cutText(body, Math.max(0, bodyMax));
  return [body, tail].filter(Boolean).join(PART_GLUE).slice(0, max);
}

/**
 * The list of `tools/list` for a caller.
 * - `entries`: the upstream tools that the caller may see, as `{ exposedName, conn, tool }`.
 * - `loopTools`: the tools of Loop itself for the role and the mode of the caller (search, inspect, run, save,
 *   ...; in `direct` mode the Library tools, lib/mcp/tool-schemas.mjs `libraryToolsFor`).
 * - `selectedActions`: the caller has selected actions only (an Agent with `toolGrants`).
 * - `isPinned(entry)`, `toSchema(entry)`: from the server.
 * - Modes (`access.toolMode`): `gateway` gives the Loop tools; `direct` gives the Loop tools and then the
 *   upstream tools, the pinned ones first, at most `directCap` in all; `hybrid` gives the Loop tools and the
 *   pinned upstream tools (or the first ones), at most `hybridCap`. A client that shows apps inline also gets
 *   the upstream tools with an app (`visualTools`), at most `visualCap`, in `gateway` and `hybrid` mode.
 */
// How Loop shows one Connection to one Agent (GLOSSARY.md: Mount), from `agent.mounts`:
// - `mount` (the default, not stored): Loop shows the Connection as its own.
// - `yield`: the app has its own tool for this service. The Connection leaves `tools/list`, the names in the
//   instructions and the results of `loop__search`. A call by name still works: the Access stays the same.
// - `coexist`: Loop shows its tools next to the tool of the app, with a label at the start of each
//   description and COEXIST_SUFFIX (lib/mcp/tool-naming.mjs) at the end of each direct name.
export { MOUNT_MODES } from '../access-fields.mjs';

export function mountOf(access, conn) {
  const id = typeof conn === 'string' ? conn : conn?.id;
  const mounts = access?.mounts;
  if (!id || !mounts || typeof mounts !== 'object' || !Object.hasOwn(mounts, id)) return 'mount';
  return mounts[id] === 'yield' || mounts[id] === 'coexist' ? mounts[id] : 'mount';
}

// One account in two places: an account of a computer and its copy on Loop show one time (lib/loop-connect.mjs
// relayCatalogView sets `copyOnLoop` and `onOwnComputer`). An agent on the computer of the account gets the
// account of its computer; each other caller gets the copy on Loop. Give the list of what the caller may use,
// so that the place that stays is one that the caller has. A call by the name of the hidden place still works.
export function withoutAccountsBehindCopies(conns) {
  const list = Array.isArray(conns) ? conns : [];
  if (!list.some((conn) => conn?.copyOnLoop)) return list;
  const copies = new Set(list.filter((conn) => conn && conn.enabled !== false && !conn.copyOnLoop).map((conn) => conn.id));
  // The copies that give way to the account on the agent's own computer.
  const own = new Set(list.filter((conn) => conn?.copyOnLoop && conn.onOwnComputer && copies.has(conn.copyOnLoop)).map((conn) => conn.copyOnLoop));
  return list.filter((conn) => (conn?.copyOnLoop ? conn.onOwnComputer || !copies.has(conn.copyOnLoop) : !own.has(conn?.id)));
}

// The Connections that this caller sees (a `yield` Connection does not show, and an account of a computer
// whose copy on Loop is in the list does not show).
export function shownConnections(access, conns) {
  return withoutAccountsBehindCopies((Array.isArray(conns) ? conns : []).filter((conn) => mountOf(access, conn) !== 'yield'));
}

// The ids of the Connections that coexist with a tool of the app, for the names of this caller.
export function coexistIds(access) {
  const mounts = access?.mounts;
  if (!mounts || typeof mounts !== 'object') return null;
  const ids = Object.keys(mounts).filter((id) => mounts[id] === 'coexist');
  return ids.length ? new Set(ids) : null;
}

export function coexistLabel(conn) {
  const name = String(conn?.name || conn?.id || '').replace(/[\[\]\s]+/g, ' ').trim().slice(0, 60).trim() || 'Connection';
  return `[Loop · ${name}]`;
}

export function compileToolList({
  access = {},
  entries = [],
  loopTools = [],
  selectedActions = false,
  isPinned = () => false,
  toSchema = (entry) => entry,
  supportsInlineUi = false,
  directCap = 64,
  hybridCap = 24,
  visualCap = 12,
} = {}) {
  const visible = (Array.isArray(entries) ? entries : []).filter((entry) => mountOf(access, entry.conn) !== 'yield');
  const schemaOf = (entry) => {
    const schema = toSchema(entry);
    if (mountOf(access, entry.conn) !== 'coexist') return schema;
    return { ...schema, description: `${coexistLabel(entry.conn)} ${schema.description || ''}`.trim() };
  };
  if (selectedActions) return visible.map(schemaOf);
  if (access.toolMode === 'direct') {
    // The Loop tools of a direct caller (2.6c: the Library tools) come first, and the cap counts them: a client
    // that sets the cap takes no more tools than that in all.
    const pinned = visible.filter((entry) => isPinned(entry));
    const others = visible.filter((entry) => !isPinned(entry));
    const room = Math.max(0, directCap - loopTools.length);
    return [...loopTools, ...[...pinned, ...others].slice(0, room).map(schemaOf)];
  }
  const tools = [...loopTools];
  const seen = new Set(tools.map((tool) => tool.name));
  const add = (list) => {
    for (const entry of list) {
      if (seen.has(entry.exposedName)) continue;
      seen.add(entry.exposedName);
      tools.push(schemaOf(entry));
    }
  };
  if (access.toolMode === 'hybrid') {
    const pinned = visible.filter((entry) => isPinned(entry));
    add((pinned.length > 0 ? pinned : visible).slice(0, hybridCap));
  }
  if (supportsInlineUi) {
    add(visible.filter((entry) => typeof entry.tool?._meta?.ui?.resourceUri === 'string').slice(0, visualCap));
  }
  return tools;
}
