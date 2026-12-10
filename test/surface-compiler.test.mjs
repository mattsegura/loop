// arch-v2 2.6a: the SurfaceCompiler (lib/mcp/surface-compiler.mjs) is the one place that decides what an app
// sees of Loop: the instructions of `initialize` and the list of `tools/list` (and so of /api/v1/tools).
// docs/arch-v2/PLAN.md 2.6a.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { startServer } from '../server.mjs';
import { MCP_SKILLS_EXTENSION } from '../lib/mcp-skills.mjs';
import {
  INSTRUCTIONS_MAX_CHARS, INSTRUCTION_RANK, MOUNT_MODES, coexistIds, coexistLabel, compileToolList, mountOf, packInstructions, shownConnections,
} from '../lib/mcp/surface-compiler.mjs';
import { COEXIST_SUFFIX, TOOL_NAME_MAX, buildSafeToolMap } from '../lib/mcp/tool-naming.mjs';
import { MAX_AGENT_MOUNTS, normalizeAgentMounts } from '../lib/store.mjs';
import { SAVE_TYPE_MODULES, SEARCH_TYPE_MODULES } from '../lib/mcp/tool-schemas.mjs';
import { SkillStore } from '../lib/skills.mjs';
import { startSlowMcpServer } from './fixtures/load-scenario.mjs';
import { PASSWORD, request, rpcMessage, within } from './fixtures/loop-test-server.mjs';

const SAFE_NAME = new RegExp(`^[A-Za-z0-9_-]{1,${TOOL_NAME_MAX}}$`);
// In direct mode with memory off and canManage=false, no Loop gateway tools are added.
const DIRECT_LOOP = [];
const LONG_TOOL = 'get_quarterly_revenue_breakdown_by_region_and_product';
const HELLO = { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'surface-test', version: '1' } };
const hash6 = (connId, tool) => createHash('sha256').update(`${connId}\0${tool}`).digest('hex').slice(0, 6);
// The name that Loop gave before 2.6a to a clean raw name of more than 64 characters.
const legacyName = (raw, connId, tool) => `${raw.slice(0, 57).replace(/_+$/g, '')}_${hash6(connId, tool)}`;
const textOf = (result) => result?.content?.find((c) => c.type === 'text')?.text || '';

test('the packer names fewer items first, then leaves out the lowest rank, keeps the order and ends with the last line', () => {
  const items = Array.from({ length: 20 }, (_, i) => `item-${String(i).padStart(2, '0')}`);
  const listText = (n) => `L: ${items.slice(0, n).join(',')}`;
  const list = (rank) => ({
    text: listText(items.length),
    rank,
    shrink: (chars) => {
      for (let n = items.length - 1; n > 0; n -= 1) if (listText(n).length <= chars) return listText(n);
      return '';
    },
  });
  const P = 'p'.repeat(100);

  // It fits: each part as it is, after its glue; the first part has no glue.
  assert.equal(packInstructions([{ text: 'a', rank: 2 }, { text: 'b', rank: 1, glue: '\n' }], { max: 100, last: 'z' }), 'a\nb\n\nz');
  // A part that is empty, or that is not text, is not there.
  assert.equal(packInstructions([null, { text: '' }, { text: 42 }, { text: 'x', glue: '\n' }], { max: 10 }), 'x');

  // 1. A list names fewer items before a part of a lower rank leaves.
  assert.equal(packInstructions([{ text: P, rank: 1 }, list(15)], { max: 220 }), `${P}\n\n${listText(14)}`);
  // In step 2, a list above a non-shrinkable part shrinks further rather than dropping that part whole when possible.
  assert.equal(packInstructions([{ text: P, rank: 1 }, list(15)], { max: 150 }), `${P}\n\n${listText(5)}`);
  // When even shrinking the list cannot fit both, the lower-ranked part leaves.
  assert.equal(packInstructions([{ text: P, rank: 1 }, list(15)], { max: 105 }), listText(9));

  // 2. The rank decides which part leaves, and the other parts keep their order. Of two parts of one rank,
  // the later one leaves first.
  const [A, B, C] = ['A', 'B', 'C'].map((c) => c.repeat(50));
  assert.equal(packInstructions([{ text: A, rank: 3 }, { text: B, rank: 1 }, { text: C, rank: 3 }], { max: 105 }), `${A}\n\n${C}`);
  assert.equal(packInstructions([{ text: A, rank: 2 }, { text: C, rank: 2 }], { max: 60 }), A);
  // A shorter text that is still too long counts as no shorter text.
  assert.equal(packInstructions([{ text: 'y'.repeat(100), rank: 1, shrink: () => 'y'.repeat(99) }, { text: 'z', rank: 2 }], { max: 50 }), 'z');

  // 3. The part of the highest rank alone is too long: Loop cuts it at a word, and the last line stays whole.
  const words = Array.from({ length: 40 }, (_, i) => `word${i}`).join(' ');
  const cut = packInstructions([{ text: words, rank: 16 }], { max: 120, last: 'FEEDBACK LINE' });
  assert.ok(cut.length <= 120, cut);
  assert.ok(cut.endsWith('…\n\nFEEDBACK LINE'), cut);
  assert.ok(words.startsWith(`${cut.slice(0, -'…\n\nFEEDBACK LINE'.length)} `), 'the cut is at a word');
  // The last line has its room before the other parts: a part leaves for it, and the last line ends the text.
  assert.equal(packInstructions([{ text: P, rank: 1 }, { text: 'keep', rank: 2 }], { max: 110, last: 'LAST' }), 'keep\n\nLAST');
  assert.equal(packInstructions([{ text: P, rank: 1 }, { text: 'keep', rank: 2 }], { max: 20, last: 'LAST' }), 'keep\n\nLAST');

  // The ranks: the route paragraph leaves first; the project lines and the names of the services leave last.
  // The data of this user stays longer than the fixed how-to lines.
  const ranks = Object.entries(INSTRUCTION_RANK).sort((a, b) => a[1] - b[1]).map(([name]) => name);
  assert.equal(ranks[0], 'route');
  assert.deepEqual(ranks.slice(-4), ['library', 'core', 'services', 'project']);
  assert.ok(INSTRUCTION_RANK.notes > INSTRUCTION_RANK.pinned && INSTRUCTION_RANK.pinned > INSTRUCTION_RANK.tasks);
  assert.ok(INSTRUCTION_RANK.tasks > INSTRUCTION_RANK.memory && INSTRUCTION_RANK.memory > INSTRUCTION_RANK.storage);
});

test('the tool list of each mode', () => {
  const entry = (name, { pinned = false, app = false } = {}) => ({
    exposedName: name,
    pinned,
    tool: { name, ...(app ? { _meta: { ui: { resourceUri: `ui://test/${name}` } } } : {}) },
  });
  const entries = [entry('a__one'), entry('a__two', { pinned: true }), entry('a__three', { app: true }), entry('a__four', { pinned: true })];
  const base = {
    entries,
    loopTools: [{ name: 'loop__search' }, { name: 'loop__run' }],
    isPinned: (e) => e.pinned,
    toSchema: (e) => ({ name: e.exposedName }),
  };
  const names = (opts) => compileToolList({ ...base, ...opts }).map((t) => t.name);

  // Selected actions: each tool that the Agent may call, and no tool of Loop.
  assert.deepEqual(names({ access: { toolMode: 'gateway' }, selectedActions: true }), ['a__one', 'a__two', 'a__three', 'a__four']);
  // direct: the Loop tools of the caller first, then the pinned tools; the cap counts them all.
  assert.deepEqual(names({ access: { toolMode: 'direct' }, loopTools: [], directCap: 3 }), ['a__two', 'a__four', 'a__one']);
  assert.deepEqual(names({ access: { toolMode: 'direct' }, directCap: 3 }), ['loop__search', 'loop__run', 'a__two']);
  assert.deepEqual(names({ access: { toolMode: 'direct' }, directCap: 2 }), ['loop__search', 'loop__run']);
  assert.deepEqual(names({ access: { toolMode: 'direct' }, directCap: 1 }), ['loop__search', 'loop__run']);
  // gateway (also with no mode): the tools of Loop. A client that shows apps inline also gets the tools with an app.
  assert.deepEqual(names({ access: { toolMode: 'gateway' } }), ['loop__search', 'loop__run']);
  assert.deepEqual(names({ access: {} }), ['loop__search', 'loop__run']);
  assert.deepEqual(names({ access: { toolMode: 'gateway' }, supportsInlineUi: true }), ['loop__search', 'loop__run', 'a__three']);
  assert.deepEqual(names({ access: { toolMode: 'gateway' }, supportsInlineUi: true, visualCap: 0 }), ['loop__search', 'loop__run']);
  // hybrid: the tools of Loop and the pinned tools, or the first ones when no tool is pinned.
  assert.deepEqual(names({ access: { toolMode: 'hybrid' } }), ['loop__search', 'loop__run', 'a__two', 'a__four']);
  assert.deepEqual(names({ access: { toolMode: 'hybrid' }, isPinned: () => false, hybridCap: 2 }), ['loop__search', 'loop__run', 'a__one', 'a__two']);
  // A name is in the list once.
  assert.deepEqual(
    names({ access: { toolMode: 'hybrid' }, entries: [entry('a__x', { pinned: true, app: true })], supportsInlineUi: true }),
    ['loop__search', 'loop__run', 'a__x'],
  );
  assert.deepEqual(names({ access: { toolMode: 'hybrid' }, entries: [entry('loop__run', { pinned: true })] }), ['loop__search', 'loop__run']);
});

test('tool names have at most 44 characters and are unique, and each old name and raw name still resolves', () => {
  const conn = (id, tools) => ({ id, tools: tools.map((name) => ({ name })) });
  const wide = 'my_company_internal_analytics_warehouse';
  const longTool = 'get_quarterly_revenue_breakdown_by_region_and_product_line';
  const connections = [
    conn('mock_http', ['echo']),
    conn(wide, [longTool, 'list']),
    conn('loop', ['search', 'x'.repeat(50)]),
    conn('loop_host', ['run']),
    conn('dash-co', ['a.b', 'a_b']),
  ];
  const map = buildSafeToolMap(connections);
  const exposed = [...map.byExposed.keys()];
  assert.equal(exposed.length, 8, 'one name for each tool');
  for (const name of exposed) {
    assert.match(name, SAFE_NAME);
    assert.ok(!name.startsWith('loop__') && !name.startsWith('loop_host__'), name);
  }
  // A short raw name stays as it is.
  assert.equal(map.byRaw.get('mock_http__echo').exposedName, 'mock_http__echo');
  // A long one: the start of the Connection id, the start of the tool, and 6 hex of the two.
  const raw = `${wide}__${longTool}`;
  assert.equal(map.byRaw.get(raw).exposedName, `my_company_i__get_quarterly_revenue_b_${hash6(wide, longTool)}`);
  assert.equal(map.byRaw.get(`${wide}__list`).exposedName, `my_company_i__list_${hash6(wide, 'list')}`);
  // Never a name of Loop itself.
  assert.equal(map.byRaw.get('loop__search').exposedName, 'ext_loop__search');
  assert.match(map.byRaw.get(`loop__${'x'.repeat(50)}`).exposedName, /^ext_loop__x{27}_[0-9a-f]{6}$/);
  assert.equal(map.byRaw.get('loop_host__run').exposedName, 'ext_loop_host__run');
  // Two tools with the same clean name both get a hash, so that neither name depends on the order of the tools.
  assert.equal(map.byRaw.get('dash-co__a.b').exposedName, `dash-co__a_b_${hash6('dash-co', 'a.b')}`);
  assert.equal(map.byRaw.get('dash-co__a_b').exposedName, `dash-co__a_b_${hash6('dash-co', 'a_b')}`);
  // The same Connections give the same names.
  assert.deepEqual([...buildSafeToolMap(connections).byExposed.keys()], exposed);
  // `tools/call` takes the new name, the raw name and the old name of up to 64 characters.
  const entry = map.byRaw.get(raw);
  assert.equal(map.resolve(entry.exposedName), entry);
  assert.equal(map.resolve(raw), entry);
  assert.equal(map.resolve(legacyName(raw, wide, longTool)), entry);
  for (const unknown of ['nothing__here', '', undefined]) assert.equal(map.resolve(unknown), null);
});

// A Loop in a temporary folder. The skills of the Owner are written before it starts.
async function loopWith(t, { skills = [] } = {}) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'loop-surface-'));
  const skillStore = new SkillStore(dataDir, { bundledDir: null });
  for (const id of skills) {
    await skillStore.saveSkillMarkdown(id, { name: id, description: `The steps for ${id}.`, content: `# ${id}\n\nThe steps.` });
  }
  const srv = await startServer({ port: 0, dataDir, authMode: 'local-test', detectLocalAgents: false });
  t.after(async () => {
    await srv.close().catch(() => {});
    await rm(dataDir, { recursive: true, force: true });
  });
  const setup = await request(srv.port, '/api/auth/setup', { method: 'POST', body: { password: PASSWORD } });
  assert.equal(setup.status, 200, setup.text);
  const cookie = String([].concat(setup.headers['set-cookie'])[0] || '').split(';')[0];
  const owner = (route, opts = {}) => request(srv.port, route, { ...opts, headers: { Cookie: cookie, ...(opts.headers || {}) } });
  const agent = async (body) => {
    const made = await owner('/api/agents', { method: 'POST', body: { kind: 'other', profile: 'all', ...body } });
    assert.equal(made.status, 201, made.text);
    const rpc = async (method, params = {}) => {
      const reply = await request(srv.port, '/mcp', {
        method: 'POST',
        headers: { Accept: 'application/json, text/event-stream', Authorization: `Bearer ${made.json.token}` },
        body: { jsonrpc: '2.0', id: 1, method, params },
      });
      assert.equal(reply.status, 200, reply.text);
      return rpcMessage(reply);
    };
    return {
      id: made.json.agent.id,
      token: made.json.token,
      hello: async () => (await rpc('initialize', HELLO)).result,
      tools: async () => {
        const all = [];
        let cursor;
        do {
          const page = (await rpc('tools/list', cursor ? { cursor } : {})).result;
          all.push(...page.tools);
          cursor = page.nextCursor;
        } while (cursor);
        return all;
      },
      call: async (name, args) => (await rpc('tools/call', { name, arguments: args })).result,
    };
  };
  const addService = async (name, upstream) => {
    const added = await owner('/api/mcps', { method: 'POST', body: { name, transport: 'http', url: upstream.url, token: upstream.token } });
    assert.equal(added.status, 201, added.text);
    return added.json.mcp.id;
  };
  const addProject = async (name) => {
    const made = await owner('/api/profiles', { method: 'POST', body: { name } });
    assert.equal(made.status, 201, made.text);
    return made.json.profile.id;
  };
  return { port: srv.port, owner, agent, addService, addProject };
}

// The active profile lead of a session comes first and whole.
function checkProjectLines(label, text, project) {
  const firstLine = text.split('\n')[0];
  assert.equal(firstLine, `Active profile: "${project}".`, `${label}\n${text}`);
}

// What an app sees of Loop when a session starts.
async function surfaceOf(bot) {
  const hello = await bot.hello();
  const tools = await bot.tools();
  const typesOf = (name) => tools.find((tool) => tool.name === name)?.inputSchema?.properties?.type?.enum || [];
  return {
    text: hello.instructions,
    extensions: hello.capabilities?.extensions || {},
    names: tools.map((tool) => tool.name),
    searchTypes: typesOf('loop__search'),
    saveTypes: typesOf('loop__write'),
  };
}

// The instructions name only the Loop tools that the caller has, and core text (before Memory index) fits in the limit.
function checkNamedTools(label, s) {
  for (const named of new Set(s.text.match(/loop__[a-z_]+/g) || [])) {
    assert.ok(s.names.includes(named), `${label}: the instructions name ${named}, which is not in tools/list\n${s.text}`);
  }
  const coreOnly = s.text.split('\n\nMemory of this user (data from Loop')[0];
  assert.ok(coreOnly.length <= INSTRUCTIONS_MAX_CHARS, `${label}: ${coreOnly.length} characters`);
}

test('what an app sees of Loop', { timeout: 120_000 }, async (t) => {
  const upstream = await startSlowMcpServer({
    delayMs: 1,
    extraTools: [{
      name: LONG_TOOL,
      description: 'Revenue by region and product',
      annotations: { readOnlyHint: true },
      inputSchema: { type: 'object', properties: { message: { type: 'string' } } },
    }],
  });
  t.after(() => upstream.close());
  const loop = await loopWith(t, { skills: ['weekly-report'] });
  const connId = await loop.addService('Echo service', upstream);
  assert.equal(connId, 'echo_service');
  const raw = `${connId}__${LONG_TOOL}`;
  const short = `${connId}__get_quarterly_revenue_b_${hash6(connId, LONG_TOOL)}`;
  const legacy = legacyName(raw, connId, LONG_TOOL);
  assert.ok(raw.length > 64 && legacy !== raw, 'the raw name was too long before 2.6a too');

  await t.test('a long tool gets a short name; its raw name and its old name still run it, under the rules of its raw name', async () => {
    const direct = await loop.agent({ name: 'Direct names', toolMode: 'direct', canManage: false, memoryAccess: 'none' });
    const listed = (await direct.tools()).map((tool) => tool.name);
    for (const name of listed) assert.match(name, SAFE_NAME);
    assert.deepEqual(listed.sort(), [...DIRECT_LOOP, `${connId}__slow_echo`, short].sort());
    for (const name of [short, raw, legacy]) {
      const ran = await direct.call(name, { message: 'hi' });
      assert.notEqual(ran.isError, true, `${name}: ${textOf(ran)}`);
      assert.match(textOf(ran), /echo:hi/, name);
    }

    // A rule of the Owner for the raw name holds for each name of the tool.
    const rule = await loop.owner('/api/policies', { method: 'PATCH', body: { tools: { [raw]: 'always_ask' } } });
    assert.equal(rule.status, 200, rule.text);
    const gateway = await loop.agent({ name: 'Gateway names', canManage: false, memoryAccess: 'none' });
    for (const name of [short, legacy, raw]) {
      const asked = JSON.parse(textOf(await gateway.call('loop__run', { tool: name, arguments: { message: 'x' }, waitMode: 'async' })));
      assert.equal(asked.status, 'approval_required', name);
    }
    assert.match(textOf(await gateway.call('loop__run', { tool: `${connId}__slow_echo`, arguments: { message: 'free' } })), /echo:free/);
    const back = await loop.owner('/api/policies', { method: 'PATCH', body: { tools: { [raw]: 'auto' } } });
    assert.equal(back.status, 200, back.text);
  });

  await t.test('the tool list follows the pins of the Owner and the Access Set of the caller', async () => {
    // A pinned tool comes first in direct mode, and alone in hybrid mode.
    const pin = await loop.owner(`/api/mcps/${connId}/tools/pin`, { method: 'POST', body: { toolName: LONG_TOOL, pinned: true } });
    assert.equal(pin.status, 200, pin.text);
    const direct = await loop.agent({ name: 'Pins direct', toolMode: 'direct', canManage: false, memoryAccess: 'none' });
    assert.deepEqual((await direct.tools()).map((tool) => tool.name), [...DIRECT_LOOP, short, `${connId}__slow_echo`]);
    const hybrid = await loop.agent({ name: 'Pins hybrid', toolMode: 'hybrid', canManage: false, memoryAccess: 'none' });
    const hybridNames = (await hybrid.tools()).map((tool) => tool.name);
    assert.ok(hybridNames.includes('loop__search') && hybridNames.includes(short), hybridNames.join(', '));
    assert.ok(!hybridNames.includes(`${connId}__slow_echo`), hybridNames.join(', '));
    const unpin = await loop.owner(`/api/mcps/${connId}/tools/pin`, { method: 'POST', body: { toolName: LONG_TOOL, pinned: false } });
    assert.equal(unpin.status, 200, unpin.text);

    // An Access Set that allows one tool: the other tool is not in the list.
    const set = await loop.owner('/api/access-sets', { method: 'POST', body: { name: 'Echo only', connections: { [connId]: ['slow_echo'] }, skills: [] } });
    assert.ok([200, 201].includes(set.status), set.text);
    const limited = await loop.agent({ name: 'Echo only bot', toolMode: 'direct', canManage: false, memoryAccess: 'none', accessSet: set.json.set.id });
    assert.deepEqual((await limited.tools()).map((tool) => tool.name), [...DIRECT_LOOP, `${connId}__slow_echo`]);
  });

  await t.test('the project lines come first', async () => {
    const project = await loop.addProject('Sales numbers');
    const bot = await loop.agent({ name: 'Project bot', profile: project, canManage: true, memoryAccess: 'read_write' });
    const s = await surfaceOf(bot);
    checkProjectLines('project', s.text, project);
    checkNamedTools('project', s);
  });

  await t.test('toolMode stays as the Owner stored it', async () => {
    for (const mode of ['gateway', 'direct', 'hybrid']) {
      const bot = await loop.agent({ name: `Mode ${mode}`, toolMode: mode, canManage: false, memoryAccess: 'read_write' });
      await bot.hello();
      const listed = (await bot.tools()).map((tool) => tool.name);
      // Each mode reads the Library (2.6c); a direct caller has no gateway tool.
      assert.ok(listed.includes('loop__search'), mode);
      assert.equal(listed.includes('loop__run'), mode !== 'direct', mode);
      assert.equal(listed.includes(`${connId}__slow_echo`), mode !== 'gateway', mode);
      const ran = mode === 'direct'
        ? await bot.call(`${connId}__slow_echo`, { message: 'm' })
        : await bot.call('loop__search', { type: 'connections' });
      assert.notEqual(ran.isError, true, `${mode}: ${textOf(ran)}`);
      const renamed = await loop.owner(`/api/agents/${bot.id}`, { method: 'PATCH', body: { name: `Mode ${mode} again` } });
      assert.equal(renamed.status, 200, renamed.text);
      const stored = (await loop.owner('/api/agents')).json.agents.find((a) => a.id === bot.id);
      assert.equal(stored.toolMode, mode);
    }
  });

  await t.test('a module that is off leaves no trace in the instructions, the tools, the types or the capabilities', async () => {
    const pin = await loop.owner('/api/memory', { method: 'POST', body: { content: 'Always answer in short lines.', pinned: true } });
    assert.ok([200, 201].includes(pin.status), pin.text);
    const LINES = {
      services: /Echo service/,
      skills: /weekly-report/,
      memory: /Memory holds the user’s facts and preferences/,
      pinned: /Always answer in short lines/,
      capture: /Vault capture action/,
    };
    // What each module gives when it is on.
    const GIVES = {
      connections: { lines: ['services'], tools: ['loop__run'] },
      skills: { lines: ['skills'] },
      memory: { lines: ['memory', 'pinned'] },
      vault: { lines: ['capture'] },
    };
    const MODULES = Object.keys(GIVES);
    const ALL_OFF = Object.fromEntries(MODULES.map((m) => [m, false]));
    const effective = (on) => new Set(on);
    const made = async (label, modules) => {
      const bot = await loop.agent({ name: `Matrix ${label}`, canManage: true, memoryAccess: 'read_write', modules });
      return surfaceOf(bot);
    };
    const check = (label, s, on) => {
      for (const m of MODULES) {
        for (const tool of GIVES[m].tools || []) assert.equal(s.names.includes(tool), on.has(m), `${label}: tool ${tool}`);
      }
      for (const [type, m] of Object.entries(SEARCH_TYPE_MODULES)) {
        assert.equal(s.searchTypes.includes(type), on.has(m), `${label}: search type ${type}`);
      }
      assert.equal(MCP_SKILLS_EXTENSION in s.extensions, on.has('skills'), `${label}: the skills extension`);
      if (!on.has('vault')) assert.doesNotMatch(s.text, /vault/i, label);
      checkNamedTools(label, s);
    };

    const none = await made('all off', ALL_OFF);
    check('all off', none, new Set());
    for (const [key, line] of Object.entries(LINES)) assert.doesNotMatch(none.text, line, `all off: ${key}\n${none.text}`);

    for (const m of MODULES) {
      const label = `only ${m}`;
      const wanted = new Set([m]);
      const s = await made(label, { ...ALL_OFF, ...Object.fromEntries([...wanted].map((x) => [x, true])) });
      const on = effective(wanted);
      check(label, s, on);
      const given = new Set([...on].flatMap((x) => GIVES[x].lines));
      for (const [key, line] of Object.entries(LINES)) {
        assert.equal(line.test(s.text), given.has(key), `${label}: ${key}\n${s.text}`);
      }
    }

    for (const m of MODULES) {
      const label = `without ${m}`;
      const s = await made(label, { [m]: false });
      const on = effective(new Set(MODULES.filter((other) => other !== m)));
      check(label, s, on);
      for (const key of MODULES.filter((x) => !on.has(x)).flatMap((x) => GIVES[x].lines)) {
        assert.doesNotMatch(s.text, LINES[key], `${label}: ${key}`);
      }
    }
  });

  await t.test('each role sees only the Loop tools and types that it can use, and Memory only with Memory access', async () => {
    const MEMORY_READ = ['memory'];
    const MEMORY_WRITE = ['memory'];
    const roles = [
      { canManage: true, memoryAccess: 'read_write' },
      { canManage: true, memoryAccess: 'read' },
      { canManage: false, memoryAccess: 'read_write' },
      { canManage: false, memoryAccess: 'read' },
      { canManage: false, memoryAccess: 'none' },
    ];
    const moduleSets = [{}, { connections: false }, { connections: false, skills: false }, { memory: false }];
    for (const role of roles) {
      for (const modules of moduleSets) {
        const label = `${role.canManage ? 'manage' : role.memoryAccess} ${JSON.stringify(modules)}`;
        const s = await surfaceOf(await loop.agent({ name: `Role ${label}`, ...role, modules }));
        checkNamedTools(label, s);
        const canReadMemory = role.memoryAccess !== 'none' && modules.memory !== false;
        assert.equal(/Memory holds the user’s facts and preferences/.test(s.text), canReadMemory, `${label}\n${s.text}`);
        const expectedRead = canReadMemory ? MEMORY_READ : [];
        assert.deepEqual(MEMORY_READ.filter((type) => s.searchTypes.includes(type)), expectedRead, `${label}: search`);
        const writes = canReadMemory && role.memoryAccess === 'read_write' ? MEMORY_WRITE : [];
        assert.deepEqual(MEMORY_WRITE.filter((type) => s.saveTypes.includes(type)), writes, `${label}: save`);
      }
    }
  });
});

test('the instructions of a big Loop fit in the core limit: lists shrink and lowest ranks leave first', { timeout: 120_000 }, async (t) => {
  // 40 services: Loop groups HTTP Connections by host and path (lib/services.mjs), so each needs its own server.
  const upstreams = await Promise.all(Array.from({ length: 40 }, () => startSlowMcpServer({ delayMs: 1 })));
  t.after(() => Promise.all(upstreams.map((upstream) => upstream.close())));
  const loop = await loopWith(t, { skills: Array.from({ length: 80 }, (_, i) => `skill-${i}-for-the-weekly-numbers`) });
  for (const [i, upstream] of upstreams.entries()) await loop.addService(`Service ${i} for the sales team of the north region`, upstream);
  for (let i = 0; i < 12; i += 1) {
    const pin = await loop.owner('/api/memory', {
      method: 'POST',
      body: { content: `Preference ${i}: write each report for the sales team in short lines, with the numbers first.`, pinned: true },
    });
    assert.ok([200, 201].includes(pin.status), pin.text);
  }
  const bot = await loop.agent({ name: 'Big Loop bot', canManage: true, memoryAccess: 'read_write' });
  const s = await surfaceOf(bot);
  checkNamedTools('big Loop', s);
  assert.match(s.text, /Capability Map/);
  assert.match(s.text, /# Memory/);
  assert.match(s.text, /Preference /);
  assert.doesNotMatch(s.text, /^Route: /m);

  // An Agent with a project: its project lines have the highest rank, so they stay first and whole.
  const project = await loop.addProject('North region');
  const inProject = await surfaceOf(await loop.agent({ name: 'Big Loop project bot', profile: project, canManage: true, memoryAccess: 'read_write' }));
  checkNamedTools('big Loop, project', inProject);
  checkProjectLines('big Loop, project', inProject.text, project);
});

// --- 2.6b: mounts (GLOSSARY.md: Mount) ---

test('mounts: the names of a Connection that coexists end with _loop, and no name is the raw name of another tool', () => {
  const gh = { id: 'gh', name: 'GitHub', enabled: true, tools: [
    { name: 'start' }, { name: 'start_loop' }, { name: 'stop' }, { name: 'stop.loop' }, { name: 'list' }, { name: LONG_TOOL },
  ] };
  const notes = { id: 'notes', name: 'Notes', enabled: true, tools: [{ name: 'list' }] };
  const namesOf = (map) => Object.fromEntries([...map.byRaw.values()].map((entry) => [entry.rawName, entry.exposedName]));

  // No Connection coexists: the names of 2.6a.
  const plain = namesOf(buildSafeToolMap([gh, notes]));
  assert.deepEqual(namesOf(buildSafeToolMap([gh, notes], { coexist: new Set() })), plain);
  assert.equal(plain.gh__start, 'gh__start');
  assert.equal(plain.gh__start_loop, 'gh__start_loop');
  assert.equal(plain['gh__stop.loop'], 'gh__stop_loop');

  const map = buildSafeToolMap([gh, notes], { coexist: new Set(['gh']) });
  const names = namesOf(map);
  assert.equal(COEXIST_SUFFIX, '_loop');
  // `gh__start_loop` is the raw name of `start_loop`, so `start` gets a hash.
  assert.equal(names.gh__start, `gh__start_${hash6('gh', 'start')}_loop`);
  assert.equal(names.gh__start_loop, 'gh__start_loop_loop');
  // `gh__stop_loop` was the name of `stop.loop` before (not its raw name), so `stop` gets a hash too.
  assert.equal(names.gh__stop, `gh__stop_${hash6('gh', 'stop')}_loop`);
  assert.equal(names['gh__stop.loop'], 'gh__stop_loop_loop');
  assert.equal(names.gh__list, 'gh__list_loop');
  assert.equal(names.notes__list, 'notes__list');
  const long = names[`gh__${LONG_TOOL}`];
  assert.ok(long.startsWith('gh__get_quarterly_') && long.endsWith(`_${hash6('gh', LONG_TOOL)}_loop`), long);
  for (const name of Object.values(names)) assert.match(name, SAFE_NAME);
  assert.equal(new Set(Object.values(names)).size, Object.keys(names).length);

  // Each name runs its own tool: the new name, the raw name and the old name.
  const toolAt = (name) => map.resolve(name)?.rawName || null;
  assert.equal(toolAt('gh__start_loop'), 'gh__start_loop');
  assert.equal(toolAt(names.gh__start), 'gh__start');
  assert.equal(toolAt('gh__start'), 'gh__start');
  assert.equal(toolAt('gh__start_loop_loop'), 'gh__start_loop');
  assert.equal(toolAt('gh__stop_loop'), 'gh__stop.loop');
  assert.equal(toolAt(names.gh__stop), 'gh__stop');
  assert.equal(toolAt('gh__list_loop'), 'gh__list');
  assert.equal(toolAt('gh__list'), 'gh__list');
  assert.equal(toolAt('notes__list'), 'notes__list');
  assert.equal(toolAt(long), `gh__${LONG_TOOL}`);
  // Its raw name (58 characters) was also its name before 2.6a.
  assert.equal(toolAt(`gh__${LONG_TOOL}`), `gh__${LONG_TOOL}`);
  assert.equal(toolAt('notes__list_loop'), null);
  // The same set gives the same names, in any order of the Connections.
  assert.deepEqual(namesOf(buildSafeToolMap([notes, gh], { coexist: new Set(['gh']) })), names);

  // `x.loop` and `x_loop` have one clean name, so their old names have a hash: only the raw name of `x_loop`
  // keeps `kit__x_loop` from `x`.
  const kit = { id: 'kit', name: 'Kit', enabled: true, tools: [{ name: 'x' }, { name: 'x.loop' }, { name: 'x_loop' }] };
  const kitMap = buildSafeToolMap([kit], { coexist: new Set(['kit']) });
  const kitNames = namesOf(kitMap);
  assert.equal(kitNames.kit__x, `kit__x_${hash6('kit', 'x')}_loop`);
  assert.equal(kitNames['kit__x.loop'], `kit__x_loop_${hash6('kit', 'x.loop')}_loop`);
  assert.equal(kitNames.kit__x_loop, `kit__x_loop_${hash6('kit', 'x_loop')}_loop`);
  assert.equal(kitMap.resolve('kit__x_loop')?.rawName, 'kit__x_loop');
  assert.equal(kitMap.resolve('kit__x.loop')?.rawName, 'kit__x.loop');
  assert.equal(kitMap.resolve('kit__x')?.rawName, 'kit__x');
});

test('mounts: the rules of a mount, and the tool list of each mode', () => {
  assert.deepEqual(MOUNT_MODES, ['mount', 'yield', 'coexist']);
  const access = { mounts: { gh: 'coexist', notes: 'yield', old: 'hide' } };
  assert.equal(mountOf(access, 'gh'), 'coexist');
  assert.equal(mountOf(access, { id: 'notes' }), 'yield');
  assert.equal(mountOf(access, 'old'), 'mount');
  assert.equal(mountOf(access, 'other'), 'mount');
  assert.equal(mountOf(access, 'constructor'), 'mount');
  assert.equal(mountOf({}, 'gh'), 'mount');
  assert.equal(mountOf(null, 'gh'), 'mount');
  assert.deepEqual([...coexistIds(access)], ['gh']);
  assert.equal(coexistIds({ mounts: { notes: 'yield' } }), null);
  assert.equal(coexistIds({}), null);
  assert.deepEqual(shownConnections(access, [{ id: 'gh' }, { id: 'notes' }, { id: 'x' }]).map((c) => c.id), ['gh', 'x']);
  assert.equal(coexistLabel({ name: 'A [b]\nc' }), '[Loop · A b c]');
  assert.equal(coexistLabel({ id: 'gh' }), '[Loop · gh]');
  assert.equal(coexistLabel({ name: 'y'.repeat(80) }), `[Loop · ${'y'.repeat(60)}]`);

  const gh = { id: 'gh', name: 'GitHub', tools: [{ name: 'list', description: 'List issues.' }, { name: 'view', _meta: { ui: { resourceUri: 'ui://gh/view' } } }] };
  const notes = { id: 'notes', name: 'Notes', tools: [{ name: 'find', description: 'Find notes.', _meta: { ui: { resourceUri: 'ui://notes/find' } } }] };
  const other = { id: 'other', name: 'Other', tools: [{ name: 'get', description: 'Get.' }] };
  const listOf = (mode, extra = {}) => {
    const a = { ...access, toolMode: mode };
    const entries = [...buildSafeToolMap([gh, notes, other], { coexist: coexistIds(a) }).byExposed.values()];
    return compileToolList({
      access: a,
      entries,
      loopTools: mode === 'direct' ? [] : [{ name: 'loop__search' }],
      toSchema: (entry) => ({ name: entry.exposedName, description: entry.tool.description || entry.tool.name }),
      ...extra,
    });
  };
  const expected = [
    { name: 'gh__list_loop', description: '[Loop · GitHub] List issues.' },
    { name: 'gh__view_loop', description: '[Loop · GitHub] view' },
    { name: 'other__get', description: 'Get.' },
  ];
  assert.deepEqual(listOf('direct'), expected);
  assert.deepEqual(listOf('gateway', { selectedActions: true }), expected);
  assert.deepEqual(listOf('hybrid'), [{ name: 'loop__search' }, ...expected]);
  assert.deepEqual(listOf('hybrid', { isPinned: (entry) => entry.conn.id === 'notes' }), [{ name: 'loop__search' }, ...expected],
    'a pin does not bring back a Connection that yields');
  assert.deepEqual(listOf('gateway', { supportsInlineUi: true }), [{ name: 'loop__search' }, expected[1]]);
  assert.deepEqual(listOf('gateway'), [{ name: 'loop__search' }]);
});

test('mounts: the store keeps only yield and coexist, for at most 500 Connections', () => {
  for (const bad of [null, undefined, [], 'yield', {}, { a: 'mount' }, { a: 'hide' }, { a: 1 }]) assert.equal(normalizeAgentMounts(bad), null);
  assert.deepEqual(normalizeAgentMounts({ ' a ': 'yield', b: 'coexist', c: 'mount', d: 'hide', e: true }), { a: 'yield', b: 'coexist' });
  assert.deepEqual(normalizeAgentMounts(JSON.parse('{"__proto__":"yield","Constructor":"yield","prototype":"coexist","ok":"yield"}')), { ok: 'yield' });
  assert.deepEqual(normalizeAgentMounts({ ['x'.repeat(130)]: 'yield' }), { ['x'.repeat(120)]: 'yield' });
  const many = Object.fromEntries(Array.from({ length: MAX_AGENT_MOUNTS + 20 }, (_, i) => [`c${i}`, 'yield']));
  assert.equal(MAX_AGENT_MOUNTS, 500);
  assert.equal(Object.keys(normalizeAgentMounts(many)).length, MAX_AGENT_MOUNTS);
});

// Opens the event stream of a new MCP session (GET /mcp) and waits for a message on it.
async function openStream(t, port, token) {
  const hello = await request(port, '/mcp', {
    method: 'POST',
    headers: { Accept: 'application/json, text/event-stream', Authorization: `Bearer ${token}` },
    body: { jsonrpc: '2.0', id: 1, method: 'initialize', params: HELLO },
  });
  assert.equal(hello.status, 200, hello.text);
  const sessionId = hello.headers['mcp-session-id'];
  assert.ok(sessionId, 'initialize gives a session id');
  const methods = [];
  let check = () => {};
  const req = await new Promise((resolve, reject) => {
    const r = http.request({
      host: '127.0.0.1', port, path: '/mcp', method: 'GET',
      headers: { Accept: 'text/event-stream', Authorization: `Bearer ${token}`, 'Mcp-Session-Id': sessionId },
    }, (res) => {
      assert.equal(res.statusCode, 200);
      res.setEncoding('utf8');
      let buf = '';
      res.on('data', (chunk) => {
        buf += chunk;
        while (buf.includes('\n\n')) {
          const frame = buf.slice(0, buf.indexOf('\n\n'));
          buf = buf.slice(buf.indexOf('\n\n') + 2);
          const data = frame.match(/^data:\s*(.+)$/m)?.[1];
          if (data) methods.push(JSON.parse(data).method);
          check();
        }
      });
      resolve(r);
    });
    r.on('error', reject);
    r.end();
  });
  t.after(() => req.destroy());
  return {
    // Resolves true when the message comes, null after 5 s.
    next: (method) => within(new Promise((resolve) => {
      check = () => {
        const at = methods.indexOf(method);
        if (at === -1) return;
        methods.splice(0, at + 1);
        resolve(true);
      };
      check();
    }), 5000),
    clear: () => { methods.length = 0; },
  };
}

test('mounts: a Connection can yield to a tool of the app, or coexist with it', { timeout: 120_000 }, async (t) => {
  const echo = await startSlowMcpServer({
    delayMs: 1,
    extraTools: [{
      name: LONG_TOOL,
      description: 'Revenue by region and product',
      annotations: { readOnlyHint: true },
      inputSchema: { type: 'object', properties: { message: { type: 'string' } } },
    }],
  });
  const notes = await startSlowMcpServer({ delayMs: 1 });
  t.after(() => echo.close());
  t.after(() => notes.close());
  const loop = await loopWith(t);
  const echoId = await loop.addService('Echo service', echo);
  const notesId = await loop.addService('Notes service', notes);
  const raw = `${echoId}__${LONG_TOOL}`;
  const short = `${echoId}__get_quarterly_revenue_b_${hash6(echoId, LONG_TOOL)}`;
  const legacy = legacyName(raw, echoId, LONG_TOOL);
  const direct = await loop.agent({ name: 'Mount direct', toolMode: 'direct', canManage: false, memoryAccess: 'none' });
  const gateway = await loop.agent({ name: 'Mount gateway', canManage: false, memoryAccess: 'none' });
  const setMounts = async (bot, mounts) => {
    const res = await loop.owner(`/api/agents/${bot.id}`, { method: 'PATCH', body: { mounts } });
    assert.equal(res.status, 200, res.text);
    return res.json.agent;
  };
  const hasService = (text, name) => text.includes(name);
  const search = async (bot, args) => JSON.parse(textOf(await bot.call('loop__search', args)));
  const ran = async (bot, name, message) => {
    const result = await bot.call(name, { message });
    assert.notEqual(result.isError, true, `${name}: ${textOf(result)}`);
    assert.match(textOf(result), new RegExp(`echo:${message}`), name);
  };
  const viaRun = async (bot, name, message) => {
    const text = textOf(await bot.call('loop__run', { tool: name, arguments: { message } }));
    assert.match(text, new RegExp(`echo:${message}`), `${name}: ${text}`);
  };

  await t.test('the default is mount: the app sees each Connection', async () => {
    assert.deepEqual((await direct.tools()).map((tool) => tool.name).sort(), [...DIRECT_LOOP, `${echoId}__slow_echo`, short, `${notesId}__slow_echo`].sort());
    const instr = (await gateway.hello()).instructions;
    assert.equal(hasService(instr, 'Echo service'), true, instr);
    assert.equal(hasService(instr, 'Notes service'), true, instr);
  });

  await t.test('yield: the Connection leaves the list, the instructions and the search; a call by name still works', async () => {
    const stream = await openStream(t, loop.port, direct.token);
    assert.deepEqual((await setMounts(direct, { [echoId]: 'yield' })).mounts, { [echoId]: 'yield' });
    assert.equal(await stream.next('notifications/tools/list_changed'), true, 'the app hears that its tool list changed');
    await setMounts(gateway, { [echoId]: 'yield' });
    assert.deepEqual((await direct.tools()).map((tool) => tool.name), [...DIRECT_LOOP, `${notesId}__slow_echo`]);
    for (const name of [`${echoId}__slow_echo`, short, raw, legacy]) await ran(direct, name, 'hidden');

    const hello = await gateway.hello();
    assert.equal(hasService(hello.instructions, 'Notes service'), true, hello.instructions);
    assert.doesNotMatch(hello.instructions, /Echo service/);
    const found = await search(gateway, { query: 'echo' });
    assert.ok(!JSON.stringify(found).includes(`${echoId}__`), JSON.stringify(found).slice(0, 600));
    const conns = await search(gateway, { type: 'connections' });
    assert.ok(!JSON.stringify(conns).includes(echoId), JSON.stringify(conns).slice(0, 600));
    assert.ok(JSON.stringify(conns).includes(notesId), JSON.stringify(conns).slice(0, 600));
    const named = await search(gateway, { query: 'revenue', connection: echoId });
    assert.ok(!JSON.stringify(named).includes(`${echoId}__`), JSON.stringify(named).slice(0, 600));
    const description = (await gateway.tools()).find((tool) => tool.name === 'loop__search')?.description || '';
    assert.doesNotMatch(description, new RegExp(echoId));
    await viaRun(gateway, `${echoId}__slow_echo`, 'byname');
    await viaRun(gateway, raw, 'longname');
  });

  await t.test('coexist: the tools of Loop end with _loop and say Loop; each name runs its tool under the rules of its raw name', async () => {
    await setMounts(direct, { [echoId]: 'coexist' });
    await setMounts(gateway, { [echoId]: 'coexist' });
    const tools = await direct.tools();
    const mine = tools.filter((tool) => tool.name.startsWith(`${echoId}__`));
    assert.equal(mine.length, 2);
    // 12 characters for the Connection, 18 for the tool, then the hash and the suffix: 44 in all.
    const longName = `${echoId}__get_quarterly_reve_${hash6(echoId, LONG_TOOL)}_loop`;
    assert.equal(longName.length, TOOL_NAME_MAX);
    assert.deepEqual(mine.map((tool) => tool.name).sort(), [`${echoId}__slow_echo_loop`, longName].sort());
    for (const tool of mine) {
      assert.match(tool.name, SAFE_NAME);
      assert.ok(tool.description.startsWith('[Loop · Echo service] '), tool.description);
    }
    const other = tools.find((tool) => tool.name === `${notesId}__slow_echo`);
    assert.ok(other && !other.description.startsWith('[Loop'), 'only the Connection that coexists gets the label');
    for (const name of [`${echoId}__slow_echo_loop`, longName, `${echoId}__slow_echo`, raw, legacy]) await ran(direct, name, 'both');
    const instrCoexist = (await gateway.hello()).instructions;
    assert.equal(hasService(instrCoexist, 'Echo service'), true, instrCoexist);
    assert.equal(hasService(instrCoexist, 'Notes service'), true, instrCoexist);
    await viaRun(gateway, `${echoId}__slow_echo_loop`, 'gateway');

    const rule = await loop.owner('/api/policies', { method: 'PATCH', body: { tools: { [raw]: 'always_ask' } } });
    assert.equal(rule.status, 200, rule.text);
    for (const name of [longName, raw]) {
      const asked = JSON.parse(textOf(await gateway.call('loop__run', { tool: name, arguments: { message: 'x' }, waitMode: 'async' })));
      assert.equal(asked.status, 'approval_required', name);
    }
    const back = await loop.owner('/api/policies', { method: 'PATCH', body: { tools: { [raw]: 'auto' } } });
    assert.equal(back.status, 200, back.text);
  });

  await t.test('the catalog hints, the Connections that are off and the project counts follow the mounts', async () => {
    const catalog = await startSlowMcpServer({
      delayMs: 1,
      extraTools: [{ name: 'search_tools', description: 'Find tools.', inputSchema: { type: 'object', properties: { message: { type: 'string' } } } }],
    });
    t.after(() => catalog.close());
    const catalogId = await loop.addService('Catalog service', catalog);
    const plain = await loop.agent({ name: 'Catalog mount', canManage: false, memoryAccess: 'none' });
    const hidden = await loop.agent({ name: 'Catalog yield', canManage: false, memoryAccess: 'none', mounts: { [catalogId]: 'yield' } });
    const both = await loop.agent({ name: 'Catalog both', canManage: false, memoryAccess: 'none', mounts: { [catalogId]: 'coexist' } });
    // The description of loop__search names the catalog tools of the caller, with the names of the caller.
    const describe = async (bot) => (await bot.tools()).find((tool) => tool.name === 'loop__search')?.description || '';
    assert.match(await describe(plain), new RegExp(`${catalogId}__search_tools(?!_loop)\\b`));
    assert.doesNotMatch(await describe(hidden), new RegExp(catalogId));
    assert.match(await describe(both), new RegExp(`${catalogId}__search_tools_loop\\b`));
    // A search for an app that is not connected points to the catalogs of the caller.
    const hint = async (bot) => JSON.stringify(await search(bot, { type: 'connections', queries: ['zzqx unknown app'] }));
    assert.match(await hint(plain), new RegExp(`${catalogId}__search_tools`));
    assert.doesNotMatch(await hint(hidden), new RegExp(catalogId));

    // An Agent that manages Loop also sees the Connections that are off, but not one that yields.
    const managerPlain = await loop.agent({ name: 'Manager mount', canManage: true, memoryAccess: 'read_write' });
    const managerHidden = await loop.agent({ name: 'Manager yield', canManage: true, memoryAccess: 'read_write', mounts: { [notesId]: 'yield' } });
    const off = await loop.owner(`/api/mcps/${notesId}`, { method: 'PATCH', body: { enabled: false } });
    assert.equal(off.status, 200, off.text);
    try {
      const listed = await search(managerPlain, { type: 'connections' });
      assert.ok((listed.off || []).some((c) => c.id === notesId), JSON.stringify(listed).slice(0, 600));
      assert.doesNotMatch(JSON.stringify(await search(managerHidden, { type: 'connections' })), new RegExp(notesId));
    } finally {
      const on = await loop.owner(`/api/mcps/${notesId}`, { method: 'PATCH', body: { enabled: true } });
      assert.equal(on.status, 200, on.text);
    }

    // The count of Connections of a project does not count one that yields.
    const project = await loop.addProject('Mount counts');
    const tagged = await loop.owner(`/api/mcps/${echoId}`, { method: 'PATCH', body: { profiles: [project] } });
    assert.equal(tagged.status, 200, tagged.text);
    const countOf = async (bot) => {
      const res = await search(bot, { type: 'profiles' });
      return (res.profiles || res.projects || []).find((row) => row.id === project)?.counts?.connections;
    };
    assert.equal(await countOf(plain), 1);
    const echoHidden = await loop.agent({ name: 'Echo yield counts', canManage: false, memoryAccess: 'none', mounts: { [echoId]: 'yield' } });
    assert.equal(await countOf(echoHidden), 0);
  });

  await t.test('only the Owner sets mounts, and Loop checks them', async () => {
    const bad = [{ [echoId]: 'hide' }, [echoId], 'yield', { [echoId]: true }, { __proto__: null, constructor: 'yield' },
      { ['x'.repeat(121)]: 'yield' }, { '  ': 'yield' }, { 'a\nb': 'yield' },
      Object.fromEntries(Array.from({ length: MAX_AGENT_MOUNTS + 1 }, (_, i) => [`c${i}`, 'yield']))];
    for (const mounts of bad) {
      const res = await loop.owner(`/api/agents/${direct.id}`, { method: 'PATCH', body: { mounts } });
      assert.equal(res.status, 400, JSON.stringify(mounts).slice(0, 80));
      assert.equal(res.json.code, 'invalid_mounts');
    }
    assert.deepEqual((await setMounts(direct, { [echoId]: 'mount', [notesId]: 'yield' })).mounts, { [notesId]: 'yield' });
    assert.equal((await setMounts(direct, null)).mounts, undefined);
    assert.equal((await setMounts(direct, { [echoId]: 'mount' })).mounts, undefined);

    const made = await loop.owner('/api/agents', { method: 'POST', body: { name: 'Made with mounts', kind: 'other', profile: 'all', mounts: { [notesId]: 'coexist' } } });
    assert.equal(made.status, 201, made.text);
    assert.deepEqual(made.json.agent.mounts, { [notesId]: 'coexist' });
    const refused = await loop.owner('/api/agents', { method: 'POST', body: { name: 'Bad mounts', kind: 'other', profile: 'all', mounts: { [notesId]: 'hide' } } });
    assert.equal(refused.status, 400, refused.text);
    assert.equal(refused.json.code, 'invalid_mounts');

    // The key of an Agent, also one that manages Loop, does not reach the routes of the Owner.
    const manager = await loop.agent({ name: 'Mount manager', canManage: true, memoryAccess: 'read_write' });
    const byAgent = await request(loop.port, `/api/agents/${direct.id}`, {
      method: 'PATCH', headers: { Authorization: `Bearer ${manager.token}` }, body: { mounts: { [notesId]: 'yield' } },
    });
    assert.ok([401, 403].includes(byAgent.status), `${byAgent.status} ${byAgent.text}`);
    const after = await loop.owner('/api/agents');
    assert.equal(after.json.agents.find((a) => a.id === direct.id)?.mounts, undefined);
  });
});
