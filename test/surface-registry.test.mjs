// Parity and contract tests for Loop's single MCP surface registry, initialize metadata,
// git worktree build identity, and /health?detail=1 surface reporting.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { LoopStore } from '../lib/store.mjs';
import { Vault } from '../lib/vault.mjs';
import { handleMcpRequest } from '../lib/mcp-server.mjs';
import { readGitHeadInfo, readServerBuildInfo } from '../lib/release.mjs';
import {
  BUILTIN_LOOP_TOOLS,
  HANDOFF_ACTIONS,
  HANDOFF_REGISTRY,
  INSPECT_REGISTRY,
  INSPECT_TYPES,
  SEARCH_REGISTRY,
  SEARCH_TYPES,
  WRITE_ACTIONS,
  WRITE_PUBLIC_TYPES,
  WRITE_REGISTRY,
  describeBuiltinSurface,
} from '../lib/mcp/surface-registry.mjs';
import { closeWorkspaceDbsInDir } from '../lib/storage/workspace-db.mjs';
import { startServer } from '../server.mjs';

async function tempDir(t, prefix = 'loop-surface-test-') {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(async () => {
    closeWorkspaceDbsInDir(dir);
    await rm(dir, { recursive: true, force: true });
  });
  return dir;
}

function replyText(rpcRes) {
  return (rpcRes?.result?.content || []).map((c) => c?.text || '').join('\n');
}

test('tools/list, initialize _meta.loop.surface, and live handlers match the single registry', async (t) => {
  const dir = await tempDir(t);
  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  const sessionState = { baseProfile: 'all', project: null, closedAt: null };
  const serverBuildInfo = {
    version: '2.0.0+git.abcdef123456',
    mode: 'preview',
    commit: 'abcdef1234567890abcdef1234567890abcdef12',
    branch: 'mattsegura/loop-revamp',
    worktree: 'loop-revamp',
  };
  const mcpOpts = {
    ownerSession: true,
    serverVersion: serverBuildInfo.version,
    serverBuildInfo,
    projectSession: {
      read: () => sessionState,
      set: (project) => { sessionState.project = project; },
    },
  };

  const initRes = await handleMcpRequest(store, vault, null, {
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2025-11-25', clientInfo: { name: 'surface-test' } },
  }, mcpOpts);

  assert.equal(initRes.result.serverInfo.name, 'loop');
  assert.equal(initRes.result.serverInfo.version, serverBuildInfo.version);
  assert.equal(initRes.result.serverInfo.title, 'Loop (preview: loop-revamp)');
  assert.equal(initRes.result._meta.loop.mode, 'preview');
  assert.equal(initRes.result._meta.loop.worktree, 'loop-revamp');
  assert.equal(initRes.result._meta.loop.branch, 'mattsegura/loop-revamp');
  assert.equal(initRes.result._meta.loop.commit, serverBuildInfo.commit);

  const listRes = await handleMcpRequest(store, vault, null, {
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/list',
    params: {},
  }, mcpOpts);

  const listedTools = listRes.result.tools;
  const byName = new Map(listedTools.map((tool) => [tool.name, tool]));
  assert.deepEqual([...byName.keys()], [...BUILTIN_LOOP_TOOLS]);

  const searchEnum = byName.get('loop__search').inputSchema.properties.type.enum;
  const inspectEnum = byName.get('loop__inspect').inputSchema.properties.type.enum;
  const writeTypeEnum = byName.get('loop__write').inputSchema.properties.type.enum;
  const writeActionEnum = byName.get('loop__write').inputSchema.properties.action.enum;
  const handoffActionEnum = byName.get('loop__handoff').inputSchema.properties.action.enum;

  assert.deepEqual(searchEnum, [...SEARCH_TYPES]);
  assert.deepEqual(inspectEnum, [...INSPECT_TYPES]);
  assert.deepEqual(writeTypeEnum, [...WRITE_PUBLIC_TYPES]);
  assert.deepEqual(writeActionEnum, [...WRITE_ACTIONS]);
  assert.deepEqual(handoffActionEnum, [...HANDOFF_ACTIONS]);

  const surface = initRes.result._meta.loop.surface;
  assert.deepEqual(surface.tools, [...BUILTIN_LOOP_TOOLS]);
  assert.deepEqual(surface.search, [...SEARCH_TYPES]);
  assert.deepEqual(surface.inspect, [...INSPECT_TYPES]);
  assert.deepEqual(Object.keys(surface.write), [...WRITE_PUBLIC_TYPES]);
  for (const type of WRITE_PUBLIC_TYPES) {
    assert.deepEqual(surface.write[type], [...WRITE_REGISTRY[type].actions]);
  }
  assert.deepEqual(surface.handoff, [...HANDOFF_ACTIONS]);

  // Every advertised loop__search type resolves to a real handler.
  for (const type of searchEnum) {
    assert.ok(Object.hasOwn(SEARCH_REGISTRY, type), `search type "${type}" missing from SEARCH_REGISTRY`);
    const res = await handleMcpRequest(store, vault, null, {
      jsonrpc: '2.0',
      id: `search-${type}`,
      method: 'tools/call',
      params: { name: 'loop__search', arguments: { type } },
    }, mcpOpts);
    assert.doesNotMatch(replyText(res), /Invalid search type/i, `search type "${type}" has no handler`);
  }

  // Every advertised loop__inspect type resolves to a real handler.
  for (const type of inspectEnum) {
    assert.ok(Object.hasOwn(INSPECT_REGISTRY, type), `inspect type "${type}" missing from INSPECT_REGISTRY`);
    const res = await handleMcpRequest(store, vault, null, {
      jsonrpc: '2.0',
      id: `inspect-${type}`,
      method: 'tools/call',
      params: { name: 'loop__inspect', arguments: { type, id: 'nonexistent-probe' } },
    }, mcpOpts);
    assert.doesNotMatch(replyText(res), /Invalid inspect type/i, `inspect type "${type}" has no handler`);
  }

  // Every advertised loop__write (type, action) resolves to a real handler (never "Invalid save type" or "Invalid action").
  for (const [type, actions] of Object.entries(surface.write)) {
    for (const action of actions) {
      const res = await handleMcpRequest(store, vault, null, {
        jsonrpc: '2.0',
        id: `write-${type}-${action}`,
        method: 'tools/call',
        params: {
          name: 'loop__write',
          arguments: {
            type,
            action,
            id: 'nonexistent-probe',
          },
        },
      }, mcpOpts);
      const text = replyText(res);
      assert.doesNotMatch(text, /Invalid save type/i, `write type "${type}" has no handler`);
      assert.doesNotMatch(text, /Invalid action/i, `write (${type}, ${action}) has no handler`);
      assert.doesNotMatch(text, /is not supported for type|is only supported for type/i, `write (${type}, ${action}) rejected as unsupported`);
    }
  }

  // Every advertised loop__handoff action resolves to a real handler.
  for (const action of handoffActionEnum) {
    assert.ok(Object.hasOwn(HANDOFF_REGISTRY, action), `handoff action "${action}" missing from HANDOFF_REGISTRY`);
    const res = await handleMcpRequest(store, vault, null, {
      jsonrpc: '2.0',
      id: `handoff-${action}`,
      method: 'tools/call',
      params: {
        name: 'loop__handoff',
        arguments: {
          action,
          ...(action === 'capture_secret' ? { secretType: 'api_key', id: 'Probe key' } : {}),
          ...(action === 'owner_link' ? { topic: 'people' } : {}),
        },
      },
    }, mcpOpts);
    assert.doesNotMatch(replyText(res), /Invalid handoff action/i, `handoff action "${action}" has no handler`);
  }

  // Removed legacy subsystems stay absent from surface and rejected by handlers.
  for (const removed of ['schedules', 'tasks', 'saved', 'files']) {
    assert.ok(!surface.search.includes(removed), `removed search type "${removed}" leaked into surface`);
    const res = await handleMcpRequest(store, vault, null, {
      jsonrpc: '2.0',
      id: `removed-search-${removed}`,
      method: 'tools/call',
      params: { name: 'loop__search', arguments: { type: removed } },
    }, mcpOpts);
    assert.match(replyText(res), /Invalid search type/i);
  }
  for (const removed of ['schedule', 'task', 'saved', 'file', 'dream', 'doctor']) {
    assert.ok(!surface.inspect.includes(removed), `removed inspect type "${removed}" leaked into surface`);
    const res = await handleMcpRequest(store, vault, null, {
      jsonrpc: '2.0',
      id: `removed-inspect-${removed}`,
      method: 'tools/call',
      params: { name: 'loop__inspect', arguments: { type: removed, id: 'x' } },
    }, mcpOpts);
    assert.match(replyText(res), /Invalid inspect type/i);
  }
});

test('initialize _meta.loop.surface reflects caller module restrictions identically to tools/list', async (t) => {
  const dir = await tempDir(t);
  const store = new LoopStore(dir);
  const vault = new Vault(dir);
  const restrictedOpts = {
    agent: {
      id: 'agent-restricted',
      name: 'Scoped Agent',
      canManage: false,
      memoryAccess: 'read_write',
      memoryEnabled: true,
      modules: { memory: false },
    },
  };

  const initRes = await handleMcpRequest(store, vault, null, {
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2025-11-25' },
  }, restrictedOpts);
  const listRes = await handleMcpRequest(store, vault, null, {
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/list',
    params: {},
  }, restrictedOpts);

  const byName = new Map(listRes.result.tools.map((tool) => [tool.name, tool]));
  const surface = initRes.result._meta.loop.surface;
  assert.deepEqual(surface.tools, [...byName.keys()]);
  assert.deepEqual(surface.search, byName.get('loop__search').inputSchema.properties.type.enum);
  assert.deepEqual(surface.inspect, byName.get('loop__inspect').inputSchema.properties.type.enum);
  assert.ok(!surface.search.includes('memory'));
  assert.ok(!surface.inspect.includes('memory'));
});

test('readGitHeadInfo and readServerBuildInfo resolve git worktree .git files and preview mode', async (t) => {
  const root = await tempDir(t, 'loop-git-worktree-');
  const commonGitDir = path.join(root, 'main-repo', '.git');
  const worktreeGitDir = path.join(commonGitDir, 'worktrees', 'demo-wt');
  const worktreeDir = path.join(root, 'demo-wt');
  const sha = '1234567890abcdef1234567890abcdef12345678';

  await mkdir(path.join(commonGitDir, 'refs', 'heads', 'feat'), { recursive: true });
  await mkdir(worktreeGitDir, { recursive: true });
  await mkdir(worktreeDir, { recursive: true });
  await writeFile(path.join(worktreeDir, 'package.json'), JSON.stringify({ version: '2.5.0' }));
  await writeFile(path.join(worktreeDir, '.git'), `gitdir: ${worktreeGitDir}\n`);
  await writeFile(path.join(worktreeGitDir, 'commondir'), '../..\n');
  await writeFile(path.join(worktreeGitDir, 'HEAD'), 'ref: refs/heads/feat/surface-check\n');
  await writeFile(path.join(commonGitDir, 'refs', 'heads', 'feat', 'surface-check'), `${sha}\n`);

  const git = readGitHeadInfo(worktreeDir);
  assert.equal(git.commit, sha);
  assert.equal(git.branch, 'feat/surface-check');

  const build = readServerBuildInfo(worktreeDir, {
    LOOP_PREVIEW: '1',
    LOOP_PREVIEW_WORKTREE: 'demo-wt',
  }, { hosted: true });
  assert.equal(build.mode, 'preview');
  assert.equal(build.worktree, 'demo-wt');
  assert.equal(build.branch, 'feat/surface-check');
  assert.equal(build.commit, sha);
  assert.equal(build.version, `2.5.0+git.${sha.slice(0, 12)}`);
});

test('/health?detail=1 exposes build mode and surface while plain /health stays compact', async (t) => {
  const dir = await tempDir(t);
  const srv = await startServer({
    port: 0,
    dataDir: dir,
    authMode: 'local-test',
    hosted: false,
    detectLocalAgents: false,
    autoSync: false,
    billingEnv: {},
  });
  t.after(() => srv.close());

  const plain = await (await fetch(`http://127.0.0.1:${srv.port}/health`)).json();
  assert.deepEqual(
    { ...plain, version: typeof plain.version },
    { app: 'loop-hub', ok: true, service: 'loop', version: 'string' },
  );

  const detail = await (await fetch(`http://127.0.0.1:${srv.port}/health?detail=1`)).json();
  assert.equal(detail.ok, true);
  assert.equal(detail.mode, 'local');
  assert.deepEqual(
    detail.surface,
    describeBuiltinSurface({ hostTools: ['loop_host__discover', 'loop_host__import'] }),
  );
  assert.ok(!detail.surface.search.includes('schedules'));
  assert.ok(!detail.surface.search.includes('tasks'));
});
