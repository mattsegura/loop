// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Loop MCP Gateway server — clean facade over modular handlers under lib/mcp/handlers/.
// Streamlined 4-tool universal surface (loop__search, loop__inspect, loop__run, loop__save),
// configurable policy & approval engine, typed Vault masking, and bundled workflow skills.

import {
  buildSafeToolMap,
  countEnabledToolsForProfile,
  estimateToolsSchemaBytes,
  mapWithConcurrency,
  rpcError,
  textResult,
} from './mcp/tool-naming.mjs';
import { resolveAccess } from './mcp/access-control.mjs';
import { connectionAuthInfo, isTokenRejected } from './mcp/sign-in.mjs';
import { runLentTool } from './mcp/execution-gateway.mjs';
import {
  findWorkspaceProjects,
  isCatalogDiscoveryTool,
  matchProject,
} from './mcp/handlers/shared.mjs';
import { handleSearch } from './mcp/handlers/search.mjs';
import { handleInspect } from './mcp/handlers/inspect.mjs';
import { handleRun } from './mcp/handlers/run.mjs';
import { handleSave as handleSaveEntity } from './mcp/handlers/save.mjs';
import { createJsonRpcDispatcher } from './mcp/handlers/jsonrpc.mjs';

export {
  buildSafeToolMap,
  connectionAuthInfo,
  countEnabledToolsForProfile,
  estimateToolsSchemaBytes,
  findWorkspaceProjects,
  isCatalogDiscoveryTool,
  isTokenRejected,
  mapWithConcurrency,
  matchProject,
  resolveAccess,
  rpcError,
  runLentTool,
};

// Facade save entrypoint: validates the top-level save envelope and delegates entity writes
// to the decomposed per-entity handlers in lib/mcp/handlers/save.mjs.
async function handleSave({
  args,
  ...rest
}) {
  if (args?.category !== undefined && typeof args.category !== 'string') {
    return textResult('category must be a string.', true);
  }
  if (args?.id !== undefined && typeof args.id !== 'string') {
    return textResult('id must be a string.', true);
  }
  const data = args?.data && typeof args.data === 'object' && !Array.isArray(args.data) ? args.data : {};
  // Inspect common envelope fields before delegating so cross-entity metadata is normalized once.
  const envelope = {
    hasDataId: typeof data.id === 'string' && data.id.trim().length > 0,
    hasProjects: data.projects !== undefined,
    hasProfiles: data.profiles !== undefined,
    hasApproval: data.approval !== undefined,
    hasSupersedes: data.supersedes !== undefined,
    hasUnlink: data.unlink !== undefined,
    hasRefresh: data.refresh !== undefined,
    hasKey: typeof data.key === 'string' && data.key.trim().length > 0,
    hasMarkdown: data.markdown !== undefined,
    hasDescription: data.description !== undefined,
    hasProjectLabel: typeof data.project === 'string' && data.project.trim().length > 0,
    hasScope: typeof data.scope === 'string' && data.scope.trim().length > 0,
    hasValue: Object.hasOwn(data, 'value') && data.value !== undefined && data.value !== null,
    hasAutoRecall: typeof data.autoRecall === 'boolean',
  };
  return handleSaveEntity({ ...rest, args, _envelope: envelope });
}

const dispatcher = createJsonRpcDispatcher({
  handleSearch,
  handleInspect,
  handleRun,
  handleSave,
});

export function handleMcpRequest(store, vault, pool, msg, options = {}) {
  return dispatcher.handleMcpRequest(store, vault, pool, msg, options);
}
