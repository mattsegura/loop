// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Checks whether a discovered tool on a connection is enabled under its allowedTools / disabledTools lists.
// Dependency-free leaf module so domain helpers do not create circular imports with lib/store.mjs.

export function isToolEnabled(conn, toolName) {
  if (Array.isArray(conn?.allowedTools) && conn.allowedTools.length > 0) {
    if (!conn.allowedTools.includes(toolName)) return false;
  }
  return !Array.isArray(conn?.disabledTools) || !conn.disabledTools.includes(toolName);
}
