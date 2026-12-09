// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Deterministic workspace identifier derived from an authenticated issuer + userId pair.
import { createHash } from 'node:crypto';

export const workspaceId = ({ issuer, userId }) =>
  createHash('sha256').update(JSON.stringify([issuer, userId])).digest('hex');
