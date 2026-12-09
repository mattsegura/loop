// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Small helpers that the API modules share (lib/yaml-spec.mjs, lib/openapi-compile.mjs, lib/api-import.mjs,
// lib/api-transports.mjs). This file imports none of them, so there is no import cycle.

export function apiError(message, status = 400, code = 'API_TRANSPORT_ERROR') {
  return Object.assign(new Error(message), { status, code });
}

// The status of the HTTP response of an API call, as a property of the tool result that JSON does not show.
// Read it as result[API_HTTP_STATUS]; Symbol.for gives the same key to a module that does not import this file.
export const API_HTTP_STATUS = Symbol.for('loop.api.httpStatus');

const ENCODED_VAULT_PLACEHOLDER_RE = /%7[Bb]%7[Bb]vault(?:%3[Aa]|:)([A-Za-z0-9_.-]{1,100})%7[Dd]%7[Dd]/g;

export function normalizeEncodedVaultRefs(text) {
  return String(text || '').replace(ENCODED_VAULT_PLACEHOLDER_RE, '{{vault:$1}}');
}
