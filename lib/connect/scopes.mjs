// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Capability glob matching used by peer ACLs and approval rules.

function escapeRegex(str) {
  return String(str).replace(/[.+?^${}()|[\]\\]/g, '\\$&');
}

/** Matches a glob pattern (`*` wildcard, case-insensitive) against a string value. */
export function matchesGlobPattern(pattern, value) {
  const pat = String(pattern || '').trim().toLowerCase();
  const val = String(value || '').trim().toLowerCase();
  if (!pat || !val) return false;
  if (pat === '*') return true;
  const re = new RegExp(`^${pat.split('*').map(escapeRegex).join('.*')}$`);
  return re.test(val);
}

/** Matches a capability pattern against `{ target, capabilityId, serviceId }` or a string target. */
export function matchesCapabilityPattern(pattern, item) {
  const pat = String(pattern || '').trim();
  if (!pat) return false;
  if (pat === '*') return true;
  const target = typeof item === 'string' ? item : String(item?.target || '');
  const capId = typeof item === 'string' ? item : String(item?.capabilityId || '');
  const svcId = typeof item === 'string' ? '' : String(item?.serviceId || '');

  if (target && matchesGlobPattern(pat, target)) return true;
  if (capId && matchesGlobPattern(pat, capId)) return true;
  if (svcId && !pat.includes('/') && matchesGlobPattern(pat, svcId)) return true;
  return false;
}
