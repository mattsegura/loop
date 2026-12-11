// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Host-name classification shared by the Loop Connect kernel and the gateway's
// outbound policy. Pure functions with no Loop imports, so the kernel can use them
// without loading the outbound HTTP policy (and its OAuth dependencies).

import { isIPv4 } from 'node:net';

function extractHostname(value) {
  if (value instanceof URL) return value.hostname.toLowerCase();
  const raw = typeof value === 'string' ? value.trim() : '';
  if (!raw) return '';
  if (raw.includes('://')) {
    try {
      return new URL(raw).hostname.toLowerCase();
    } catch {
      return '';
    }
  }
  return raw.toLowerCase();
}

export function stripBrackets(hostname) {
  return hostname.startsWith('[') && hostname.endsWith(']')
    ? hostname.slice(1, -1)
    : hostname;
}

export function canonicalizeHost(value) {
  const host = extractHostname(value);
  if (!host) return '';
  const bare = stripBrackets(host);
  if (bare.includes(':')) {
    try {
      return stripBrackets(new URL(`http://[${bare}]`).hostname.toLowerCase());
    } catch {
      return bare;
    }
  }
  return bare;
}

export function isLoopbackHostname(value) {
  const bare = canonicalizeHost(value);
  if (!bare) return false;
  if (bare === 'localhost' || bare === 'localhost.' || bare.endsWith('.localhost') || bare.endsWith('.localhost.')) {
    return true;
  }
  if (isIPv4(bare) && bare.startsWith('127.')) return true;
  if (bare === '::1' || bare === '0:0:0:0:0:0:0:1') return true;
  if (/^::ffff:127\.\d+\.\d+\.\d+$/.test(bare)) return true;
  if (/^::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4}$/.test(bare)) return true;
  return false;
}
