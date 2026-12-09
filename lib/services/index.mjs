// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Service role registry for Loop (gateway, web, worker, cron).

export const ALL_SERVICES = Object.freeze(['gateway', 'web', 'worker', 'cron']);
export const DEFAULT_LOCAL_SERVICES = Object.freeze(['gateway', 'web', 'worker', 'cron']);
export const MINIMAL_LOCAL_SERVICES = Object.freeze(['gateway', 'web', 'cron']);
export const CLOUD_GATEWAY_SERVICES = Object.freeze(['gateway', 'web']);
export const CLOUD_WORKER_SERVICES = Object.freeze(['worker', 'cron']);

const VALID_SERVICE_SET = new Set(ALL_SERVICES);

const SERVICE_DESCRIPTORS = Object.freeze({
  gateway: Object.freeze({ name: 'gateway', description: 'MCP gateway and upstream connections', start: async () => {}, stop: async () => {} }),
  web: Object.freeze({ name: 'web', description: 'Web dashboard and REST API', start: async () => {}, stop: async () => {} }),
  worker: Object.freeze({ name: 'worker', description: 'Background index and sync tasks', start: async () => {}, stop: async () => {} }),
  cron: Object.freeze({ name: 'cron', description: 'Housekeeping timers', start: async () => {}, stop: async () => {} }),
});

export const serviceLoaders = Object.freeze({
  gateway: async () => SERVICE_DESCRIPTORS.gateway,
  web: async () => SERVICE_DESCRIPTORS.web,
  worker: async () => SERVICE_DESCRIPTORS.worker,
  cron: async () => SERVICE_DESCRIPTORS.cron,
});

function addServiceToken(selected, rawToken) {
  if (typeof rawToken !== 'string') {
    throw new Error(`Invalid Loop service name "${String(rawToken)}". Valid services: ${ALL_SERVICES.join(', ')}.`);
  }
  const token = rawToken.trim().toLowerCase();
  if (!token) {
    throw new Error(`Invalid empty Loop service name. Valid services: ${ALL_SERVICES.join(', ')}.`);
  }
  if (token === 'all') {
    for (const service of ALL_SERVICES) selected.add(service);
    return;
  }
  if (token === 'editorial') return;
  if (!VALID_SERVICE_SET.has(token)) {
    throw new Error(`Unknown Loop service "${token}". Valid services: ${ALL_SERVICES.join(', ')}.`);
  }
  selected.add(token);
}

export function parseEnabledServices(raw = process.env.LOOP_SERVICES) {
  if (raw === undefined || raw === null) return new Set(ALL_SERVICES);
  if (raw instanceof Set || Array.isArray(raw)) {
    const selected = new Set();
    for (const item of raw) addServiceToken(selected, item);
    return new Set(ALL_SERVICES.filter((name) => selected.has(name)));
  }
  if (typeof raw !== 'string') {
    throw new Error(`Invalid LOOP_SERVICES value: expected a comma-separated string, array, or Set. Valid services: ${ALL_SERVICES.join(', ')}.`);
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.toLowerCase() === 'all') return new Set(ALL_SERVICES);
  const parts = trimmed.split(',').map((part) => part.trim()).filter((part) => part.length > 0);
  if (parts.length === 0) {
    throw new Error(`LOOP_SERVICES must specify at least one valid service role or "all". Valid services: ${ALL_SERVICES.join(', ')}.`);
  }
  const selected = new Set();
  for (const part of parts) addServiceToken(selected, part);
  return new Set(ALL_SERVICES.filter((name) => selected.has(name)));
}

export async function loadEnabledServices(enabledSet = parseEnabledServices(), { loaders = serviceLoaders } = {}) {
  const normalized = parseEnabledServices(enabledSet);
  const names = ALL_SERVICES.filter((name) => normalized.has(name));
  const entries = await Promise.all(
    names.map(async (name) => {
      const loader = loaders && Object.hasOwn(loaders, name) ? loaders[name] : null;
      if (typeof loader !== 'function') throw new Error(`Missing service loader for "${name}".`);
      const mod = await loader();
      const source = mod?.default && typeof mod.default === 'object' ? mod.default : mod;
      if (!source || typeof source !== 'object' || typeof source.start !== 'function' || typeof source.stop !== 'function') {
        throw new Error(`Service module "${name}" must export start(ctx) and stop(ctx) functions.`);
      }
      const exportedName = typeof source.name === 'string' && source.name.trim() ? source.name.trim() : name;
      if (exportedName !== name) throw new Error(`Service module "${name}" exported mismatched name "${exportedName}".`);
      return [name, Object.freeze({ name: exportedName, description: String(source.description || ''), start: source.start, stop: source.stop })];
    }),
  );
  return new Map(entries);
}
