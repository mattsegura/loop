// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Where an account (one Connection record) runs, for the owner's dashboard: on a computer (shown by the
// name of that computer) or on Loop. Also its kind (MCP server, API or app sign-in) and where Loop found
// it. Read only: nothing here changes a record, and agents never see these fields.
//
// Place rules, for a hosted (personal) workspace:
//   computer: a stdio program that is not homed in Loop Cloud; a relay connection (it runs on that paired
//             device); an http/sse connection to a loopback address (localhost, 127.0.0.1, ::1).
//   loop:     everything else.
// For a Loop that is not hosted (legacy mode, the local device workspace) the hub itself runs on this
// computer, and only agents on this computer reach it (`hubOnComputer`):
//   loop:     a cloud route (isCloudRouteConnection); it runs in Loop Cloud.
//   computer: everything else, named after this computer (a relay connection: after its device).

import { execFile } from 'node:child_process';
import os from 'node:os';
import { copyToLoopRefusal, isCloudRouteConnection, isRelayConnection, parseRelayUrl } from './loop-connect.mjs';
import { isLoopbackHost } from './mcp-oauth.mjs';
import { isApiTransport } from './transports.mjs';

let computerName = null;
let hostFallback = null;

function hostnameName() {
  if (hostFallback) return hostFallback;
  let name = '';
  try {
    name = String(os.hostname() || '').replace(/\.local\.?$/i, '').trim();
  } catch {
    name = '';
  }
  hostFallback = name.slice(0, 80) || 'This computer';
  return hostFallback;
}

// The name of the computer that runs this server: the macOS computer name, else the host name without
// ".local". Read once (in the background, when this module loads) and kept. Never throws.
export function thisComputerName() {
  return computerName || hostnameName();
}

if (process.platform === 'darwin' && process.env.NODE_TEST_CONTEXT === undefined) {
  try {
    execFile('/usr/sbin/scutil', ['--get', 'ComputerName'], { timeout: 3000 }, (err, stdout) => {
      const name = !err ? String(stdout || '').replace(/[\x00-\x1f\x7f]+/g, ' ').trim().slice(0, 80) : '';
      if (name) computerName = name;
    });
  } catch {
    // The host name stays.
  }
}

// "mcp" for an MCP server (stdio, http, sse), "api" for a web API (rest, openapi, graphql), "app" for an
// app of a hub (Composio, treg).
export function connectionKind(conn) {
  const transport = String(conn?.transport || (conn?.command ? 'stdio' : 'http')).toLowerCase();
  if (transport === 'hub') return 'app';
  if (isApiTransport(transport)) return 'api';
  return 'mcp';
}

// Where Loop found the account (an agent's own settings), without the time: { agent, path } or null.
export function connectionSourceView(conn) {
  const src = conn?.source;
  if (!src || typeof src !== 'object' || typeof src.agent !== 'string' || !src.agent) return null;
  return { agent: src.agent, path: typeof src.path === 'string' && src.path ? src.path : null };
}

function isLoopbackUrl(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return false;
  try {
    return isLoopbackHost(new URL(raw.trim()).hostname);
  } catch {
    return false;
  }
}

// The computers by id. `copies` (on the same map): the id of each copy on Loop of an account of a computer, with
// the account that it is the copy of ({ deviceId, connId, computer, online }).
function deviceIndex(devices) {
  const byId = new Map();
  byId.copies = new Map();
  for (const d of Array.isArray(devices) ? devices : []) {
    if (!d || typeof d.id !== 'string') continue;
    byId.set(d.id.toLowerCase(), d);
    const accounts = d.accounts && typeof d.accounts === 'object' ? d.accounts : {};
    for (const [connId, facts] of Object.entries(accounts)) {
      if (typeof facts?.twin !== 'string' || !facts.twin) continue;
      byId.copies.set(facts.twin, {
        deviceId: d.id,
        connId,
        computer: String(d.name || 'A computer').slice(0, 80),
        online: d.online !== false,
      });
    }
  }
  return byId;
}

// What an account of a computer is on that computer, as the page's kind: a program there is an MCP server.
const COMPUTER_KIND_AS_PAGE_KIND = { program: 'mcp', mcp: 'mcp', api: 'api', app: 'app' };

// For the Loop that keeps the records of the computers (it gives `devices`):
//   an account of a computer (a relay record):
//     { kind, source, computerAccount: { deviceId, connId, kind, shared, copyOnLoop, canCopy, address } }
//       kind      what it is on its computer: "program" | "mcp" | "api" | "app" (null: Loop does not know)
//       shared    the switch of the computer, "Other computers can use its accounts"
//       copyOnLoop  the id of its copy on Loop, or null
//       canCopy   Loop can ask the computer for a copy: an account with a web address. A program runs on its
//                 computer, and an app of a hub signs in there.
//   a connection of Loop that is the copy of such an account: { copyOf: { deviceId, connId, computer, online } }
// Else {}. Read only.
export function computerAccountFields(conn, { byId = null } = {}) {
  if (!byId || typeof byId.get !== 'function') return {};
  if (!isRelayConnection(conn)) {
    const copyOf = byId.copies?.get(conn?.id) || null;
    return copyOf ? { copyOf } : {};
  }
  const parsed = parseRelayUrl(conn.url);
  const device = parsed ? byId.get(parsed.deviceId) : null;
  if (!parsed || !device) return {};
  const facts = device.accounts && typeof device.accounts === 'object' ? device.accounts[parsed.connId] : null;
  const kind = facts && Object.hasOwn(COMPUTER_KIND_AS_PAGE_KIND, facts.kind) ? facts.kind : null;
  const source = facts?.source && typeof facts.source === 'object' && typeof facts.source.agent === 'string' && facts.source.agent
    ? { agent: facts.source.agent, path: typeof facts.source.path === 'string' && facts.source.path ? facts.source.path : null }
    : null;
  return {
    ...(kind ? { kind: COMPUTER_KIND_AS_PAGE_KIND[kind] } : {}),
    ...(source ? { source } : {}),
    computerAccount: {
      deviceId: parsed.deviceId,
      connId: parsed.connId,
      kind,
      shared: device.shareAccounts !== false,
      copyOnLoop: typeof facts?.twin === 'string' && facts.twin ? facts.twin : null,
      canCopy: kind === 'mcp' || kind === 'api',
      address: typeof facts?.address === 'string' && facts.address ? facts.address : null,
    },
  };
}

// The name a relay record carries for its device: "<name> (<device>)".
function deviceNameFromRecordName(name) {
  const m = /\(([^()]{1,80})\)\s*$/.exec(String(name || ''));
  return m ? m[1].trim() : '';
}

// { place, placeName, placeOnline } of one account.
// `serverComputer`: this server runs on a computer of the owner (a local Loop, or hosted mode on the
// owner's own computer); a stdio program or a loopback address then runs on this computer.
// `devices`: the paired devices Loop knows ([{ id, name, online }]), for a relay connection.
// `hubOnComputer`: this Loop is not hosted (legacy mode or the local device workspace).
export function connectionPlace(conn, { serverComputer = true, hubOnComputer = false, devices = null, byId = null } = {}) {
  const index = byId || deviceIndex(devices);
  if (hubOnComputer && isCloudRouteConnection(conn)) {
    return { place: 'loop', placeName: 'Loop', placeOnline: true };
  }
  if (isRelayConnection(conn)) {
    const parsed = parseRelayUrl(conn.url);
    const device = parsed ? index.get(parsed.deviceId) : null;
    const name = (device && typeof device.name === 'string' && device.name.trim())
      || deviceNameFromRecordName(conn.name)
      || 'Paired computer';
    return {
      place: 'computer',
      placeName: name.slice(0, 80),
      // Only a device that Loop knows and that is not connected counts as offline.
      placeOnline: device && device.online === false ? false : true,
    };
  }
  if (hubOnComputer) {
    return { place: 'computer', placeName: thisComputerName(), placeOnline: true };
  }
  const transport = String(conn?.transport || (conn?.command ? 'stdio' : 'http')).toLowerCase();
  const onComputer = (transport === 'stdio' && conn?.home !== 'cloud')
    || ((transport === 'http' || transport === 'sse') && isLoopbackUrl(conn?.url));
  if (onComputer) {
    return {
      place: 'computer',
      placeName: serverComputer ? thisComputerName() : 'This computer',
      placeOnline: true,
    };
  }
  return { place: 'loop', placeName: 'Loop', placeOnline: true };
}

// Could Copy on Loop run for this account now? `cloudLinked`: this Loop is not hosted and is linked to
// Loop Cloud (LoopConnectClient.canCopyToCloud). No network call.
export function canCopyToLoop(conn, { cloudLinked = false } = {}) {
  return cloudLinked === true && copyToLoopRefusal(conn) === null;
}

// The dashboard fields of one account: kind, place, placeName, placeOnline, source, canCopyToLoop. And, in the
// Loop that keeps the records of the computers: computerAccount or copyOf (computerAccountFields).
export function accountPlaceFields(conn, opts = {}) {
  const byId = opts.byId || (Array.isArray(opts.devices) ? deviceIndex(opts.devices) : null);
  return {
    kind: connectionKind(conn),
    ...connectionPlace(conn, byId ? { ...opts, byId } : opts),
    source: connectionSourceView(conn),
    canCopyToLoop: canCopyToLoop(conn, opts),
    ...computerAccountFields(conn, { byId }),
  };
}

// For many accounts at once: index the devices one time.
export function accountPlaceDescriber({ serverComputer = true, hubOnComputer = false, cloudLinked = false, devices = null } = {}) {
  const byId = deviceIndex(devices);
  return (conn) => accountPlaceFields(conn, { serverComputer, hubOnComputer, cloudLinked, byId });
}
