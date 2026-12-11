// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
import { ClientFactory, DefaultAgentCardResolver, JsonRpcTransportFactory } from '@a2a-js/sdk/client';
import { LegacyRestTransportHandler } from '@a2a-js/sdk/compat/v0_3/server';

const legacyCompat = { enabled: true };
const resolver = new DefaultAgentCardResolver({ legacyCompat });
const factory = new ClientFactory({ transports: [new JsonRpcTransportFactory({ legacyCompat })] });

export async function readA2aEndpoint(url, timeoutMs = 5_000) {
  const base = new URL(url);
  const root = base.pathname.replace(/\/$/, '');
  const cardUrls = /\.json$/i.test(base.pathname) ? [base] : [
    new URL(root + '/.well-known/agent-card.json', base),
    new URL(root + '/.well-known/agent.json', base),
  ];
  for (const cardUrl of cardUrls) {
    const res = await fetch(cardUrl, { headers: { 'A2A-Version': '1.0' }, signal: AbortSignal.timeout(timeoutMs) });
    if (res.status === 404 && cardUrl !== cardUrls.at(-1)) continue;
    if (!res.ok) throw new Error(`A2A card at ${cardUrl} returned HTTP ${res.status}.`);
    const card = await res.json();
    if (!card?.name) throw new Error(`Missing agent name in the A2A card at ${cardUrl}.`);
    const normalized = resolver.normalizeAgentCard(card);
    const rpc = normalized.supportedInterfaces?.find((i) => i.protocolBinding?.toUpperCase() === 'JSONRPC'
      && (i.protocolVersion === '1.0' || /^0\.3(?:\.|$)/.test(i.protocolVersion)));
    if (!rpc?.url || !/^https?:\/\//i.test(rpc.url)) {
      throw new Error('The A2A card must advertise an HTTP(S) JSON-RPC endpoint for A2A 0.3 or 1.0.');
    }
    const client = await factory.createFromAgentCard({ ...normalized, supportedInterfaces: [rpc] });
    // Keep Loop's existing Message / Task result shape while the SDK handles wire-version differences.
    const operations = new LegacyRestTransportHandler({
      sendMessage: (request) => client.sendMessage(request),
      getTask: (request) => client.getTask(request),
    });
    return { card, cardUrl: String(cardUrl), rpc, operations };
  }
}
