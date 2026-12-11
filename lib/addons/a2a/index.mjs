// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Built-in Layer 1 Add-On: Agent-to-Agent (A2A) Bridge (`a2a`).
//
// Works in two modes using ONLY LoopExtensionAPI:
//   1. Proxy mode (`config.url` set): proxies an existing local A2A agent server
//      (`/.well-known/agent-card.json` + JSON-RPC) over LoopNet HTTP streams.
//   2. Native mailbox mode (`config.url` empty): hosts an in-memory A2A task endpoint
//      (`/.well-known/agent-card.json`, `message/send`, `tasks/send`, `tasks/get`) so
//      agents on paired machines can immediately exchange structured A2A tasks.

import { randomUUID } from 'node:crypto';
import { readA2aEndpoint } from './upstream.mjs';

const MAX_TASKS = 500;

function extractPromptText(params) {
  const parts = params?.message?.parts;
  if (Array.isArray(parts)) {
    return parts
      .map((p) => (typeof p?.text === 'string' ? p.text : p?.data ? JSON.stringify(p.data) : ''))
      .filter(Boolean)
      .join('\n');
  }
  if (typeof params?.text === 'string') return params.text;
  if (typeof params?.prompt === 'string') return params.prompt;
  return JSON.stringify(params || {});
}

function normalizeA2aAgents(config) {
  const list = [];
  if (Array.isArray(config?.agents) && config.agents.length > 0) {
    for (const a of config.agents) {
      if (a && typeof a === 'object') list.push(a);
    }
    return list;
  }
  list.push({
    name: config?.name || 'local',
    url: config?.url || '',
    agentName: config?.agentName,
    description: config?.description,
    skills: config?.skills,
    remoteAccess: config?.remoteAccess,
  });
  return list;
}

export default async function setupA2aAddon(loop) {
  const agents = normalizeA2aAgents(loop.config);
  for (const agentSpec of agents) {
    registerSingleA2aAgent(loop, agentSpec);
  }
}

function registerSingleA2aAgent(loop, agentSpec) {
  const cleanName = String(agentSpec?.name || 'local').trim().toLowerCase().replace(/[^a-z0-9._-]+/g, '-') || 'local';
  const serviceId = `a2a.${cleanName}`;
  const upstreamUrl = String(agentSpec?.url || '').trim().replace(/\/+$/, '');
  const tasks = new Map();

  const buildLocalCard = () => ({
    name: agentSpec?.agentName || `Loop A2A (${cleanName})`,
    description: agentSpec?.description || `A2A agent running on ${loop.deviceId}`,
    url: `peer://${loop.deviceId}/${serviceId}`,
    version: '1.0.0',
    protocolVersion: '0.3.0',
    capabilities: { streaming: false, pushNotifications: false, stateTransitionHistory: true },
    defaultInputModes: ['text/plain', 'application/json'],
    defaultOutputModes: ['text/plain', 'application/json'],
    skills: Array.isArray(agentSpec?.skills) && agentSpec.skills.length
      ? agentSpec.skills
      : [{ id: 'general', name: 'General task relay', description: 'Accepts structured A2A tasks on this machine.' }],
  });

  const handleJsonRpc = async (body, headers = {}) => {
    const id = body?.id ?? 1;
    const method = String(body?.method || '');
    const params = body?.params && typeof body.params === 'object' ? body.params : {};

    if (upstreamUrl) {
      const { rpc } = await readA2aEndpoint(upstreamUrl);
      const resp = await fetch(rpc.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...(headers['a2a-version'] ? { 'a2a-version': headers['a2a-version'] } : {}) },
        body: JSON.stringify(body),
      });
      return resp.json();
    }

    if (method === 'message/send' || method === 'tasks/send') {
      const taskId = String(params.message?.taskId || params.id || randomUUID());
      const previous = tasks.get(taskId);
      const contextId = previous?.contextId || params.message?.contextId || randomUUID();
      const text = extractPromptText(params);
      const received = {
        ...(params.message || {}),
        kind: 'message',
        messageId: params.message?.messageId || randomUUID(),
        role: 'user',
        parts: params.message?.parts || [{ kind: 'text', text }],
        taskId,
        contextId,
      };
      const task = {
        kind: 'task',
        id: taskId,
        contextId,
        status: {
          state: 'submitted',
          timestamp: new Date().toISOString(),
          message: {
            kind: 'message',
            messageId: randomUUID(),
            role: 'agent',
            parts: [{ kind: 'text', text: 'The mailbox received your message. No worker is attached.' }],
            taskId,
            contextId,
          },
        },
        history: [...(previous?.history || []), received],
        metadata: params.metadata || previous?.metadata || {},
      };
      if (!previous && tasks.size >= MAX_TASKS) {
        tasks.delete(tasks.keys().next().value);
      }
      tasks.set(taskId, task);
      return { jsonrpc: '2.0', id, result: task };
    }

    if (method === 'tasks/get') {
      const task = tasks.get(String(params.id || ''));
      if (!task) {
        return { jsonrpc: '2.0', id, error: { code: -32001, message: `Task "${params.id}" not found.` } };
      }
      return { jsonrpc: '2.0', id, result: task };
    }

    return { jsonrpc: '2.0', id, error: { code: -32601, message: `Unsupported A2A method "${method}".` } };
  };

  loop.registerService({
    id: serviceId,
    protocol: 'http',
    description: agentSpec?.description || `A2A agent "${cleanName}"`,
    ...(agentSpec?.remoteAccess ? { remoteAccess: agentSpec.remoteAccess } : {}),
    healthCheck: async () => {
      if (!upstreamUrl) return { ok: true };
      await readA2aEndpoint(upstreamUrl);
      return { ok: true };
    },
    handleStream: async (req, res) => {
      if (req.method === 'GET' && (req.url === '/.well-known/agent-card.json' || req.url === '/.well-known/agent.json')) {
        if (upstreamUrl) {
          const { card, rpc } = await readA2aEndpoint(upstreamUrl);
          const peerUrl = `peer://${loop.deviceId}/${serviceId}`;
          // The Loop service forwards JSON-RPC. Advertise only routes it can serve.
          if (Array.isArray(card.supportedInterfaces)) {
            return res.json({ ...card, supportedInterfaces: [{ ...rpc, url: peerUrl }] });
          }
          return res.json({ ...card, url: peerUrl, preferredTransport: 'JSONRPC', additionalInterfaces: [] });
        }
        return res.json(buildLocalCard());
      }
      if (req.method === 'POST') {
        const rpcResp = await handleJsonRpc(req.json(), req.headers);
        return res.json(rpcResp);
      }
      return res.json({ ok: false, error: 'Unsupported A2A request.' }, 405);
    },
  });

  loop.registerCapability({
    id: `${serviceId}/card`,
    serviceId,
    summary: `Read the A2A Agent Card for "${cleanName}".`,
    remoteAccess: 'remote_auto',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    run: async () => {
      if (upstreamUrl) {
        return (await readA2aEndpoint(upstreamUrl)).card;
      }
      return buildLocalCard();
    },
  });

  loop.registerCapability({
    id: `${serviceId}/send`,
    serviceId,
    summary: `Send a task or message to A2A agent "${cleanName}".`,
    inputSchema: {
      type: 'object',
      properties: {
        message: { type: 'string', description: 'Task prompt or message to send to the A2A agent.' },
        taskId: { type: 'string', description: 'Optional task ID.' },
        metadata: { type: 'object', description: 'Optional structured metadata.' },
      },
      required: ['message'],
      additionalProperties: false,
    },
    run: async (args) => {
      const params = {
        message: {
          kind: 'message', role: 'user', messageId: randomUUID(),
          parts: [{ kind: 'text', text: args.message }],
          ...(args.taskId ? { taskId: args.taskId } : {}),
        },
        ...(args.metadata ? { metadata: args.metadata } : {}),
      };
      if (upstreamUrl) {
        const { operations } = await readA2aEndpoint(upstreamUrl);
        return operations.sendMessage(params, {});
      }
      const rpc = await handleJsonRpc({ jsonrpc: '2.0', id: 1, method: 'message/send', params });
      if (rpc.error) throw new Error(rpc.error.message || 'A2A call failed.');
      return rpc.result;
    },
  });

  loop.registerCapability({
    id: `${serviceId}/task`,
    serviceId,
    summary: `Check the status/result of an A2A task on "${cleanName}".`,
    inputSchema: {
      type: 'object',
      properties: {
        taskId: { type: 'string', description: 'Task ID returned by a2a/send.' },
      },
      required: ['taskId'],
      additionalProperties: false,
    },
    run: async (args) => {
      if (upstreamUrl) {
        const { operations } = await readA2aEndpoint(upstreamUrl);
        return operations.getTask(args.taskId, {});
      }
      const rpc = await handleJsonRpc({
        jsonrpc: '2.0',
        id: 1,
        method: 'tasks/get',
        params: { id: args.taskId },
      });
      if (rpc.error) throw new Error(rpc.error.message || 'Task lookup failed.');
      return rpc.result;
    },
  });
}
