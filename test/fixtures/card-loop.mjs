import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { AppSignIns } from '../../lib/app-sign-ins.mjs';
import { centsToday } from '../../lib/card-limit.mjs';
import { runUpstreamWithPolicy } from '../../lib/mcp/execution-gateway.mjs';
import { argBindingsOfCall } from '../../lib/secret-kinds.mjs';
import { sinkKey } from '../../lib/sink.mjs';
import { closeWorkspaceDb, workspaceDbPath } from '../../lib/storage/workspace-db.mjs';

const CARD = 'CORP_CARD';
const CARD_VALUE = '4242-4242-4242-4242';
const SHOP = Object.freeze({
  id: 'shop',
  name: 'Shop',
  enabled: true,
  transport: 'http',
  url: 'https://shop.example/mcp',
  tools: [
    { name: 'pay', annotations: { readOnlyHint: false, destructiveHint: false } },
    { name: 'quote', annotations: { readOnlyHint: true } },
  ],
});
const args = (amount) => ({ card: `{{vault:${CARD}}}`, amount });
const ok = () => ({ content: [{ type: 'text', text: '{"paid":true}' }] });

/**
 * A Loop with one card that pays up to $50 each day, and a service that does what `service.next` says.
 * `pay(amount, more)` is one call of an agent; `paid()` is what the card counts today, in dollars.
 * `resultSpill`: where Loop puts a large answer. `signIns: true`: the service can ask the owner for a sign-in.
 */
async function aLoop(t, { conn = SHOP, dayLimit = 50, resultSpill = null, signIns = false } = {}) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-card-'));
  t.after(async () => {
    closeWorkspaceDb(workspaceDbPath(dir));
    await rm(dir, { recursive: true, force: true });
  });
  const bindings = ['pay', 'quote'].flatMap((tool) =>
    argBindingsOfCall({ keys: [CARD], sink: sinkKey(conn), connectionId: conn.id, tool, args: args('$1') }));
  const meta = { key: CARD, type: 'payment', kind: 'explicit_arg_secret', description: 'Company card', dayLimit, argBindings: bindings };
  const vault = {
    dir,
    getMeta: async (key) => (key === CARD ? meta : null),
    get: async (key) => (key === CARD ? CARD_VALUE : null),
    list: async () => [meta],
  };
  // `update` keeps nothing, so that no check of a sign-in goes to the network (ensureSignInHealth).
  const store = { dir, list: async () => [conn], get: async (id) => (id === conn.id ? conn : null), update: async () => conn };
  const service = { calls: [], next: ok };
  const pool = {
    ...(resultSpill ? { resultSpill } : {}),
    ...(signIns ? { signIns: new AppSignIns({ dir }) } : {}),
    callTool: async (connId, tool, toolArgs, opts) => {
      service.calls.push({ connId, tool, toolArgs, opts });
      return service.next({ signal: opts?.signal, onSignIn: opts?.onSignIn });
    },
  };
  const policyStore = { evaluateRun: async () => ({ decision: 'auto', source: 'test' }) };
  const access = { agent: { id: 'agent_buyer', name: 'Buyer', secrets: [CARD] }, secrets: [CARD], profile: 'all' };
  const records = [];
  const pay = (amount, { toolName = 'pay', ...more } = {}) => runUpstreamWithPolicy({
    store, vault, pool, policyStore, approvalQueue: null, conn, toolName, rawArgs: args(amount), access, record: (r) => records.push(r), ...more,
  });
  return { dir, service, records, pay, signIns: pool.signIns, paid: () => centsToday(dir, CARD) / 100 };
}

export { aLoop, CARD, CARD_VALUE, ok, SHOP };
