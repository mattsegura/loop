// Policy rules for a run: the strictest rule decides (deny > guard > ask > allow), an `auto` on a tool, a
// connection or a category opens no lock, a tool that moves money asks by default, an argument rule can carry
// examples that Loop checks on save, and `POST /api/policies/check` / `loop policy check` show the decision of one
// call with each rule that took part.
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { compileOpenApiSpec } from '../lib/openapi-compile.mjs';
import {
  DEFAULT_POLICIES,
  PolicyStore,
  assertArgRuleExamples,
  canAlwaysAllow,
  paymentToolSignal,
  toolKindOf,
} from '../lib/policies.mjs';
import { ruledAgentId } from '../lib/mcp/access-control.mjs';
import { closeWorkspaceDb, workspaceDbPath } from '../lib/storage/workspace-db.mjs';
import { LoopStore, normalizeToolAnnotations } from '../lib/store.mjs';
import { runLoopCli } from '../scripts/loop-cli.mjs';
import { startServer } from '../server.mjs';

const OWNER_PASSWORD = 'owner-password-1234';
const RANK = { auto: 0, always_ask: 1, guard: 2, deny: 3 };

async function tempDir(t, prefix = 'loop-policy-strict-') {
  const dir = await mkdtemp(path.join(tmpdir(), prefix));
  t.after(async () => {
    closeWorkspaceDb(workspaceDbPath(dir));
    await rm(dir, { recursive: true, force: true });
  });
  return dir;
}

async function policyStore(t, patch = null) {
  const store = new PolicyStore(await tempDir(t));
  if (patch) await store.update(patch, { ownerConfirmed: true });
  return store;
}

// A connection with one tool of each kind.
const CRM = {
  id: 'crm',
  name: 'CRM',
  tools: [
    { name: 'list_contacts', annotations: { readOnlyHint: true } },
    { name: 'add_note', annotations: { readOnlyHint: false, destructiveHint: false } },
    { name: 'delete_contact', annotations: { destructiveHint: true } },
    { name: 'mystery' },
  ],
};
const STRIPE = {
  id: 'stripe',
  name: 'Stripe',
  headers: { Authorization: 'Bearer {{vault:STRIPE_KEY}}' },
  tools: [
    { name: 'create_charge', annotations: { destructiveHint: false } },
    { name: 'create_refund', annotations: { destructiveHint: false } },
    { name: 'list_charges', annotations: { readOnlyHint: true } },
    { name: 'create_customer', annotations: { destructiveHint: false } },
  ],
};
const STRIPE_KEY = { key: 'STRIPE_KEY', type: 'api_key', approval: 'inherit' };

/** The mode of an answer: 'guard' when the ask is a Guard ask. */
const modeOf = (res) => (res.guard ? 'guard' : res.decision);

/** Each answer must agree with its own list of rules. */
function assertConsistent(res) {
  assert.ok(Array.isArray(res.matched) && res.matched.length > 0, 'matched is a list with a rule or more');
  for (const rule of res.matched) {
    assert.deepEqual(Object.keys(rule).sort(), ['decision', 'reason', 'source']);
    assert.ok(rule.decision in RANK, `decision ${rule.decision}`);
    assert.equal(typeof rule.source, 'string');
    assert.ok(rule.source.length > 0);
    assert.equal(typeof rule.reason, 'string');
    assert.ok(rule.reason.length > 0);
  }
  const top = Math.max(...res.matched.map((rule) => RANK[rule.decision]));
  assert.equal(RANK[modeOf(res)], top, 'the decision is the strictest rule in matched');
  const first = res.matched.find((rule) => RANK[rule.decision] === top);
  assert.equal(res.source, first.source, 'on a tie, the first rule in the list');
  assert.equal(res.reason, first.reason);
}

test('with no rule, the default decides, and matched shows it', async (t) => {
  const store = await policyStore(t);
  const res = await store.evaluateRun({ conn: CRM, toolName: 'add_note' });
  assert.deepEqual([res.decision, res.source, res.guard], ['auto', 'default', undefined]);
  assert.deepEqual(res.matched.map((r) => [r.source, r.decision]), [['default', 'auto']]);
  assertConsistent(res);
});

test('an "auto" on a tool or a connection does not cancel "ask before a tool that can delete"', async (t) => {
  // The fault that this corrects: an explicit auto returned early, before the tool kind rule.
  for (const place of [
    { tools: { crm__delete_contact: 'auto' } },
    { connections: { crm: 'auto' } },
    { tools: { crm__delete_contact: 'auto' }, connections: { crm: 'auto' }, default: 'auto' },
  ]) {
    const store = await policyStore(t, { ...place, toolKinds: { destructive: 'always_ask' } });
    const res = await store.evaluateRun({ conn: CRM, toolName: 'delete_contact' });
    assert.deepEqual([res.decision, res.source], ['always_ask', 'toolKind:destructive'], JSON.stringify(place));
    assert.match(res.reason, /can delete or overwrite/);
    // The auto took part, and lost.
    assert.ok(res.matched.some((r) => r.decision === 'auto'), JSON.stringify(res.matched));
    assertConsistent(res);
    // A tool of a different kind on the same connection still runs.
    const note = await store.evaluateRun({ conn: CRM, toolName: 'add_note' });
    assert.equal(note.decision, 'auto', JSON.stringify(place));
    assertConsistent(note);
  }
});

test('each lock is stricter than an "auto" on the place of the tool', async (t) => {
  const autoEverywhere = { tools: { crm__add_note: 'auto', crm__mystery: 'auto' }, connections: { crm: 'auto' } };
  const cases = [
    ['a write tool kind rule', { toolKinds: { write: 'always_ask' } }, { toolName: 'add_note' }, 'always_ask', 'toolKind:write'],
    ['an unmarked tool kind rule on Guard', { toolKinds: { unmarked: 'guard' } }, { toolName: 'mystery' }, 'guard', 'toolKind:unmarked'],
    ['the type of a Vault item', {}, { toolName: 'add_note', referencedSecrets: [{ key: 'CARD', type: 'payment' }] }, 'always_ask', 'vaultType:payment'],
    ['a login item', {}, { toolName: 'add_note', referencedSecrets: [{ key: 'SITE', type: 'login' }] }, 'always_ask', 'vaultType:login'],
    ['a Vault type on Guard', { vaultTypes: { api_key: 'guard' } }, { toolName: 'add_note', referencedSecrets: [{ key: 'K', type: 'api_key' }] }, 'guard', 'vaultType:api_key'],
    ['a Vault item that asks', {}, { toolName: 'add_note', referencedSecrets: [{ key: 'K', type: 'api_key', approval: 'always_ask' }] }, 'always_ask', 'secret:K'],
    ['a Vault item on Guard', {}, { toolName: 'add_note', referencedSecrets: [{ key: 'K', type: 'note', approval: 'guard' }] }, 'guard', 'secret:K'],
    [
      'an argument rule that asks',
      { argRules: [{ id: 'big', tool: 'crm__add_note', path: 'amount', op: 'gt', value: 50, decision: 'always_ask' }] },
      { toolName: 'add_note', args: { amount: 51 } },
      'always_ask',
      'argRule:big',
    ],
    [
      'an argument rule that denies',
      { argRules: [{ id: 'never', tool: '*', path: 'to', op: 'contains', value: '@evil.example', decision: 'deny' }] },
      { toolName: 'add_note', args: { to: 'x@EVIL.example' } },
      'deny',
      'argRule:never',
    ],
  ];
  for (const [name, patch, run, mode, source] of cases) {
    const store = await policyStore(t, { ...autoEverywhere, ...patch });
    const res = await store.evaluateRun({ conn: CRM, categoryId: 'sales', ...run });
    assert.deepEqual([modeOf(res), res.source], [mode, source], name);
    assert.equal(res.decision, mode === 'guard' ? 'always_ask' : mode, name);
    assertConsistent(res);
    // Without the lock, the same place runs.
    const open = await (await policyStore(t, autoEverywhere)).evaluateRun({ conn: CRM, categoryId: 'sales', toolName: run.toolName });
    assert.equal(open.decision, 'auto', name);
  }
});

test('deny is stricter than Guard, Guard than ask, ask than allow, in each sequence of the rules', async (t) => {
  const rules = {
    deny: { id: 'r_deny', tool: '*', path: 'n', op: 'gte', value: 0, decision: 'deny' },
    guard: { id: 'r_guard', tool: '*', path: 'n', op: 'gte', value: 0, decision: 'guard' },
    always_ask: { id: 'r_ask', tool: '*', path: 'n', op: 'gte', value: 0, decision: 'always_ask' },
  };
  const orders = [
    ['deny', 'guard', 'always_ask'],
    ['always_ask', 'guard', 'deny'],
    ['guard', 'deny', 'always_ask'],
    ['always_ask', 'guard'],
    ['guard', 'always_ask'],
    ['always_ask'],
  ];
  for (const order of orders) {
    const store = await policyStore(t, { connections: { crm: 'auto' }, argRules: order.map((mode) => rules[mode]) });
    const res = await store.evaluateRun({ conn: CRM, toolName: 'add_note', args: { n: 1 } });
    const strictest = order.reduce((a, b) => (RANK[b] > RANK[a] ? b : a));
    assert.equal(modeOf(res), strictest, order.join(' > '));
    assert.equal(res.source, `argRule:${rules[strictest].id}`, order.join(' > '));
    assert.equal(res.matched.length, order.length + 1, 'each rule that matched, and the connection');
    assertConsistent(res);
  }
});

test('a strict rule of each group wins over a less strict rule of each other group', async (t) => {
  // Guard on the place, ask on the locks: the place wins.
  const guardPlace = await policyStore(t, { tools: { crm__delete_contact: 'guard' }, toolKinds: { destructive: 'always_ask' } });
  let res = await guardPlace.evaluateRun({ conn: CRM, toolName: 'delete_contact', referencedSecrets: [{ key: 'CARD', type: 'payment' }] });
  assert.deepEqual([modeOf(res), res.source], ['guard', 'tool:crm__delete_contact']);
  assertConsistent(res);
  // Ask on the place, Guard on a Vault item: the item wins.
  const askPlace = await policyStore(t, { connections: { crm: 'always_ask' } });
  res = await askPlace.evaluateRun({ conn: CRM, toolName: 'add_note', referencedSecrets: [{ key: 'K', type: 'api_key', approval: 'guard' }] });
  assert.deepEqual([modeOf(res), res.source], ['guard', 'secret:K']);
  assertConsistent(res);
  // Ask on the default, Guard on a tool kind: the kind wins. A deny on an argument wins over all.
  const askDefault = await policyStore(t, {
    default: 'always_ask',
    toolKinds: { unmarked: 'guard' },
    argRules: [{ id: 'stop', tool: 'crm__mystery', path: 'force', op: 'eq', value: true, decision: 'deny' }],
  });
  res = await askDefault.evaluateRun({ conn: CRM, toolName: 'mystery', args: { force: false } });
  assert.deepEqual([modeOf(res), res.source], ['guard', 'toolKind:unmarked']);
  assert.deepEqual(res.matched.map((r) => r.source), ['toolKind:unmarked', 'default']);
  assertConsistent(res);
  res = await askDefault.evaluateRun({ conn: CRM, toolName: 'mystery', args: { force: true } });
  assert.deepEqual([res.decision, res.source], ['deny', 'argRule:stop']);
  assertConsistent(res);
});

test('a tie goes to the first rule in the fixed list, so the answer names the most exact rule', async (t) => {
  const store = await policyStore(t, {
    tools: { crm__delete_contact: 'always_ask' },
    connections: { crm: 'always_ask' },
    toolKinds: { destructive: 'always_ask' },
    argRules: [{ id: 'a1', tool: 'crm__delete_contact', path: 'id', op: 'neq', value: '', decision: 'always_ask' }],
  });
  const secrets = [{ key: 'K', type: 'api_key', approval: 'always_ask' }, { key: 'CARD', type: 'payment' }];
  const res = await store.evaluateRun({ conn: CRM, toolName: 'delete_contact', referencedSecrets: secrets, args: { id: '7' } });
  assert.equal(res.source, 'argRule:a1');
  assert.deepEqual(
    res.matched.map((r) => r.source),
    ['argRule:a1', 'tool:crm__delete_contact', 'secret:K', 'vaultType:payment', 'toolKind:destructive'],
    'the connection is not a rule of this run: the tool has its own setting',
  );
  assert.ok(res.matched.every((r) => r.decision === 'always_ask'));
  assertConsistent(res);
});

test('the place of a tool is one setting: the nearest of tool, connection and default', async (t) => {
  // A narrower place takes the setting over from a wider one, as before. This is not a lock.
  const store = await policyStore(t, {
    default: 'always_ask',
    connections: { crm: 'always_ask' },
    tools: { crm__add_note: 'auto' },
  });
  const tool = await store.evaluateRun({ conn: CRM, toolName: 'add_note' });
  assert.deepEqual([tool.decision, tool.source], ['auto', 'tool:crm__add_note']);
  assert.deepEqual(tool.matched.map((r) => r.source), ['tool:crm__add_note']);
  const conn = await store.evaluateRun({ conn: CRM, toolName: 'list_contacts' });
  assert.deepEqual([conn.decision, conn.source], ['always_ask', 'connection:crm']);
  assert.deepEqual(conn.matched.map((r) => r.source), ['connection:crm']);
  const def = await store.evaluateRun({ conn: { id: 'other', tools: [] }, toolName: 'x' });
  assert.deepEqual([def.decision, def.source], ['always_ask', 'default']);
  for (const res of [tool, conn, def]) assertConsistent(res);
});

test('a Vault item with its own "auto" does not follow its type, and never makes a run less strict', async (t) => {
  const store = await policyStore(t, { toolKinds: { write: 'always_ask' } });
  const own = await store.evaluateRun({ conn: CRM, toolName: 'list_contacts', referencedSecrets: [{ key: 'CARD', type: 'payment', approval: 'auto' }] });
  assert.equal(own.decision, 'auto');
  const write = await store.evaluateRun({ conn: CRM, toolName: 'add_note', referencedSecrets: [{ key: 'CARD', type: 'payment', approval: 'auto' }] });
  assert.deepEqual([write.decision, write.source], ['always_ask', 'toolKind:write']);
  assertConsistent(write);
});

test('payment is a tool kind that asks by default', async (t) => {
  assert.equal(DEFAULT_POLICIES.toolKinds.payment, 'always_ask');
  const store = await policyStore(t);
  assert.equal((await store.get()).toolKinds.payment, 'always_ask');
  // The owner can change it, and put it back.
  assert.equal((await store.update({ toolKinds: { payment: 'guard' } })).toolKinds.payment, 'guard');
  assert.equal((await store.update({ toolKinds: { payment: 'auto' } }, { ownerConfirmed: true })).toolKinds.payment, 'auto');
  assert.equal((await store.update({ toolKinds: { payment: null } })).toolKinds.payment, 'always_ask');
  // Off Guard needs the password of the owner, as each Guard rule does.
  await store.update({ toolKinds: { payment: 'guard' } });
  await assert.rejects(() => store.update({ toolKinds: { payment: 'auto' } }), { code: 'guard_password' });
  // It is a kind next to read / write / destructive, not one of them.
  assert.equal(toolKindOf({ paymentHint: true, destructiveHint: false }), 'write');
});

test('paymentToolSignal reads the manifest, then the name, then the category', () => {
  const signal = (toolName, extra = {}) => paymentToolSignal({ toolName, ...extra });
  // The manifest says it.
  assert.equal(signal('do_thing', { annotations: { paymentHint: true } }), 'annotation');
  assert.equal(signal('do_thing', { annotations: { 'x-loop-kind': 'payment' } }), 'annotation');
  assert.equal(signal('do_thing', { annotations: { 'x-loop-kind': ' Payment ' } }), 'annotation');
  assert.equal(signal('do_thing', { tool: { name: 'do_thing', 'x-loop-kind': 'payment' } }), 'annotation');
  assert.equal(signal('do_thing', { tool: { name: 'do_thing', _meta: { 'x-loop-kind': 'payment' } } }), 'annotation');
  assert.equal(signal('do_thing', { tool: { name: 'do_thing', _meta: { paymentHint: true } } }), 'annotation');
  assert.equal(signal('do_thing', { tool: { name: 'do_thing', annotations: { paymentHint: true } } }), 'annotation');
  assert.equal(signal('list_things', { annotations: { readOnlyHint: true, paymentHint: true } }), 'annotation', 'the manifest wins over the read hint');
  // The manifest says that it is not.
  assert.equal(signal('create_charge', { annotations: { paymentHint: false } }), '');
  assert.equal(signal('create_charge', { annotations: { 'x-loop-kind': 'report' } }), '');
  assert.equal(signal('create_charge', { tool: { name: 'create_charge', _meta: { paymentHint: false } } }), '');
  // The name says it, in each connection.
  for (const name of [
    'create_charge', 'createCharge', 'create-payment-intent', 'pay_invoice', 'send_payment', 'issue_refund', 'refundOrder',
    'create_payout', 'buy_credits', 'purchase_item', 'STRIPE_CREATE_REFUND', 'payments.create', 'confirm_payment',
  ]) {
    assert.equal(signal(name), 'name', name);
  }
  // A read is not a payment: by its hint, or by its leading verb (including provider-prefixed reads).
  for (const name of ['list_charges', 'get_payment_intent', 'search_refunds', 'retrieve_payout', 'getPayment', 'check_payment_status', 'export_payments', 'preview_checkout', 'STRIPE_LIST_CHARGES', 'SHOPIFY_GET_ORDERS']) {
    assert.equal(signal(name), '', name);
    assert.equal(signal(name, { categoryId: 'commerce-finance' }), '', name);
  }
  assert.equal(signal('charge_report', { annotations: { readOnlyHint: true } }), '');
  // Non-payment tool names remain unmarked (categories were removed from Loop).
  for (const name of ['create_customer', 'update_paywall', 'add_note', 'recharge_battery', 'send_email', 'display_buyer', 'repay', 'git_checkout', 'checkout_branch']) {
    assert.equal(signal(name), '', name);
  }
  // No name, no sign.
  assert.equal(paymentToolSignal(), '');
  assert.equal(paymentToolSignal({ toolName: '' }), '');
  assert.equal(paymentToolSignal({ tool: { name: 'create_charge' } }), 'name', 'the name of the tool object');
});

test('a Stripe tool with an api_key Vault item asks', async (t) => {
  // The fault that this corrects: only a Vault item of type "payment" made a run ask, so this charge ran.
  const store = await policyStore(t);
  const charge = await store.evaluateRun({ conn: STRIPE, toolName: 'create_charge', categoryId: 'commerce-finance', referencedSecrets: [STRIPE_KEY], args: { amount: 500 } });
  assert.deepEqual([charge.decision, charge.guard, charge.source], ['always_ask', undefined, 'paymentTool']);
  assert.match(charge.reason, /Tool "stripe__create_charge" has a payment name, and payment tools require approval/);
  assert.deepEqual(charge.matched.map((r) => [r.source, r.decision]), [['paymentTool', 'always_ask'], ['default', 'auto']]);
  assertConsistent(charge);
  // Also with no category, and with no Vault item at all.
  assert.equal((await store.evaluateRun({ conn: STRIPE, toolName: 'create_refund' })).source, 'paymentTool');
  // A read, and a write that moves no money, run.
  for (const toolName of ['list_charges', 'create_customer']) {
    const res = await store.evaluateRun({ conn: STRIPE, toolName, categoryId: 'commerce-finance', referencedSecrets: [STRIPE_KEY] });
    assert.deepEqual([res.decision, res.source], ['auto', 'default'], toolName);
  }
  // A tool that Loop has no record of, on a connection id only.
  const unknown = await store.evaluateRun({ conn: 'acme', toolName: 'pay_vendor' });
  assert.deepEqual([unknown.decision, unknown.source], ['always_ask', 'paymentTool']);
  // The annotations of the caller count.
  const marked = await store.evaluateRun({ conn: 'acme', toolName: 'run', toolAnnotations: { paymentHint: true, readOnlyHint: false } });
  assert.match(marked.reason, /says it is a payment tool/);
});

test('"auto" on the tool or the connection does not open the payment rule; only the owner setting of the kind does', async (t) => {
  for (const place of [{ tools: { stripe__create_charge: 'auto' } }, { connections: { stripe: 'auto' } }]) {
    const store = await policyStore(t, place);
    const res = await store.evaluateRun({ conn: STRIPE, toolName: 'create_charge', referencedSecrets: [STRIPE_KEY] });
    assert.deepEqual([res.decision, res.source], ['always_ask', 'paymentTool'], JSON.stringify(place));
    assertConsistent(res);
  }
  // "Always allow" is not offered for this ask: it would put auto on the tool, which changes nothing.
  assert.equal(canAlwaysAllow({ kind: 'run', detail: { rule: 'paymentTool' } }), false);
  assert.equal(canAlwaysAllow({ kind: 'run', detail: { rule: 'tool:stripe__create_charge' } }), true);
  // The owner sets the payment kind to allow: then the charge follows its place.
  const open = await policyStore(t, { toolKinds: { payment: 'auto' } });
  const res = await open.evaluateRun({ conn: STRIPE, toolName: 'create_charge', categoryId: 'commerce-finance', referencedSecrets: [STRIPE_KEY] });
  assert.deepEqual([res.decision, res.source], ['auto', 'default']);
  // On Guard, each payment tool is a Guard ask. A stricter rule still wins over it, and it wins over a less strict one.
  const guard = await policyStore(t, {
    toolKinds: { payment: 'guard', write: 'always_ask' },
    argRules: [{ id: 'cap', tool: 'stripe__create_charge', path: 'amount', op: 'gt', value: 100000, decision: 'deny' }],
  });
  const guarded = await guard.evaluateRun({ conn: STRIPE, toolName: 'create_charge', args: { amount: 500 } });
  assert.deepEqual([modeOf(guarded), guarded.source], ['guard', 'paymentTool']);
  assert.deepEqual(guarded.matched.map((r) => r.source), ['paymentTool', 'toolKind:write', 'default']);
  assertConsistent(guarded);
  const denied = await guard.evaluateRun({ conn: STRIPE, toolName: 'create_charge', args: { amount: 100001 } });
  assert.deepEqual([denied.decision, denied.source], ['deny', 'argRule:cap']);
});

test('the store keeps the payment marks of a tool manifest', async (t) => {
  assert.deepEqual(normalizeToolAnnotations({ paymentHint: true, destructiveHint: false, other: 1 }), { destructiveHint: false, paymentHint: true });
  assert.deepEqual(normalizeToolAnnotations({ 'x-loop-kind': ' Payment ' }), { 'x-loop-kind': 'payment' });
  assert.equal(normalizeToolAnnotations({ 'x-loop-kind': 'not a kind!' }), undefined);
  assert.equal(normalizeToolAnnotations({ paymentHint: 'yes' }), undefined);

  const dir = await tempDir(t);
  const store = new LoopStore(dir);
  const conn = await store.add({
    name: 'Billing',
    transport: 'http',
    url: 'https://billing.example/mcp',
    tools: [
      { name: 'settle', annotations: { paymentHint: true, destructiveHint: false } },
      { name: 'send', annotations: { 'x-loop-kind': 'payment' } },
      { name: 'run_job', _meta: { 'x-loop-kind': 'payment' } },
      { name: 'apply', 'x-loop-kind': 'payment' },
      { name: 'create_charge', annotations: { paymentHint: false } },
      { name: 'add_note' },
    ],
  });
  const saved = await store.get(conn.id);
  const policies = new PolicyStore(dir);
  for (const name of ['settle', 'send', 'run_job', 'apply']) {
    const tool = saved.tools.find((x) => x.name === name);
    assert.equal(paymentToolSignal({ tool }), 'annotation', name);
    const res = await policies.evaluateRun({ conn: saved, toolName: name });
    assert.deepEqual([res.decision, res.source], ['always_ask', 'paymentTool'], name);
    assert.match(res.reason, /says it is a payment tool/, name);
  }
  // The manifest says that `create_charge` is no payment, and `add_note` says nothing.
  for (const name of ['create_charge', 'add_note']) {
    assert.equal((await policies.evaluateRun({ conn: saved, toolName: name })).decision, 'auto', name);
  }

  // An OpenAPI operation says it with `x-loop-kind`.
  const compiled = compileOpenApiSpec({
    openapi: '3.0.0',
    info: { title: 'Bank', version: '1' },
    servers: [{ url: 'https://bank.example' }],
    paths: {
      '/moves': { post: { operationId: 'makeMove', 'x-loop-kind': 'payment', responses: { 200: { description: 'ok' } } } },
      '/notes': { post: { operationId: 'addNote', responses: { 200: { description: 'ok' } } } },
    },
  });
  const byName = Object.fromEntries(compiled.tools.map((tool) => [tool.name, tool]));
  const [moveName] = Object.keys(byName).filter((name) => /move/i.test(name));
  const [noteName] = Object.keys(byName).filter((name) => /note/i.test(name));
  assert.equal(byName[moveName].annotations['x-loop-kind'], 'payment');
  assert.equal(paymentToolSignal({ tool: byName[moveName] }), 'annotation');
  assert.equal('x-loop-kind' in byName[noteName].annotations, false);
});

test('an argument rule can carry examples, and Loop refuses a rule that does not agree with them', async (t) => {
  const rule = { id: 'big-charge', tool: 'stripe__create_charge', path: 'amount', op: 'gt', value: 5000, decision: 'always_ask' };
  // Correct examples: no error.
  assertArgRuleExamples([{ ...rule, examples: { match: [{ amount: 5001 }, { amount: 90000, currency: 'usd' }], notMatch: [{ amount: 5000 }, { amount: 1 }, {}, { amount: '9999' }] } }]);
  assertArgRuleExamples([{ ...rule, examples: { match: [{ amount: 5001 }] } }]);
  assertArgRuleExamples([{ ...rule, examples: { not_match: [{ amount: 5 }] } }]);
  assertArgRuleExamples([{ ...rule, examples: {} }]);
  assertArgRuleExamples([rule, { ...rule, id: 'r2', examples: null }]);
  assertArgRuleExamples(undefined);

  const fails = (list, expected) => assert.throws(() => assertArgRuleExamples(list), (err) => {
    assert.equal(err.status, 400);
    for (const [key, value] of Object.entries(expected)) assert.deepEqual(err[key], value, key);
    return true;
  });
  // An example that must match, and does not.
  fails([{ ...rule, examples: { match: [{ amount: 5001 }, { amount: 5000 }] } }], { code: 'ARG_RULE_EXAMPLE_FAILED', rule: 'big-charge', example: { list: 'match', index: 1 } });
  // An example that must not match, and does.
  fails([{ ...rule, examples: { notMatch: [{ amount: 10 }, { amount: 20 }, { amount: 7000 }] } }], { code: 'ARG_RULE_EXAMPLE_FAILED', rule: 'big-charge', example: { list: 'notMatch', index: 2 } });
  fails([{ ...rule, examples: { not_match: [{ amount: 7000 }] } }], { code: 'ARG_RULE_EXAMPLE_FAILED', example: { list: 'notMatch', index: 0 } });
  // The message names the rule, the example and the condition.
  assert.throws(
    () => assertArgRuleExamples([{ ...rule, examples: { match: [{ amount: 12 }] } }]),
    /Argument rule "big-charge": examples\.match\[0\] \{"amount":12\} must match the rule, but it does not \(amount gt 5000\)\./,
  );
  assert.throws(
    () => assertArgRuleExamples([{ ...rule, examples: { notMatch: [{ amount: 9000 }] } }]),
    /examples\.notMatch\[0\] \{"amount":9000\} must not match the rule, but it does/,
  );
  // The second rule of a list is wrong: the error names that rule. A rule with no id gets its position as its name.
  const { id: _id, ...noId } = rule;
  fails([rule, { ...noId, examples: { match: [{ amount: 1 }] } }], { code: 'ARG_RULE_EXAMPLE_FAILED', rule: 'arg_2' });
  // Examples of a wrong form.
  fails([{ ...rule, examples: [] }], { code: 'ARG_RULE_INVALID', rule: 'big-charge' });
  fails([{ ...rule, examples: { match: { amount: 9000 } } }], { code: 'ARG_RULE_INVALID', rule: 'big-charge' });
  fails([{ ...rule, examples: { match: ['9000'] } }], { code: 'ARG_RULE_INVALID', example: { list: 'match', index: 0 } });
  fails([{ ...rule, examples: { match: Array(21).fill({ amount: 9000 }) } }], { code: 'ARG_RULE_INVALID' });
  fails([{ ...rule, examples: { match: [{ amount: 9000, note: 'x'.repeat(5000) }] } }], { code: 'ARG_RULE_INVALID', example: { list: 'match', index: 0 } });
  // A rule that is not a correct rule, with examples: Loop does not drop it silently.
  fails([{ id: 'broken', tool: 'x', path: 'a', op: 'bigger', value: 1, decision: 'always_ask', examples: { match: [{ a: 2 }] } }], { code: 'ARG_RULE_INVALID', rule: 'broken' });

  // Each operator works with examples.
  assertArgRuleExamples([
    { id: 'in', tool: '*', path: 'to.domain', op: 'not_in', value: ['example.com'], decision: 'guard', examples: { match: [{ to: { domain: 'evil.example' } }], notMatch: [{ to: { domain: 'example.com' } }, { to: {} }] } },
    { id: 're', tool: '*', path: 'sql', op: 'regex', value: '^\\s*drop\\b', decision: 'deny', examples: { match: [{ sql: ' DROP TABLE x' }], notMatch: [{ sql: 'select 1' }] } },
    { id: 'eq', tool: '*', path: 'live', op: 'eq', value: true, decision: 'always_ask', examples: { match: [{ live: true }], notMatch: [{ live: false }, { live: 'true' }] } },
  ]);
});

test('a save with a wrong example changes nothing, and a correct rule keeps its examples', async (t) => {
  const store = await policyStore(t);
  const good = {
    id: 'big-charge', tool: 'stripe__create_charge', path: 'amount', op: 'gt', value: 5000, decision: 'guard',
    examples: { match: [{ amount: 5001 }], notMatch: [{ amount: 5000 }] },
  };
  const saved = await store.update({ argRules: [good] });
  assert.deepEqual(saved.argRules, [good]);
  assert.deepEqual((await store.get()).argRules[0].examples, good.examples);
  assert.deepEqual(JSON.parse(await readFile(store.file, 'utf8')).argRules[0].examples, good.examples);
  // The rule works as its examples say.
  assert.equal(modeOf(await store.evaluateRun({ conn: STRIPE, toolName: 'create_charge', args: { amount: 5001 } })), 'guard');
  assert.equal((await store.evaluateRun({ conn: STRIPE, toolName: 'create_charge', args: { amount: 5000 } })).source, 'paymentTool');

  // A change with a wrong example, together with other changes: Loop saves no part of it.
  const before = await readFile(store.file, 'utf8');
  await assert.rejects(
    () => store.update({
      default: 'always_ask',
      connections: { stripe: 'auto' },
      argRules: [good, { id: 'typo', tool: '*', path: 'amount', op: 'lt', value: 100, decision: 'deny', examples: { match: [{ amount: 500 }] } }],
    }, { ownerConfirmed: true }),
    (err) => err.status === 400 && err.code === 'ARG_RULE_EXAMPLE_FAILED' && err.rule === 'typo' && err.example.list === 'match' && err.example.index === 0,
  );
  assert.equal(await readFile(store.file, 'utf8'), before);
  const after = await store.get();
  assert.deepEqual([after.default, after.connections.stripe, after.argRules.length], ['auto', undefined, 1]);

  // A rule with the `not_match` name is saved as `notMatch`. A rule with no examples has none.
  const next = await store.update({ argRules: [{ ...good, examples: { not_match: [{ amount: 3 }] } }, { id: 'plain', tool: '*', path: 'x', op: 'eq', value: 1, decision: 'always_ask' }] }, { ownerConfirmed: true });
  assert.deepEqual(next.argRules[0].examples, { notMatch: [{ amount: 3 }] });
  assert.equal('examples' in next.argRules[1], false);
});

/** A local Loop with a Stripe connection (an `api_key` Vault item) and the owner signed in. */
const VAULT_PIN = '2468';

async function loopWithStripe(t) {
  const dir = await tempDir(t, 'loop-policy-check-');
  const seed = new LoopStore(dir);
  const conn = await seed.add({
    name: 'Stripe',
    transport: 'http',
    url: 'https://mcp.stripe.example/mcp',
    headers: { Authorization: 'Bearer {{vault:STRIPE_KEY}}' },
    tools: STRIPE.tools,
  });
  const srv = await startServer({ port: 0, dataDir: dir, legacy: true, detectLocalAgents: false, autoSync: false });
  t.after(() => srv.close());
  const base = `http://127.0.0.1:${srv.port}`;
  const setup = await fetch(`${base}/api/auth/setup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: OWNER_PASSWORD }),
  });
  assert.equal(setup.status, 200);
  const owner = { 'Content-Type': 'application/json', Cookie: setup.headers.get('set-cookie').split(';')[0] };
  const api = async (route, { method = 'GET', body, headers = owner } = {}) => {
    const res = await fetch(`${base}${route}`, { method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* not JSON */ }
    return { status: res.status, text, json };
  };
  // A change near a Guard rule needs the Vault PIN of the owner.
  const pin = await api('/api/auth/vault-pin', { method: 'POST', body: { next: VAULT_PIN } });
  assert.equal(pin.status, 200, pin.text);
  const fakeStripeKey = `${'sk_live'}_51SecretValue0123456789`;
  const vaultSet = await api('/api/vault', { method: 'POST', body: { key: 'STRIPE_KEY', value: fakeStripeKey, type: 'api_key', description: 'Stripe key' } });
  assert.ok(vaultSet.status < 300, vaultSet.text);
  return { base, owner, api, connId: conn.id, dir };
}

test('POST /api/policies/check shows the decision of one call, each rule that took part, and no secret', async (t) => {
  const { api, connId } = await loopWithStripe(t);
  const check = (body, opts = {}) => api('/api/policies/check', { method: 'POST', body, ...opts });

  const charge = await check({ connectionId: connId, tool: 'create_charge', args: { amount: 500, card: '4242424242424242', token: 'tok_private_value' } });
  assert.equal(charge.status, 200, charge.text);
  const body = charge.json;
  assert.deepEqual(
    [body.ok, body.connectionId, body.connectionName, body.tool, body.toolKey, body.toolKnown, body.toolKind, body.payment],
    [true, connId, 'Stripe', 'create_charge', `${connId}__create_charge`, true, 'write', 'name'],
  );
  assert.deepEqual([body.decision, body.guard, body.source], ['always_ask', undefined, 'paymentTool']);
  assert.match(body.reason, /payment tools require approval/);
  assert.deepEqual(body.matched[0], { source: 'paymentTool', decision: 'always_ask', reason: body.reason });
  assert.ok(body.matched.length >= 2);
  // The Vault item of the connection: its name, type and mode. Never its value.
  assert.deepEqual(body.secrets, [{ key: 'STRIPE_KEY', type: 'api_key', approval: 'inherit' }]);
  assert.equal(typeof body.note, 'string');
  assert.ok(!charge.text.includes(`${'sk_live'}_51SecretValue0123456789`), 'no secret value');
  assert.ok(!charge.text.includes('4242424242424242'), 'the arguments do not come back');
  assert.ok(!charge.text.includes('tok_private_value'));
  assert.equal('args' in body, false);

  // A read of the same connection runs. The other names of the fields work too.
  const read = await check({ connection: connId, toolName: 'list_charges', arguments: {} });
  assert.deepEqual([read.json.decision, read.json.payment, read.json.toolKind], ['auto', null, 'read']);
  // A tool that Loop has no record of counts as unmarked, and the answer says so.
  const unknown = await check({ connectionId: connId, tool: 'wire_money' });
  assert.deepEqual([unknown.status, unknown.json.toolKnown, unknown.json.toolKind], [200, false, 'unmarked']);
  // A Vault item in the arguments takes part; one that does not exist is listed as missing.
  const ref = await check({ connectionId: connId, tool: 'create_customer', args: { key: '{{vault:STRIPE_KEY}}', other: '{{vault:NOT_THERE}}' } });
  assert.deepEqual(ref.json.secrets, [{ key: 'STRIPE_KEY', type: 'api_key', approval: 'inherit' }]);
  assert.deepEqual(ref.json.missingSecrets, ['NOT_THERE']);

  // The check follows the rules of the owner at once.
  const rule = { id: 'big', tool: `${connId}__create_charge`, path: 'amount', op: 'gt', value: 100000, decision: 'deny', reason: 'No charge above 1000 dollars.', examples: { match: [{ amount: 100001 }], notMatch: [{ amount: 100000 }] } };
  assert.equal((await api('/api/policies', { method: 'PATCH', body: { connections: { [connId]: 'auto' }, argRules: [rule], password: VAULT_PIN } })).status, 200);
  const stillAsks = await check({ connectionId: connId, tool: 'create_charge', args: { amount: 500 } });
  assert.deepEqual([stillAsks.json.decision, stillAsks.json.source], ['always_ask', 'paymentTool'], '"auto" on the connection does not open the payment rule');
  assert.deepEqual(stillAsks.json.matched.map((r) => [r.source, r.decision]), [[`connection:${connId}`, 'auto'], ['paymentTool', 'always_ask']]);
  const denied = await check({ connectionId: connId, tool: 'create_charge', args: { amount: 100001 } });
  assert.deepEqual([denied.json.decision, denied.json.source, denied.json.reason], ['deny', 'argRule:big', 'No charge above 1000 dollars.']);
  assert.deepEqual(denied.json.matched.map((r) => r.decision), ['deny', 'auto', 'always_ask']);
  assert.equal((await api('/api/policies', { method: 'PATCH', body: { toolKinds: { payment: 'guard' } } })).status, 200);
  const guarded = await check({ connectionId: connId, tool: 'create_charge', args: { amount: 1 } });
  assert.deepEqual([guarded.json.decision, guarded.json.guard, guarded.json.source], ['always_ask', true, 'paymentTool']);
  assert.equal(guarded.json.matched.find((r) => r.source === 'paymentTool').decision, 'guard');
});

test('POST /api/policies/check is for the owner only, refuses a wrong request, and changes nothing', async (t) => {
  const { api, connId, base } = await loopWithStripe(t);
  const check = (body, opts = {}) => api('/api/policies/check', { method: 'POST', body, ...opts });
  const before = await api('/api/policies');
  const activityBefore = (await api('/api/activity?limit=200')).text.length;

  // Not signed in: no answer, for each request.
  for (const body of [{ connectionId: connId, tool: 'create_charge' }, {}, { connectionId: 'nope', tool: 'x' }]) {
    const res = await check(body, { headers: { 'Content-Type': 'application/json' } });
    assert.equal(res.status, 401, res.text);
    assert.ok(!res.text.includes('matched'));
  }
  assert.equal((await check({ connectionId: connId, tool: 'create_charge' }, { headers: { 'Content-Type': 'application/json', Authorization: 'Bearer loop_not_a_real_token' } })).status, 401);

  // Wrong requests.
  assert.equal((await check({ tool: 'create_charge' })).status, 400);
  assert.equal((await check({ connectionId: connId })).status, 400);
  assert.equal((await check({ connectionId: connId, tool: '  ' })).status, 400);
  for (const args of [[], 'amount=5', 7, true]) {
    const res = await check({ connectionId: connId, tool: 'create_charge', args });
    assert.equal(res.status, 400, JSON.stringify(args));
    assert.match(res.json.error, /args must be a JSON object/);
  }
  const missing = await check({ connectionId: 'no-such-connection', tool: 'create_charge' });
  assert.equal(missing.status, 404);
  assert.match(missing.json.error, /not found/);
  // No arguments, or `null`, is a call with no arguments.
  assert.equal((await check({ connectionId: connId, tool: 'create_charge', args: null })).status, 200);
  assert.equal((await fetch(`${base}/api/policies/check`)).status, 401, 'also a GET needs the owner');
  assert.equal((await api('/api/policies/check', { method: 'GET' })).status, 405);
  assert.equal((await api('/api/policies/check', { method: 'PATCH', body: {} })).status, 405);

  // Many checks, of calls that ask, that are on Guard and that are denied.
  for (let i = 0; i < 5; i += 1) {
    assert.equal((await check({ connectionId: connId, tool: 'create_charge', args: { amount: i } })).status, 200);
  }
  // Nothing changed: the same policies, no approval for the owner to answer, no entry in the activity log.
  assert.deepEqual((await api('/api/policies')).json.policies, before.json.policies);
  assert.deepEqual((await api('/api/approvals')).json.pending, []);
  assert.equal((await api('/api/activity?limit=200')).text.length, activityBefore);
});

test('PATCH /api/policies answers 400 with the rule and the example when an example fails', async (t) => {
  const { api } = await loopWithStripe(t);
  const before = (await api('/api/policies')).json.policies;
  const bad = await api('/api/policies', {
    method: 'PATCH',
    body: {
      default: 'always_ask',
      argRules: [
        { id: 'ok-rule', tool: '*', path: 'amount', op: 'gt', value: 10, decision: 'always_ask', examples: { match: [{ amount: 11 }] } },
        { id: 'refund-cap', tool: '*', path: 'amount', op: 'gte', value: 1000, decision: 'deny', examples: { match: [{ amount: 1000 }], notMatch: [{ amount: 999 }, { amount: 1500 }] } },
      ],
    },
  });
  assert.equal(bad.status, 400, bad.text);
  assert.deepEqual([bad.json.code, bad.json.rule, bad.json.example], ['ARG_RULE_EXAMPLE_FAILED', 'refund-cap', { list: 'notMatch', index: 1 }]);
  assert.match(bad.json.error, /Argument rule "refund-cap": examples\.notMatch\[1\] \{"amount":1500\} must not match the rule, but it does/);
  assert.deepEqual((await api('/api/policies')).json.policies, before, 'nothing was saved, also not the other fields of the change');

  const form = await api('/api/policies', { method: 'PATCH', body: { argRules: [{ id: 'shape', tool: '*', path: 'a', op: 'eq', value: 1, decision: 'deny', examples: 'amount > 5' }] } });
  assert.deepEqual([form.status, form.json.code, form.json.rule], [400, 'ARG_RULE_INVALID', 'shape']);

  // The corrected rule is saved, with its examples, and GET shows them.
  const good = await api('/api/policies', {
    method: 'PATCH',
    body: { argRules: [{ id: 'refund-cap', tool: '*', path: 'amount', op: 'gte', value: 1000, decision: 'deny', examples: { match: [{ amount: 1000 }], notMatch: [{ amount: 999 }] } }] },
  });
  assert.equal(good.status, 200, good.text);
  const stored = (await api('/api/policies')).json;
  assert.deepEqual(stored.policies.argRules[0].examples, { match: [{ amount: 1000 }], notMatch: [{ amount: 999 }] });
  assert.equal(stored.defaults.toolKinds.payment, 'always_ask');
});

test('loop policy check shows the decision and the rules, as text and as JSON', async (t) => {
  const { base, connId, owner } = await loopWithStripe(t);
  const run = async (argv, env = { LOOP_OWNER_PASSWORD: OWNER_PASSWORD }) => {
    const lines = [];
    const result = await runLoopCli([...argv, '--url', base], { env, log: (line) => lines.push(String(line)) });
    return { result, out: lines.join('\n') };
  };

  // Text: the decision first, then the reason, the rule, the tool, the Vault items and each rule that took part.
  const text = await run(['policy', 'check', connId, 'create_charge', '--args', '{"amount":500,"card":"4242424242424242"}']);
  const lines = text.out.split('\n');
  assert.equal(lines[0], `${connId}__create_charge: ASK`);
  assert.match(text.out, /reason: Tool ".*__create_charge" has a payment name, and payment tools require approval/);
  assert.match(text.out, /rule: {3}paymentTool/);
  assert.match(text.out, /tool: {3}kind write, payment \(name\)/);
  assert.match(text.out, /vault: {2}STRIPE_KEY \(api_key, inherit\)/);
  assert.match(text.out, /matched rules \(the strictest decides\):/);
  assert.match(text.out, /\n {4}\* ask {3}paymentTool: /, 'the rule that decided has a mark');
  assert.match(text.out, /\n {6}allow default: /);
  assert.ok(!text.out.includes('sk_live_'), 'no secret value');
  assert.ok(!text.out.includes('4242424242424242'), 'no argument value');
  assert.equal(text.result.decision, 'always_ask');

  // A read: ALLOW. A tool that the connection does not list: the text says so.
  const read = await run(['policy', 'check', connId, 'list_charges']);
  assert.equal(read.out.split('\n')[0], `${connId}__list_charges: ALLOW`);
  assert.match((await run(['policy', 'check', connId, 'wire_money'])).out, /not in the tool list of the connection/);

  // JSON: the answer of the route, as it is.
  const json = await run(['policy', 'check', connId, 'create_charge', '--args={"amount":500}', '--json']);
  const parsed = JSON.parse(json.out);
  assert.deepEqual([parsed.ok, parsed.decision, parsed.source, parsed.toolKey], [true, 'always_ask', 'paymentTool', `${connId}__create_charge`]);
  assert.deepEqual(parsed.matched.map((r) => r.source), ['paymentTool', 'default']);
  assert.deepEqual(json.result, parsed);

  // The words for Guard and deny.
  const patch = (body) => fetch(`${base}/api/policies`, { method: 'PATCH', headers: owner, body: JSON.stringify({ ...body, password: VAULT_PIN }) });
  assert.equal((await patch({ argRules: [{ id: 'cap', tool: '*', path: 'amount', op: 'gt', value: 9000, decision: 'deny' }] })).status, 200);
  const denied = await run(['policy', 'check', connId, 'create_charge', '--args', '{"amount":9001}']);
  assert.equal(denied.out.split('\n')[0], `${connId}__create_charge: DENY`);
  assert.match(denied.out, /\n {4}\* deny {2}argRule:cap: /);
  assert.equal((await patch({ toolKinds: { payment: 'guard' } })).status, 200);
  const guarded = await run(['policy', 'check', connId, 'create_charge']);
  assert.equal(guarded.out.split('\n')[0], `${connId}__create_charge: GUARD`);

  // A session cookie of the owner works in place of the password.
  const withCookie = await run(['policy', 'check', connId, 'list_charges'], { LOOP_OWNER_COOKIE: owner.Cookie });
  assert.equal(withCookie.result.decision, 'auto');

  // Errors: not the owner, a wrong password, wrong arguments, an unknown connection, a wrong command.
  await assert.rejects(() => run(['policy', 'check', connId, 'create_charge'], {}), /Set LOOP_OWNER_PASSWORD \(local Loop\) or LOOP_OWNER_COOKIE/);
  await assert.rejects(() => run(['policy', 'check', connId, 'create_charge'], { LOOP_OWNER_PASSWORD: 'not-the-password' }), /Owner sign-in failed \(HTTP 40[13]\)/);
  await assert.rejects(() => run(['policy', 'check', connId, 'create_charge', '--args', '{amount:5}']), /--args must be valid JSON/);
  await assert.rejects(() => run(['policy', 'check', connId, 'create_charge', '--args', '[1]']), /--args must be a JSON object/);
  await assert.rejects(() => run(['policy', 'check', 'no-such-connection', 'create_charge']), /Connection "no-such-connection" not found/);
  for (const argv of [['policy'], ['policy', 'check'], ['policy', 'check', connId], ['policy', 'show', connId, 'create_charge']]) {
    await assert.rejects(() => run(argv), /Usage: loop policy check <connectionId> <tool>/);
  }
  // The help names the command.
  const help = [];
  await runLoopCli(['--help'], { log: (line) => help.push(line), env: {} });
  assert.match(help.join('\n'), /policy check <connectionId> <tool> \[--args '\{\.\.\.\}'\] \[--json\]/);
});

test('a rule for one agent is nearer than the rule of the tool, for that agent only, and opens no lock', async (t) => {
  const run = async (patch, call = { agentId: 'codex' }) => {
    const store = await policyStore(t, { agentTools: { 'codex/crm__add_note': 'auto' }, ...patch });
    const res = await store.evaluateRun({ conn: CRM, toolName: 'add_note', ...call });
    assertConsistent(res);
    return modeOf(res);
  };
  for (const place of [{ default: 'always_ask' }, { connections: { crm: 'always_ask' } }, { tools: { crm__add_note: 'always_ask' } }]) {
    assert.equal(await run(place), 'auto', JSON.stringify(place));
    assert.equal(await run(place, { agentId: 'claude' }), 'always_ask');
    assert.equal(await run(place, {}), 'always_ask');
  }
  for (const guard of [{ default: 'guard' }, { connections: { crm: 'guard' } }, { tools: { crm__add_note: 'guard' } }, { toolKinds: { write: 'guard' } }]) {
    assert.equal(await run(guard), 'guard', JSON.stringify(guard));
  }
  assert.equal(await run({ toolKinds: { write: 'always_ask' } }), 'always_ask');
  assert.equal(await run({}, { agentId: 'codex', referencedSecrets: [{ key: 'CARD', type: 'payment' }] }), 'always_ask');
  assert.equal(await run({ argRules: [{ tool: '*', path: 'to', op: 'eq', value: 'x', decision: 'deny' }] }, { agentId: 'codex', args: { to: 'x' } }), 'deny');

  const agent = { id: 'codex' };
  assert.equal(ruledAgentId({ agent }), 'codex');
  for (const caller of [null, { agent: null }, { agent, lentTo: 'sam' }, { agent, memberAgent: true }, { agent, ownerSession: true }]) assert.equal(ruledAgentId(caller), '');

  const store = await policyStore(t, { agentTools: { 'codex/crm__add_note': 'auto', 'codex/stripe__create_charge': 'auto' } });
  assert.deepEqual((await store.deleteConnection('crm')).agentTools, { 'codex/stripe__create_charge': 'auto' });
  assert.deepEqual((await store.deleteAgent('codex')).agentTools, {}, 'a new agent can get its id');
});

test('an agent that takes low-risk asks to its own app still stops at a payment tool', async (t) => {
  // hostApprovalDelegation "low_risk_ask" lets the app of the agent answer a general tool kind ask. A payment is
  // not one of those: the owner answers it in Loop.
  const { api, base, connId } = await loopWithStripe(t);
  assert.equal((await api('/api/policies', { method: 'PATCH', body: { toolKinds: { write: 'always_ask' } } })).status, 200);
  const created = await api('/api/agents', { method: 'POST', body: { name: 'Delegated host', kind: 'meta-muse', hostApprovalDelegation: 'low_risk_ask' } });
  assert.equal(created.status, 201, created.text);
  const run = async (tool, args) => {
    const res = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${created.json.token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'loop__run', arguments: { tool: `${connId}__${tool}`, arguments: args } } }),
    });
    const text = (await res.json()).result?.content?.[0]?.text || '';
    try { return JSON.parse(text); } catch { return { text }; }
  };
  // A write that moves no money: the general ask goes to the app of the agent, so Loop does not hold the call.
  const write = await run('create_customer', { name: 'Ada' });
  assert.notEqual(write.status, 'approval_required', JSON.stringify(write));
  // A charge: Loop holds it for the owner, also with the tool kind rules on the same level.
  const charge = await run('create_charge', { amount: 500 });
  assert.equal(charge.status, 'approval_required', JSON.stringify(charge));
  assert.match(charge.reason, /payment tools require approval/);
  const pending = (await api('/api/approvals')).json.pending;
  assert.equal(pending.length, 1);
  assert.equal(pending[0].target, `${connId}__create_charge`);
  assert.equal(pending[0].detail.rule, 'paymentTool');
  assert.equal(canAlwaysAllow(pending[0]), false, 'and "Always allow" is not offered for it');
});
