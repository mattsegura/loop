// The contracts between the approvals page (public/ui/asks.js) and its routes (lib/routes/approvals-and-policies.mjs):
//   - "Say no to all" is a no to exactly the questions that the page sent, and the answer says which got it.
//   - A yes with "always": when Loop cannot save the rule, the yes stands one time, and a stable reason says why.
//   - A yes with "always" for several Vault items is one change: all of them get their place, or none does.
// The route runs here with a real ApprovalQueue (in memory) and no server. The Vault of the last part is a real one,
// in a folder of the test.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { ApprovalQueue } from '../lib/policies.mjs';
import { MAX_ARG_BINDINGS } from '../lib/secret-kinds.mjs';
import { Vault } from '../lib/vault.mjs';
import { ALWAYS_NOT_SAVED, handleApprovalsAndPoliciesRoute, requestedAlways } from '../lib/routes/approvals-and-policies.mjs';
import { deniedOf, deniedWords } from '../public/ui/asks.js';

/** A Loop with a queue, and the things that the route asks for. `rule(patch)` is the answer of alwaysAllowRule. */
function loop({ agents = ['agt_1'], rule = async () => true, vault = { getMeta: async () => null } } = {}) {
  const queue = new ApprovalQueue();
  const activity = [];
  const rules = [];
  const known = new Map(agents.map((id) => [id, { id, name: id, kind: 'codex' }]));
  const ctx = {
    store: { getAgent: async (id) => known.get(id) || null, list: async () => [] },
    policyStore: { get: async () => ({}) },
    vault,
    memoryStore: null,
    approvalQueue: queue,
    activity: { record: (entry) => activity.push(entry) },
    guardSetupRefusal: async () => null,
    guardPasswordRefusal: async () => null,
    vaultGuardRefusal: async () => null,
    alwaysAllowRule: async (patch) => { rules.push(patch); return rule(patch); },
    allowOtherComputers: null,
    listComputers: null,
    broadcastSse: () => {},
  };
  let n = 0;
  const ask = (over = {}) => queue.create({
    kind: 'run',
    target: 'mailer__send',
    title: 'Send an email',
    detail: { rule: 'default', connectionId: 'mailer', tool: 'send' },
    agentId: 'agt_1',
    agentName: 'Codex',
    fingerprint: `fp-${(n += 1)}`,
    ...over,
  });
  async function call(method, pathname, body) {
    const req = Readable.from(body === undefined ? [] : [Buffer.from(JSON.stringify(body))]);
    req.headers = {};
    const out = { status: 0, json: null };
    const res = { writeHead(status) { out.status = status; }, end(text) { out.json = text ? JSON.parse(text) : null; } };
    const handled = await handleApprovalsAndPoliciesRoute(req, res, { ...ctx, pathname, method });
    assert.equal(handled, true, `${method} ${pathname} is a route`);
    return out;
  }
  const statusOf = (id) => queue.get(id).status;
  return { queue, ask, call, statusOf, activity, rules, post: (pathname, body) => call('POST', pathname, body) };
}

describe('P1-1 "Say no to all": the scope is the list that the page sent', () => {
  it('denies the three questions under "Next" and leaves the open question', async () => {
    const { ask, post, statusOf, activity } = loop();
    const focused = ask();
    const next = [ask(), ask(), ask()];
    const ids = next.map((a) => a.id);

    const got = await post('/api/approvals/decide-all', { decision: 'deny', ids });
    assert.equal(got.status, 200);
    assert.equal(got.json.count, 3);
    assert.deepEqual([...got.json.decidedIds].sort(), [...ids].sort());
    assert.equal(got.json.requested, 3);
    assert.deepEqual(got.json.notDecidedIds, []);
    assert.deepEqual(ids.map(statusOf), ['denied', 'denied', 'denied']);
    assert.equal(statusOf(focused.id), 'pending', 'the question on screen still waits');
    assert.equal(activity.filter((e) => e.method === 'approval/deny').length, 3);
    assert.ok(activity.every((e) => !e.target.includes(focused.id)), 'no record names the open question');
  });

  it('says which questions got the no when another owner answered one first', async () => {
    const { queue, ask, post, statusOf } = loop();
    const focused = ask();
    const [a, b, c] = [ask(), ask(), ask()];
    assert.equal(queue.approve(b.id).ok, true); // somebody said yes in another window

    const got = await post('/api/approvals/decide-all', { decision: 'deny', ids: [a.id, b.id, c.id] });
    assert.equal(got.status, 200);
    assert.equal(got.json.count, 2);
    assert.deepEqual([...got.json.decidedIds].sort(), [a.id, c.id].sort());
    assert.deepEqual(got.json.notDecidedIds, [b.id]);
    assert.equal(statusOf(b.id), 'approved', 'the earlier yes stands');
    assert.equal(statusOf(focused.id), 'pending');

    // What the page says comes from this answer, not from what it sent.
    const sent = [a.id, b.id, c.id];
    assert.equal(deniedOf(got.json, sent), 2);
    assert.equal(deniedWords(deniedOf(got.json, sent), sent.length), 'You said no to 2 questions. 1 had an answer already.');
  });

  it('decides nothing for an empty list, an unknown id, or a list that is not a list', async () => {
    const { ask, post, statusOf, activity } = loop();
    const all = [ask(), ask()];

    const none = await post('/api/approvals/decide-all', { decision: 'deny', ids: [] });
    assert.equal(none.status, 200);
    assert.equal(none.json.count, 0);
    assert.deepEqual(none.json.decidedIds, []);
    assert.equal(none.json.requested, 0);

    const unknown = await post('/api/approvals/decide-all', { decision: 'deny', ids: ['apr_000000000000', '', null] });
    assert.equal(unknown.json.count, 0);
    assert.deepEqual(unknown.json.notDecidedIds, ['apr_000000000000']);

    const bad = await post('/api/approvals/decide-all', { decision: 'deny', ids: all[0].id });
    assert.equal(bad.status, 400);

    assert.deepEqual(all.map((a) => statusOf(a.id)), ['pending', 'pending']);
    assert.equal(activity.length, 0);
  });

  it('refuses `ids: null`: a list that is there and is no list never means every question', async () => {
    for (const decision of ['deny', 'approve']) {
      const { ask, post, statusOf, activity } = loop();
      const all = [ask(), ask()];
      for (const ids of [null, {}, 0, false, '']) {
        const got = await post('/api/approvals/decide-all', { decision, ids });
        assert.equal(got.status, 400, `${decision} with ids ${JSON.stringify(ids)}`);
        assert.equal(got.json.error, 'ids must be a list of approval ids.');
        assert.equal('count' in got.json, false);
      }
      assert.deepEqual(all.map((a) => statusOf(a.id)), ['pending', 'pending'], 'no question got an answer');
      assert.equal(activity.length, 0);
    }
  });

  it('keeps the answer for every question when the request has no list', async () => {
    const { ask, post, statusOf } = loop();
    const all = [ask(), ask()];
    const got = await post('/api/approvals/decide-all', { decision: 'deny' });
    assert.equal(got.json.count, 2);
    assert.equal('requested' in got.json, false);
    assert.deepEqual(all.map((a) => statusOf(a.id)), ['denied', 'denied']);
  });

  it('gives the words of the page for each result', () => {
    assert.equal(deniedWords(1, 1), 'You said no');
    assert.equal(deniedWords(3, 3), 'You said no to 3 questions');
    assert.equal(deniedWords(1, 2), 'You said no to 1 question. 1 had an answer already.');
    assert.equal(deniedWords(0, 1), 'This question had an answer already');
    assert.equal(deniedWords(0, 2), 'These questions had an answer already');
    assert.equal(deniedOf({ count: 5 }, ['a', 'b']), 2, 'never more than the page sent');
    assert.equal(deniedOf({ decidedIds: ['a', 'zz'] }, ['a', 'b']), 1, 'only the ids that the page sent');
  });
});

describe('P2-3 a yes with "always": the yes stands, and a stable reason says why the rule does not', () => {
  // The two routes of a yes, with the body that asks for the same rule.
  const ROUTES = [
    ['approve', (id, alwaysAllow) => [`/api/approvals/${id}/approve`, alwaysAllow === undefined ? {} : { alwaysAllow }]],
    ['decide', (id, alwaysAllow) => [`/api/approvals/${id}/decide`, { decision: 'approve', ...(alwaysAllow === undefined ? {} : { alwaysAllow }) }]],
  ];

  it('has reason codes that do not change', () => {
    assert.deepEqual({ ...ALWAYS_NOT_SAVED }, {
      notOffered: 'not_offered',
      agentGone: 'agent_gone',
      ruleRefused: 'rule_refused',
      secretNotEligible: 'secret_not_eligible',
      secretLimit: 'secret_limit',
      saveFailed: 'save_failed',
      accountUnavailable: 'account_unavailable',
    });
    assert.equal(Object.isFrozen(ALWAYS_NOT_SAVED), true);
    assert.equal(requestedAlways({ alwaysAllow: true }), 'tool');
    assert.equal(requestedAlways({ alwaysAllow: 'agent' }), 'agent');
    assert.equal(requestedAlways({ alwaysAllow: 'everything' }), 'unknown');
    assert.equal(requestedAlways({ alwaysAllow: false }), null);
    assert.equal(requestedAlways({}), null);
    assert.equal(requestedAlways({}, { alwaysAllow: 'connection' }), 'connection');
  });

  for (const [name, of] of ROUTES) {
    it(`/${name}: the agent is gone → approved one time, reason agent_gone`, async () => {
      const { ask, post, statusOf, rules, activity } = loop({ agents: [] });
      const { id } = ask();
      const got = await post(...of(id, 'agent'));
      assert.equal(got.status, 200);
      assert.equal(got.json.approval.status, 'approved');
      assert.equal(got.json.alwaysAllowed, false);
      assert.equal(got.json.alwaysRequested, 'agent');
      assert.equal(got.json.alwaysReason, 'agent_gone');
      assert.equal(statusOf(id), 'approved');
      assert.equal(rules.length, 0, 'no rule was written');
      assert.equal(activity.some((e) => e.method === 'approval/always-allow'), false);
    });

    it(`/${name}: Loop refuses the rule (Guard) → approved one time, reason rule_refused`, async () => {
      for (const [alwaysAllow, requested] of [['agent', 'agent'], [name === 'approve' ? true : 'tool', 'tool']]) {
        const { ask, post, statusOf, rules, activity } = loop({ rule: async () => false });
        const { id } = ask();
        const got = await post(...of(id, alwaysAllow));
        assert.equal(got.status, 200, String(alwaysAllow));
        assert.equal(got.json.approval.status, 'approved');
        assert.deepEqual([got.json.alwaysAllowed, got.json.alwaysRequested, got.json.alwaysReason], [false, requested, 'rule_refused']);
        assert.equal(statusOf(id), 'approved');
        assert.equal(rules.length, 1, 'Loop tried the rule one time');
        assert.equal(activity.filter((e) => e.method === 'approval/approve').length, 1);
        assert.equal(activity.some((e) => e.method === 'approval/always-allow'), false);
      }
    });

    it(`/${name}: the question cannot have the rule → approved one time, reason not_offered`, async () => {
      const { ask, post, rules } = loop();
      // A change of the Loop itself that has no "always" (only "delete" has one), and a scope that Loop does not know.
      const own = ask({ kind: 'action', target: 'connection:add_local', detail: { rule: 'action:add_local' } });
      const one = await post(...of(own.id, name === 'approve' ? true : 'tool'));
      assert.equal(one.status, 200);
      assert.deepEqual([one.json.approval.status, one.json.alwaysAllowed, one.json.alwaysRequested, one.json.alwaysReason], ['approved', false, 'tool', 'not_offered']);

      const other = ask();
      const two = await post(...of(other.id, 'everything'));
      assert.deepEqual([two.json.approval.status, two.json.alwaysAllowed, two.json.alwaysRequested, two.json.alwaysReason], ['approved', false, 'unknown', 'not_offered']);
      assert.equal(rules.length, 0);
    });

    it(`/${name}: the yes is not given a second time after a rule that was not saved`, async () => {
      const { ask, post, statusOf, activity } = loop({ rule: async () => false });
      const { id } = ask();
      const first = await post(...of(id, 'agent'));
      assert.equal(first.json.alwaysReason, 'rule_refused');
      const again = await post(...of(id, 'agent'));
      assert.ok(again.status >= 400, `a second yes is refused (${again.status})`);
      assert.equal('alwaysReason' in (again.json || {}), false);
      assert.equal(statusOf(id), 'approved');
      assert.equal(activity.filter((e) => e.method === 'approval/approve').length, 1, 'one yes in the record');
    });

    it(`/${name}: a rule that Loop saves, and a yes with no rule, answer as before`, async () => {
      const { ask, post, rules } = loop();
      const saved = await post(...of(ask().id, 'agent'));
      assert.equal(saved.status, 200);
      assert.deepEqual([saved.json.alwaysAllowed, saved.json.scope], [true, 'agent']);
      assert.equal('alwaysReason' in saved.json, false);
      assert.deepEqual(rules, [{ agentTools: { 'agt_1/mailer__send': 'auto' } }]);

      const plain = await post(...of(ask().id, undefined));
      assert.equal(plain.status, 200);
      assert.deepEqual(Object.keys(plain.json), ['approval'], 'no rule was asked for: no word about one');
      assert.equal(plain.json.approval.status, 'approved');
    });
  }

  it('/decide: a no never says anything about a rule', async () => {
    const { ask, post, statusOf, rules } = loop();
    const { id } = ask();
    const got = await post(`/api/approvals/${id}/decide`, { decision: 'deny', alwaysAllow: 'agent' });
    assert.equal(got.status, 200);
    assert.deepEqual(Object.keys(got.json), ['approval']);
    assert.equal(statusOf(id), 'denied');
    assert.equal(rules.length, 0);
  });
});

describe('P1 a yes with "always" for several Vault items is one change', () => {
  const ROUTES = [
    ['approve', (id) => [`/api/approvals/${id}/approve`, { alwaysAllow: 'secret' }]],
    ['decide', (id) => [`/api/approvals/${id}/decide`, { decision: 'approve', alwaysAllow: 'secret' }]],
  ];
  const SINK = 'origin:https://pay.example.com';
  const place = (key, argPath) => ({ key, sink: SINK, connectionId: 'pay', tool: 'charge', path: argPath });
  const full = Array.from({ length: MAX_ARG_BINDINGS }, (_, i) => ({ sink: SINK, tool: 'charge', path: `/old/${i}` }));

  /** A Vault with item A (room for a place) and item B (with `bOld` places), and a question that puts both in one call. */
  async function setUp(t, { bOld = full } = {}) {
    const dir = await mkdtemp(path.join(tmpdir(), 'loop-approvals-ux-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const vault = new Vault(dir, { keystore: 'file', kek: null, hosted: false });
    await vault.set('A_KEY', 'value_of_item_a_1234567890', { description: 'Item A' });
    await vault.set('B_KEY', 'value_of_item_b_1234567890', { description: 'Item B' });
    await vault.updateMeta('B_KEY', { kind: 'explicit_arg_secret', argBindings: bOld });
    const the = loop({ vault });
    const question = the.ask({
      target: 'pay__charge',
      title: 'Charge a card',
      detail: { rule: 'unbound_secret:A_KEY,B_KEY', connectionId: 'pay', tool: 'charge', secretPlaces: [place('A_KEY', '/card/number'), place('B_KEY', '/card/code')] },
    });
    // What the file holds, read by a Vault that has nothing in memory.
    const stored = async (key) => {
      const { kind, argBindings, updatedAt } = await new Vault(dir, { keystore: 'file', kek: null, hosted: false }).getMeta(key);
      return { kind, argBindings, updatedAt };
    };
    return { ...the, vault, question, stored, before: { a: await stored('A_KEY'), b: await stored('B_KEY') } };
  }

  for (const [name, of] of ROUTES) {
    it(`/${name}: item B has no room → the yes is one time, and item A is as it was`, async (t) => {
      const { post, statusOf, activity, vault, question, stored, before } = await setUp(t);
      assert.equal(before.b.argBindings.length, MAX_ARG_BINDINGS);
      assert.deepEqual([before.a.kind, before.a.argBindings], [null, []]);
      const writes = vault.writeGeneration;

      const got = await post(...of(question.id));
      assert.equal(got.status, 200);
      assert.equal(got.json.approval.status, 'approved');
      assert.deepEqual([got.json.alwaysAllowed, got.json.alwaysRequested, got.json.alwaysReason], [false, 'secret', 'secret_limit']);
      assert.equal(statusOf(question.id), 'approved');

      assert.deepEqual(await stored('A_KEY'), before.a, 'item A has no new place, and it is not an item for tool arguments now');
      assert.deepEqual(await stored('B_KEY'), before.b);
      assert.equal(vault.writeGeneration, writes, 'the Vault wrote nothing');
      assert.equal(activity.some((e) => e.method === 'approval/always-allow'), false);
    });

    it(`/${name}: both items have room → both get their place in one write`, async (t) => {
      const { post, activity, vault, question, stored, before } = await setUp(t, { bOld: full.slice(0, MAX_ARG_BINDINGS - 1) });
      const writes = vault.writeGeneration;

      const got = await post(...of(question.id));
      assert.equal(got.status, 200);
      assert.deepEqual([got.json.approval.status, got.json.alwaysAllowed, got.json.scope], ['approved', true, 'secret']);
      assert.equal('alwaysReason' in got.json, false);

      const [a, b] = [await stored('A_KEY'), await stored('B_KEY')];
      assert.equal(a.kind, 'explicit_arg_secret');
      assert.deepEqual(a.argBindings, [{ sink: SINK, tool: 'charge', path: '/card/number', connectionId: 'pay' }]);
      assert.equal(b.argBindings.length, MAX_ARG_BINDINGS);
      assert.deepEqual(b.argBindings.at(-1), { sink: SINK, tool: 'charge', path: '/card/code', connectionId: 'pay' });
      assert.deepEqual(b.argBindings.slice(0, -1), before.b.argBindings, 'the places from before stay');
      assert.equal(vault.writeGeneration, writes + 1, 'one write for the two items');
      assert.equal(activity.filter((e) => e.method === 'approval/always-allow').length, 1);
    });

    it(`/${name}: the Vault cannot write → the yes is one time, reason save_failed, and no item changed`, async (t) => {
      const { post, statusOf, activity, vault, question, stored, before } = await setUp(t, { bOld: [] });
      vault._writeRaw = async () => { throw Object.assign(new Error('The disk is full.'), { code: 'ENOSPC' }); };

      const got = await post(...of(question.id));
      assert.equal(got.status, 200);
      assert.deepEqual([got.json.approval.status, got.json.alwaysAllowed, got.json.alwaysRequested, got.json.alwaysReason], ['approved', false, 'secret', 'save_failed']);
      assert.equal(statusOf(question.id), 'approved');
      assert.deepEqual(await stored('A_KEY'), before.a);
      assert.deepEqual(await stored('B_KEY'), before.b);
      assert.equal(activity.some((e) => e.method === 'approval/always-allow'), false);
    });
  }

  it('Vault.addArgBindings: says which item refused, and changes nothing then', async (t) => {
    const { vault, stored, before } = await setUp(t);
    const one = (key, argPath) => ({ key, bindings: [{ sink: SINK, tool: 'charge', path: argPath }] });
    const writes = vault.writeGeneration;

    assert.deepEqual(await vault.addArgBindings([one('A_KEY', '/a'), one('B_KEY', '/b')]), { ok: false, reason: 'limit', key: 'B_KEY' });
    assert.deepEqual(await vault.addArgBindings([one('B_KEY', '/b'), one('A_KEY', '/a')]), { ok: false, reason: 'limit', key: 'B_KEY' });
    assert.deepEqual(await vault.addArgBindings([one('A_KEY', '/a'), one('GONE_KEY', '/b')]), { ok: false, reason: 'missing', key: 'GONE_KEY' });
    assert.deepEqual(await vault.addArgBindings([one('A_KEY', '/a'), one('A_KEY', 'not a pointer')]), { ok: false, reason: 'invalid', key: 'A_KEY' });
    assert.deepEqual(await vault.addArgBindings([one('A_KEY', '/a')], { eligible: (meta) => meta.key !== 'A_KEY' }), { ok: false, reason: 'not_eligible', key: 'A_KEY' });
    assert.deepEqual(await stored('A_KEY'), before.a);
    assert.deepEqual(await stored('B_KEY'), before.b);
    assert.equal(vault.writeGeneration, writes);

    // A place that item B has already is no new place: it fits, and item A gets its own.
    const again = await vault.addArgBindings([one('A_KEY', '/a'), one('B_KEY', '/old/0')]);
    assert.equal(again.ok, true);
    assert.deepEqual(again.metas.map((meta) => [meta.key, meta.argBindings.length]), [['A_KEY', 1], ['B_KEY', MAX_ARG_BINDINGS]]);
    assert.deepEqual((await stored('A_KEY')).argBindings, [{ sink: SINK, tool: 'charge', path: '/a' }]);
    assert.equal(vault.writeGeneration, writes + 1);
  });
});
