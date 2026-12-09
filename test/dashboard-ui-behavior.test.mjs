// Real linkedom DOM behavior tests for Loop's dashboard UI modules.
// Exercises actual exported browser components instead of source-code regex matching.

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { parseHTML } from 'linkedom';

import { confirmDialog } from '../public/components/confirm-dialog.js';
import { createApprovalDialogController } from '../public/views/approval-dialog.js';
import { renderSkills } from '../public/views/skills-view.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
}[c]));

async function withDom(html, fn) {
  const dom = parseHTML(`<!doctype html><html><body>${html}</body></html>`);
  const { window, document } = dom;
  const store = new Map();
  const saved = {
    window: globalThis.window,
    document: globalThis.document,
    location: globalThis.location,
    history: globalThis.history,
    Element: globalThis.Element,
    Node: globalThis.Node,
    HTMLElement: globalThis.HTMLElement,
    HTMLDialogElement: globalThis.HTMLDialogElement,
    Event: globalThis.Event,
    CustomEvent: globalThis.CustomEvent,
    CSS: globalThis.CSS,
    matchMedia: globalThis.matchMedia,
    MutationObserver: globalThis.MutationObserver,
    requestAnimationFrame: globalThis.requestAnimationFrame,
    setTimeout: globalThis.setTimeout,
    setInterval: globalThis.setInterval,
    localStorage: Object.getOwnPropertyDescriptor(globalThis, 'localStorage'),
  };
  const origSetTimeout = globalThis.setTimeout;
  const origSetInterval = globalThis.setInterval;
  const timers = new Set();
  const intervals = new Set();
  globalThis.setTimeout = (cb, ms, ...args) => {
    const id = origSetTimeout(() => { timers.delete(id); cb(...args); }, ms);
    timers.add(id);
    return id;
  };
  globalThis.setInterval = (cb, ms, ...args) => {
    const id = origSetInterval(cb, ms, ...args);
    intervals.add(id);
    return id;
  };

  let activeEl = document.body;
  Object.defineProperty(document, 'activeElement', {
    configurable: true,
    get: () => activeEl,
  });
  window.HTMLElement.prototype.focus = function focusPatched() {
    activeEl = this;
  };
  if (typeof window.HTMLElement.prototype.getBoundingClientRect !== 'function') {
    window.HTMLElement.prototype.getBoundingClientRect = () => ({ top: 0, bottom: 100, left: 0, right: 100, width: 100, height: 100 });
  }
  if (typeof window.HTMLElement.prototype.getClientRects !== 'function') {
    window.HTMLElement.prototype.getClientRects = () => [{ top: 0, bottom: 40, left: 0, right: 200 }];
  }
  if (typeof window.HTMLElement.prototype.showModal !== 'function') {
    window.HTMLElement.prototype.showModal = function showModalPatched() {
      this.open = true;
      this.setAttribute('open', '');
    };
  }
  if (typeof window.HTMLElement.prototype.close !== 'function') {
    window.HTMLElement.prototype.close = function closePatched() {
      this.open = false;
      this.removeAttribute('open');
      this.dispatchEvent(new window.Event('close'));
    };
  }

  globalThis.window = window;
  globalThis.document = document;
  globalThis.location = { origin: 'http://127.0.0.1:8799', pathname: '/', hash: '#home', href: 'http://127.0.0.1:8799/#home' };
  globalThis.history = {
    state: null,
    pushState(_s, _t, next) { if (typeof next === 'string' && next.includes('#')) globalThis.location.hash = '#' + next.split('#')[1]; },
    replaceState(_s, _t, next) { if (typeof next === 'string' && next.startsWith('#')) globalThis.location.hash = next; },
  };
  globalThis.Element = window.Element;
  globalThis.Node = window.Node;
  globalThis.HTMLElement = window.HTMLElement;
  globalThis.HTMLDialogElement = window.HTMLDialogElement || window.HTMLElement;
  globalThis.Event = window.Event;
  globalThis.CustomEvent = window.CustomEvent;
  const origFormData = globalThis.FormData;
  globalThis.FormData = class LinkedomFormData {
    constructor(form) {
      this._entries = [];
      if (form && typeof form.querySelectorAll === 'function') {
        for (const el of form.querySelectorAll('input[name], textarea[name], select[name]')) {
          const name = el.getAttribute('name');
          if (!name) continue;
          const type = String(el.getAttribute('type') || '').toLowerCase();
          if ((type === 'checkbox' || type === 'radio') && !el.checked) continue;
          this._entries.push([name, el.value ?? el.textContent ?? '']);
        }
      }
    }
    get(name) {
      const hit = this._entries.find(([k]) => k === name);
      return hit ? hit[1] : null;
    }
    getAll(name) {
      return this._entries.filter(([k]) => k === name).map(([, v]) => v);
    }
  };
  globalThis.CSS = { escape: (s) => String(s).replace(/([^\w-])/g, '\\$1') };
  globalThis.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
  globalThis.MutationObserver = class MutationObserver { observe() {} disconnect() {} };
  globalThis.requestAnimationFrame = (cb) => { cb(); return 1; };
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(k, String(v)),
      removeItem: (k) => store.delete(k),
    },
  });

  try {
    return await fn({ window, document });
  } finally {
    for (const id of timers) clearTimeout(id);
    for (const id of intervals) clearInterval(id);
    globalThis.setTimeout = origSetTimeout;
    globalThis.setInterval = origSetInterval;
    globalThis.FormData = origFormData;
    for (const [k, v] of Object.entries(saved)) {
      if (k === 'setTimeout' || k === 'setInterval') continue;
      if (k === 'localStorage') {
        if (v) Object.defineProperty(globalThis, 'localStorage', v);
        else delete globalThis.localStorage;
      } else if (v === undefined) {
        delete globalThis[k];
      } else {
        globalThis[k] = v;
      }
    }
  }
}

test('connection-popup renders truthful hosted-mode notice without Try again or aria-modal', async () => {
  await withDom('<main id="app"><div class="ctl-scroll"></div></main>', async ({ document }) => {
    const { openConnectionPopup, closeConnectionPopup } = await import('../public/connection-popup.js');
    const conn = {
      id: 'local_tool',
      name: 'Local Stdio Tool',
      transport: 'stdio',
      enabled: true,
      profiles: ['all'],
      tools: [],
      authRequired: false,
      lastError: 'Local stdio servers are unavailable in hosted mode',
      readiness: {
        state: 'unsupported_workspace',
        ready: false,
        nextStep: 'Switch to local Loop on your computer to run this stdio server.',
      },
    };
    const ctx = {
      esc,
      toast() {},
      auth: { mode: 'clerk', workspace: 'personal', hosted: true },
      async api(url) {
        if (url === '/api/mcps') return { mcps: [conn] };
        if (url === '/api/policies') return { policies: { default: 'auto', connections: {}, tools: {} } };
        if (url === '/api/agents') return { agents: [], connected: [] };
        if (url === '/api/services') return { services: [] };
        return {};
      },
    };

    try {
      await openConnectionPopup(ctx, 'local_tool');

      const panel = document.querySelector('.cp-root');
      assert.ok(panel, 'connection popup must mount');
      assert.equal(panel.querySelector('[aria-modal="true"]'), null, 'connection panel must not set aria-modal');
      const text = panel.textContent || '';
      assert.match(text, /Cannot run in hosted mode/);
      assert.equal(panel.querySelector('[data-cp-sync]'), null, 'unsupported hosted connection must not show Sync / Try again');
      assert.doesNotMatch(text, /Try again/);
    } finally {
      closeConnectionPopup({ immediate: true, quiet: true, keepHistory: true });
    }
  });
});

test('agent-popup omits aria-modal, fixes broad-rights grammar, and preserves tab focus on click', async () => {
  await withDom('<main id="app"><div class="ctl-scroll"></div></main>', async ({ document }) => {
    const { openAgentPopup, closeAgentPopup } = await import('../public/agent-popup.js');
    const agent = {
      id: 'ag_broad',
      name: 'Claude Code',
      kind: 'claude-code',
      enabled: true,
      profile: 'all',
      trustLevel: 'medium',
      canManage: true,
      memoryAccess: 'read_write',
      secrets: [],
    };
    const ctx = {
      esc,
      toast() {},
      auth: { mode: 'local', workspace: 'local', hosted: false },
      async api(url) {
        if (url === '/api/agents') return { agents: [agent], connected: [], profiles: [{ id: 'all', label: 'All' }] };
        if (url.startsWith('/api/activity')) return { entries: [], total: 0, hasMore: false };
        if (url === '/api/services') return { services: [] };
        return {};
      },
    };

    try {
      await openAgentPopup(ctx, 'ag_broad', 'access');

      const dialog = document.querySelector('[role="dialog"]');
      assert.ok(dialog, 'agent popup must mount a dialog');
      assert.equal(dialog.getAttribute('aria-modal'), null, 'agent popup must not set aria-modal');
      const text = dialog.textContent || '';
      assert.match(text, /Can manage Loop items/);
      assert.doesNotMatch(text, /\[object Object\]/);

      const activityTab = dialog.querySelector('[data-ap-tab="activity"]');
      assert.ok(activityTab, 'Activity tab must exist');
      activityTab.click();
      assert.equal(document.activeElement?.dataset?.apTab, 'activity', 'clicking tab must keep focus on the active tab');
    } finally {
      closeAgentPopup({ immediate: true, quiet: true });
    }
  });
});

test('skills-view renders skills cleanly in DOM', async () => {
  await withDom('<section id="skills-root"></section>', async ({ document }) => {
    const skills = [
      { id: 'release-check', name: 'Release Check', description: 'Verify releases', profiles: ['all'], content: '# Release\n1. Check tests' },
    ];

    const root = document.getElementById('skills-root');
    const uiState = {
      skillSearch: '',
      skillOpenId: null,
      activeProfile: 'all',
      skillCache: new Map(),
      expandedSkills: new Set(),
    };
    await renderSkills(root, 1, null, {
      esc,
      toast() {},
      copyText() {},
      render() {},
      renderLoading() {},
      renderErrorState() {},
      getRenderSeq: () => 1,
      uiState,
      pageTop: () => '',
      extractProfileRecords: () => [{ id: 'all', label: 'All' }],
      customProfilesOf: () => [],
      checkIcon: '✓',
      syncTopChrome() {},
      normalizeActiveProfile: () => 'all',
      profileNameOf: (id) => id,
      itemInActiveProfile: () => true,
      setActiveProfile() {},
      openProfileManager() {},
      canImportFromMac: () => false,
      async api(url) {
        if (url.startsWith('/api/skills')) return { skills };
        if (url.startsWith('/api/profiles')) return { profiles: [{ id: 'all', label: 'All' }] };
        return { items: [], memories: [] };
      },
    });
    assert.match(root.textContent, /Release Check/);
    assert.match(root.textContent, /Verify releases/);
  });
});

test('approval-dialog renders settled and pending approval states cleanly in DOM', async () => {
  await withDom('<main id="app"></main>', async ({ document }) => {
    const ctrl = createApprovalDialogController({
      esc,
      toast() {},
      auth: { mode: 'local', signedIn: true },
      passwordName: () => 'Loop password',
      isAddQuestion: () => false,
      extractApprovalDestination: () => null,
      renderApprovalDetail: () => '<p>Details</p>',
      canAlwaysAllowApproval: () => false,
      canAlwaysAllowConnection: () => false,
      approvalConnectionName: () => 'Stripe',
      renderApprovalBanner: () => {},
      getPendingApprovals: () => [],
      setPendingApprovals: () => {},
      getShownSection: () => 'home',
      async api(url) {
        if (url === '/api/approvals/apr_done') {
          return { approval: { id: 'apr_done', status: 'approved', title: 'Charge $25' } };
        }
        return {};
      },
    });

    await ctrl.openApprovalFocusDialog('apr_done');
    const dlg = document.querySelector('dialog.approval-focus-dialog');
    assert.ok(dlg, 'approval focus dialog must mount');
    assert.match(dlg.textContent, /Allowed once/);
    assert.match(dlg.textContent, /Charge \$25/);

    dlg.querySelector('[data-apf-close]').click();
    assert.equal(document.querySelector('dialog.approval-focus-dialog'), null, 'Done button must close and remove dialog');
  });
});

test('app.css keeps approval line floating fixed and preserves skill markdown list markers', async () => {
  const css = await readFile(path.join(ROOT, 'public', 'app.css'), 'utf8');
  assert.match(css, /\.approval-line\s*\{[\s\S]*?position:\s*fixed;/);
  assert.match(css, /\.skill-markdown ol\s*\{\s*list-style:\s*decimal;\s*\}/);
  assert.match(css, /\.skill-markdown ul\s*\{\s*list-style:\s*disc;\s*\}/);
});

test('approval banner links to Home review and approval row hides dev plumbing + renders Always allow deletes', async () => {
  const { renderApprovalBannerHtml, renderApprovalRowHtml } = await import('./audit/probes/G7/live-app-fns.mjs');
  const pending = [
    {
      id: 'apr_1',
      kind: 'save',
      target: 'connection:delete:aws_mcp',
      title: 'Delete connection "aws-mcp"',
      reason: 'Action "delete" requires approval',
      agentName: 'MausBot',
      detail: {
        type: 'connection',
        action: 'delete',
        id: 'aws_mcp',
        name: 'aws-mcp',
        destination: '/Users/matthewsegura/.local/bin/uvx mcp-proxy-for-aws@1.6.4 https://aws-mcp.us-east-1.api.aws/mcp',
        rule: 'action:delete',
      },
    },
    {
      id: 'apr_2',
      kind: 'save',
      target: 'connection:delete:mobbin',
      title: 'Delete connection "mobbin"',
      reason: 'Action "delete" requires approval',
      agentName: 'MausBot',
      detail: {
        type: 'connection',
        action: 'delete',
        id: 'mobbin',
        name: 'mobbin',
        destination: 'api.mobbin.com',
        rule: 'action:delete',
      },
    },
  ];
  const bannerHtml = await renderApprovalBannerHtml(pending);
  assert.match(bannerHtml, /<a class="approval-line" id="approvals-banner" href="#approvals">/);
  assert.match(bannerHtml, /2 approvals need your OK/);
  assert.match(bannerHtml, />Review<\/span><\/a>/);
  assert.doesNotMatch(bannerHtml, /data-(?:hm-)?(?:approve|deny)/);
  assert.doesNotMatch(bannerHtml, /connection:delete:aws_mcp/);
  assert.doesNotMatch(bannerHtml, /\/Users\/matthewsegura\//);

  const rowHtml = await renderApprovalRowHtml(pending[0], { open: true });
  assert.match(rowHtml, /Always allow deletes/);
  assert.match(rowHtml, /Why it asks: <b>Ask<\/b> on the action “delete”/);
  assert.match(rowHtml, /Local tool on this computer/);
  assert.doesNotMatch(rowHtml, /connection:delete:aws_mcp/);
  assert.doesNotMatch(rowHtml, /\/Users\/matthewsegura\//);
  assert.doesNotMatch(rowHtml, /<dt>type<\/dt>/);
  assert.doesNotMatch(rowHtml, /<dt>action<\/dt>/);
  assert.doesNotMatch(rowHtml, /Action &quot;delete&quot; requires approval/);
});

test('a run approval is not a delete approval and keeps its local command path in the approval row', async () => {
  const { callAppFunction, renderApprovalBannerHtml, renderApprovalRowHtml } = await import('./audit/probes/G7/live-app-fns.mjs');
  assert.equal(await callAppFunction('isDeleteApproval', {
    kind: 'run',
    title: 'Run cleanup helper: run_shell',
    target: 'x',
  }), false);
  assert.equal(await callAppFunction('isDeleteApproval', { kind: 'delete' }), true);
  assert.equal(await callAppFunction('isDeleteApproval', { kind: 'save', target: 'connection:delete:aws_mcp' }), true);
  assert.equal(await callAppFunction('isDeleteApproval', { kind: 'save', target: 'profile:delete', title: 'Delete profile' }), true);
  assert.equal(await callAppFunction('isDeleteApproval', { kind: 'save', target: 'profile:rename', title: 'Rename profile' }), false);

  const destination = '/Users/owner/projects/tidy/cleanup.sh';
  const runItem = {
    id: 'apr_run',
    kind: 'run',
    title: 'Run cleanup helper: run_shell',
    target: 'x',
    agentName: 'MausBot',
    detail: { destination },
  };
  const bannerHtml = await renderApprovalBannerHtml([runItem]);
  assert.match(bannerHtml, /<a class="approval-line" id="approvals-banner" href="#approvals\?id=apr_run">/);
  assert.match(bannerHtml, /MausBot needs your OK/);
  assert.match(bannerHtml, />Review<\/span><\/a>/);
  assert.doesNotMatch(bannerHtml, /data-(?:hm-)?(?:approve|deny)/);

  const rowHtml = await renderApprovalRowHtml(runItem, { open: true });
  assert.match(rowHtml, /\/Users\/owner\/projects\/tidy\/cleanup\.sh/);
  assert.doesNotMatch(rowHtml, /Local tool on this computer/);
});

test('agent-popup renders Approvals controls (Tool approvals + Deleting items in Loop) and saves Auto mode', async () => {
  await withDom('<main id="app"><div class="ctl-scroll"></div></main>', async ({ document }) => {
    const { openAgentPopup, closeAgentPopup } = await import('../public/agent-popup.js');
    const agent = {
      id: 'ag_maus',
      name: 'MausBot',
      kind: 'openmausbot',
      enabled: true,
      profile: 'all',
      canManage: true,
      memoryAccess: 'read_write',
      approvalMode: 'ask',
      secrets: [],
    };
    const calls = [];
    const ctx = {
      esc,
      toast() {},
      auth: { mode: 'local', workspace: 'local', hosted: false },
      async api(url, opts = {}) {
        calls.push({ url, method: opts.method || 'GET', body: opts.body ? JSON.parse(opts.body) : null });
        if (url === '/api/agents') return { agents: [agent], connected: [], profiles: [{ id: 'all', label: 'All' }] };
        if (url === '/api/policies' && (opts.method || 'GET') === 'GET') {
          return { policies: { default: 'auto', actions: { delete: 'always_ask', organize: 'always_ask', cleanup: 'always_ask' } } };
        }
        if (url === '/api/policies' && opts.method === 'PATCH') {
          return { policies: { default: 'auto', actions: { delete: opts.body ? JSON.parse(opts.body).actions.delete : 'auto' } } };
        }
        if (url === '/api/agents/ag_maus' && opts.method === 'PATCH') {
          return { agent: { ...agent, ...JSON.parse(opts.body) } };
        }
        if (url.startsWith('/api/activity')) return { entries: [], total: 0, hasMore: false };
        if (url === '/api/services') return { services: [] };
        return {};
      },
    };

    try {
      await openAgentPopup(ctx, 'ag_maus', 'access');
      const pane = document.querySelector('#ap-pane');
      assert.match(pane.textContent, /Approvals/);
      assert.match(pane.textContent, /Tool approvals/);
      assert.match(pane.textContent, /Deleting items in Loop/);

      const autoToolBtn = pane.querySelector('[data-ap-field="approvalMode"] [data-val="allow"]');
      assert.ok(autoToolBtn, 'Auto button for Tool approvals must exist');
      autoToolBtn.click();
      await new Promise((r) => setTimeout(r, 15));
      assert.ok(calls.some((c) => c.url === '/api/agents/ag_maus' && c.method === 'PATCH' && c.body?.approvalMode === 'allow'));

      const autoDelBtn = document.querySelector('#ap-pane [data-ap-field="deletePolicy"] [data-val="auto"]');
      assert.ok(autoDelBtn, 'Auto button for Deleting items in Loop must exist');
      autoDelBtn.click();
      await new Promise((r) => setTimeout(r, 15));
      assert.ok(calls.some((c) => c.url === '/api/policies' && c.method === 'PATCH' && c.body?.actions?.delete === 'auto'));
    } finally {
      closeAgentPopup({ immediate: true, quiet: true });
    }
  });
});

test('agent-popup offers to approve open non-Guard delete requests when switching deletePolicy to Auto', async () => {
  await withDom('<main id="app"><div class="ctl-scroll"></div></main>', async ({ document }) => {
    const { openAgentPopup, closeAgentPopup } = await import('../public/agent-popup.js');
    const agent = {
      id: 'ag_maus2',
      name: 'MausBot',
      kind: 'openmausbot',
      enabled: true,
      profile: 'all',
      canManage: true,
      memoryAccess: 'read_write',
      approvalMode: 'allow',
      secrets: [],
    };
    const calls = [];
    let refreshed = 0;
    const ctx = {
      esc,
      toast() {},
      refreshApprovals() { refreshed += 1; },
      auth: { mode: 'local', workspace: 'local', hosted: false },
      async api(url, opts = {}) {
        calls.push({ url, method: opts.method || 'GET', body: opts.body ? JSON.parse(opts.body) : null });
        if (url === '/api/agents') return { agents: [agent], connected: [], profiles: [{ id: 'all', label: 'All' }] };
        if (url === '/api/policies' && (opts.method || 'GET') === 'GET') {
          return { policies: { default: 'auto', actions: { delete: 'always_ask' } } };
        }
        if (url === '/api/policies' && opts.method === 'PATCH') {
          return { policies: { default: 'auto', actions: { delete: 'auto' } } };
        }
        if (url === '/api/approvals') {
          return {
            pending: [
              { id: 'apr_del1', kind: 'save', detail: { rule: 'action:delete' } },
              { id: 'apr_del2', kind: 'save', detail: { rule: 'action:delete' } },
              { id: 'apr_guard', kind: 'save', guard: true, detail: { rule: 'action:delete' } },
            ],
          };
        }
        if (url === '/api/approvals/decide-all' && opts.method === 'POST') {
          const b = JSON.parse(opts.body);
          return { ok: true, decision: b.decision, count: b.ids.length, decidedIds: b.ids, skippedGuard: 0 };
        }
        if (url.startsWith('/api/activity')) return { entries: [], total: 0, hasMore: false };
        if (url === '/api/services') return { services: [] };
        return {};
      },
    };

    try {
      await openAgentPopup(ctx, 'ag_maus2', 'access');
      const autoDelBtn = document.querySelector('#ap-pane [data-ap-field="deletePolicy"] [data-val="auto"]');
      assert.ok(autoDelBtn);
      autoDelBtn.click();
      await new Promise((r) => setTimeout(r, 25));

      const confirmDlg = document.querySelector('dialog.cmd-confirm-dlg');
      assert.ok(confirmDlg, 'confirm dialog should offer to approve open delete requests');
      assert.match(confirmDlg.textContent, /Approve 2 open delete requests\?/);
      confirmDlg.querySelector('[data-confirm-yes]').click();
      await new Promise((r) => setTimeout(r, 25));

      const bulkCall = calls.find((c) => c.url === '/api/approvals/decide-all');
      assert.ok(bulkCall, 'confirming should call /api/approvals/decide-all');
      assert.equal(bulkCall.body.decision, 'approve');
      assert.deepEqual(bulkCall.body.ids, ['apr_del1', 'apr_del2']);
      assert.equal(refreshed, 1);
    } finally {
      closeAgentPopup({ immediate: true, quiet: true });
    }
  });
});
