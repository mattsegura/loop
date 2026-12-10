// The panel of an app: what it can do (drawing D3). Its tools in three groups; a tool opens in place for its rule.
import { GROUPS, MODES, heldBySettings, modeWord, rulesOf, toolsOf, toolsPatch } from './app-rules.js';
import { h, icon, kv, lk, note, plural, segment, toggle } from './kit.js';
import { withPin } from './pin.js';

const MANY = 10; // more tools than this: a field to find one
const PAGE = 60; // the tools that a group shows at first

export function toolsView(s) {
  const all = toolsOf(s.app);
  const find = s.find.trim().toLowerCase();
  const found = find ? all.filter((t) => `${t.name} ${t.about}`.toLowerCase().includes(find)) : all;
  return h`<div class="PG one" data-key="tools" data-view tabindex="-1"><div class="PL apn-tl">
    ${all.length > MANY ? h`<label class="IN apn-find">${icon('search')}<input type="search" data-find value="${s.find}" placeholder="Find a tool" aria-label="Find a tool" autocomplete="off"></label>` : ''}
    ${GROUPS.map((g) => groupView(s, g, found.filter((t) => t.group === g.id), Boolean(find)))}
    ${found.length ? '' : h`<p class="Q apn-q">${all.length ? 'No tool has this in its name.' : 'This app has no tools yet.'}</p>`}
  </div></div>`;
}

function groupView(s, g, tools, finding) {
  if (!tools.length) return '';
  const open = finding || s.group === g.id;
  const rule = s.want(`group:${g.id}`, rulesOf(tools, s.ov.policies));
  const [count, what] = [plural(tools.length, 'tool'), tools.length === 1 ? g.one : g.many];
  return h`<div data-key="group:${g.id}">
    <div class="R">${finding ? '' : h`<button type="button" class="hit" data-act="group" data-id="${g.id}" aria-expanded="${String(open)}" aria-label="${g.name}, ${count} ${what}"></button>`}${icon(finding ? 'down' : 'chev')}<div class="T"><b>${g.name}</b><s>${count}<span class="apn-xl"> ${what}</span></s></div>${finding ? '' : segment(MODES, rule, 'group-mode', { label: `Before it uses ${g.name}`, data: { id: g.id } })}</div>
    ${open ? toolList(s, g, tools, finding || !rule) : ''}
  </div>`;
}

function toolList(s, g, tools, mixed) {
  const shown = tools.slice(0, s.limit || PAGE);
  const some = tools.some((t) => t.on);
  return h`<div class="apn-ts">${shown.map((t, i) => toolRow(s, t, i === 0, mixed))}
    <div class="KV apn-mr" data-key="more">${tools.length > shown.length ? lk(`Show ${Math.min(PAGE, tools.length - shown.length)} more`, 'more-tools') : ''}${tools.length > 3 ? lk(some ? 'Turn all of these off' : 'Turn all of these on', 'group-on', { kind: 'm z', data: { id: g.id, on: some ? 'no' : 'yes' } }) : ''}</div></div>`;
}

function toolRow(s, t, first, mixed) {
  const open = s.tool === t.name;
  const rule = mixed ? rulesOf([t], s.ov.policies) : '';
  return h`<div data-key="tool:${t.name}"><div class="KV ${first ? 'nb' : ''}"><button type="button" class="apn-tn mo" data-act="tool" data-name="${t.name}" aria-expanded="${String(open)}">${t.name}</button>${t.on && isFirst(s, t) ? note('First') : ''}${rule && rule !== 'auto' ? note(modeWord(rule)) : ''}${toggle(s.want(`tool:${t.name}`, t.on), 'tool-on', { label: `${t.name}, on`, data: { name: t.name } })}</div>${open ? toolPart(s, t) : ''}</div>`;
}

/** Agents see this tool before the others of its app. */
const isFirst = (s, t) => s.want(`first:${t.name}`, t.accounts.some((a) => a.pinnedTools?.includes(t.name)));

function toolPart(s, t) {
  const account = t.accounts.find((a) => a.id === s.app.id) || t.accounts[0];
  return h`<div class="apn-tp">
    ${t.about ? h`<p>${t.about}</p>` : ''}
    ${kv('Before it acts', segment(MODES, s.want(`rule:${t.name}`, rulesOf([t], s.ov.policies)), 'tool-mode', { label: `Before it uses ${t.name}`, data: { name: t.name } }), { first: true })}
    ${s.check?.tool === t.name && s.check.payment ? h`<p class="Q">It can move money, so Loop asks you each time.</p>` : ''}
    ${t.on ? kv('Show it to agents first', toggle(isFirst(s, t), 'tool-first', { label: `Show ${t.name} to agents first`, data: { name: t.name } })) : ''}
    ${kv('Run it by hand, and see what an agent gets', h`<a class="lk" href="#apps/${encodeURIComponent(account.id)}/try/${encodeURIComponent(t.name)}">Run it</a>`)}
  </div>`;
}

/* ---------- clicks ---------- */

export const toolActs = (s) => {
  const toolsIn = (id) => toolsOf(s.app).filter((t) => t.group === id);
  const named = (hit) => toolsOf(s.app).filter((t) => t.name === hit.dataset.name);
  const setRule = (key, tools, mode) => {
    if (mode === s.want(key, rulesOf(tools, s.ov.policies))) return;
    s.change(key, mode, () => withPin(s.box, s.ui, (password) => s.ui.send('PATCH', '/api/policies', { ...toolsPatch(tools, mode, s.ov.policies), password }))).then((done) => {
      if (done && heldBySettings(tools, mode, s.ov.policies)) s.ui.toast('Your rules in Settings are stricter. They stay.');
    });
  };
  /** Turns tools on or off, in each account. */
  const turn = (tools, on) => {
    const names = new Set(tools.map((t) => t.name));
    return s.each((a) => s.ui.send('PATCH', s.path(a), { disabledTools: on ? (a.disabledTools || []).filter((n) => !names.has(n)) : [...new Set([...(a.disabledTools || []), ...names])] }));
  };
  return {
    group: (hit) => { s.group = s.group === hit.dataset.id ? '' : hit.dataset.id; s.limit = 0; s.tool = ''; s.draw(); },
    'group-mode': (hit) => setRule(`group:${hit.dataset.id}`, toolsIn(hit.dataset.id), hit.dataset.value),
    'group-on': (hit) => {
      const find = s.find.trim().toLowerCase();
      const tools = toolsIn(hit.dataset.id).filter((t) => `${t.name} ${t.about}`.toLowerCase().includes(find));
      s.change('tools', '', () => turn(tools, hit.dataset.on === 'yes'));
    },
    'all-tools': () => s.change('tools', '', () => turn(toolsOf(s.app), true)),
    'more-tools': () => { s.limit = (s.limit || PAGE) + PAGE; s.draw(); },
    tool: (hit) => {
      const name = hit.dataset.name;
      s.tool = s.tool === name ? '' : name;
      s.draw();
      if (!s.tool) return;
      const account = named(hit)[0]?.accounts[0];
      if (account) s.ui.send('POST', '/api/policies/check', { connectionId: account.id, tool: name }).then((got) => { s.check = { tool: name, payment: Boolean(got?.payment) && got.decision === 'always_ask' }; s.draw(); }, () => {});
    },
    'tool-mode': (hit) => setRule(`rule:${hit.dataset.name}`, named(hit), hit.dataset.value),
    'tool-on': (hit) => {
      const name = hit.dataset.name;
      const on = hit.getAttribute('aria-checked') !== 'true';
      s.change(`tool:${name}`, on, () => s.each((a) => s.ui.send('POST', s.path(a, '/tools/toggle'), { toolName: name, enabled: on }), named(hit)[0]?.accounts || []));
    },
    'tool-first': (hit) => {
      const name = hit.dataset.name;
      const pinned = hit.getAttribute('aria-checked') !== 'true';
      s.change(`first:${name}`, pinned, () => s.each((a) => s.ui.send('POST', s.path(a, '/tools/pin'), { toolName: name, pinned }), named(hit)[0]?.accounts || []));
    },
  };
};

/** Escape: closes the open tool, then the open group. → false when nothing here is open. */
export function closeTool(s) {
  if (s.view !== 'tools' || (!s.tool && !s.group)) return false;
  const to = s.tool ? `[data-act=tool][data-name="${CSS.escape(s.tool)}"]` : `[data-act=group][data-id="${s.group}"]`;
  if (s.tool) s.tool = ''; else s.group = '';
  s.draw();
  s.box.querySelector(to)?.focus({ preventScroll: true });
  return true;
}
