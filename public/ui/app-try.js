// One tool, run by hand (drawing D10): #apps/<account id>/try/<tool>. A form from what the tool asks for, and next
// to it what an agent would get. Nothing here is kept: what a tool answers can hold private things.
import { finder } from './app-find.js';
import { fieldsOf, readField, textOf } from './app-form.js';
import { toolsOf } from './app-rules.js';
import { accountName, agentsOf, appsOf } from './facts.js';
import { PRIVATE, acts, askField, btn, busy, clock, confirmIn, empty, field, h, icon, list, lk, logo, note, paint, plural, row, sec, sheet, when } from './kit.js';
import { withPin } from './pin.js';
import { frame } from './shell.js';

const OVERVIEW = '/api/overview';
const TRIED = 6; // the rows of "What you tried"
const FEW = 5; // a tool with more fields than this: the ones that it does not need are behind one click
const LONG = 40000; // an answer can be a whole file: the page shows this many letters of it, and Copy gives all

export default async function tryPage(root, ui, id, name = '') {
  const [{ mcps }, ov] = await Promise.all([ui.api('/api/mcps'), ui.peek(OVERVIEW) || ui.fresh(OVERVIEW)]);
  const app = appsOf(ov).find((one) => one.accounts.some((a) => a.id === id));
  const shown = () => frame({ nav: 'home', back: ui.backLink }); // this is a part of an app, not of Add
  if (!app) {
    paint(root, sheet({ title: 'Try a tool by hand', body: empty({ icon: 'grid', title: 'This app is not in your Loop', action: btn('Go Home', { href: '#home' }) }) }));
    return { shown };
  }
  ui.back(app.name, `#home?app=${encodeURIComponent(id)}`);
  ui.title('Try a tool');
  // The overview does not say what a tool asks for: the whole rows do.
  const accounts = app.accounts.map((a) => mcps.find((m) => m.id === a.id)).filter(Boolean);
  const tools = toolsOf({ accounts }).sort((a, b) => a.name.localeCompare(b.name));

  let tool = null; // the tool on the page
  let account = null; // and the account that runs it
  let fields = [];
  let typed = {}; // what is in the fields
  let wrong = {}; // the fields that do not fit: their sentence
  let all = false; // every field shows
  let as = ''; // '' = you, or the id of an agent
  let out = null; // what came back: { key, ok, ms, text, pictures }
  let running = false;
  let tried = []; // what you ran before: { key, at, tool, account, as, args, word, out }
  const nos = []; // what you did not run after all
  let limit = 12;

  /* ---------- how it looks ---------- */

  const ask = finder(root, ui, { changed: () => { limit = 12; draw(); }, first: '.R > .hit[data-act=pick]' });
  const draw = () => paint(root, sheet({
    title: 'Try a tool by hand',
    body: h`${askField({ placeholder: 'Find a tool' })}${ask.q.trim() || !tool ? toolList() : toolPanel()}${triedList()}`,
  }));

  function toolList() {
    const words = ask.q.trim().toLowerCase();
    const found = tools.filter((t) => `${t.name} ${t.about}`.toLowerCase().includes(words));
    const shown = found.slice(0, limit);
    return h`<div class="apn-tools" data-key="tools">${found.length ? list(shown.map((t) => row({ lead: logo(app, 'ti'), title: h`<span class="apn-mo">${t.name}</span>`, sub: t.about, act: 'pick', data: { name: t.name }, cls: 'sm', end: note(t.on ? '' : 'Off') }))) : h`<p class="Q c">${tools.length ? 'No tool has this in its name.' : `${app.name} has no tools yet.`}</p>`}${found.length > shown.length ? h`<p class="Q c">${lk(`Show ${plural(found.length - shown.length, 'more tool', 'more tools')}`, 'more-tools')}</p>` : ''}</div>`;
  }

  function toolPanel() {
    const few = fields.length <= FEW || all ? fields : fields.filter((f, i) => f.must || i < 3 || typed[f.name] || wrong[f.name]);
    const agents = agentsOf(ov);
    return h`<div class="P apn apn-try" data-key="try">
      <div class="PH">${logo(app, 'mb')}<div class="T"><b>${tool.name}</b>${tool.about ? h`<s title="${tool.about}">${tool.about}</s>` : ''}</div>${accountView()}</div>
      <div class="PG"><div class="apn-form ${PRIVATE}">
        ${few.map(fieldView)}
        ${few.length < fields.length ? h`<p class="apn-all">${lk(`Show ${plural(fields.length - few.length, 'more field')}`, 'all-fields', { kind: 'm' })}</p>` : ''}
        ${agents.length ? field({ label: 'Try it as', value: as, options: [['', 'You'], ...agents.map((a) => [a.id, a.name])], data: { as: '' } }) : ''}
        ${btn('Run it', { act: 'run', kind: 'fw', size: 'lg' })}
      </div><div class="PR apn-out ${PRIVATE}" aria-busy="${String(running)}"><div class="V"><s>What an agent gets</s></div>${out ? h`<div class="cd mo">${out.text.slice(0, LONG)}${out.text.length > LONG ? '…' : ''}</div>${out.pictures.map((src) => h`<img src="${src}" alt="The picture that the tool made">`)}` : h`<p class="Q">${running ? 'Loop runs it now.' : 'Run it, and it shows here.'}</p>`}</div></div>
      <div class="PF">${out ? h`<span class="${out.ok ? 'k' : 'n'}" role="status">${out.ok ? `Done in ${took(out.ms)}` : 'It did not work'}</span>` : ''}<span>Loop asks you first when a tool changes something.</span>${out ? lk('Copy', 'copy', { kind: 'm z' }) : ''}</div>
    </div>`;
  }

  /** The app and the account, at the right. With more accounts, a click chooses another. */
  function accountView() {
    const several = tool.accounts.length > 1;
    const label = app.accounts.length > 1 || account.accountLabel ? `${app.name}, ${accountName(account)}` : app.name;
    return several ? h`<label class="E apn-sel"><span>${label}</span>${icon('down')}<select data-account aria-label="The account">${tool.accounts.map((a) => h`<option value="${a.id}"${a.id === account.id ? h` selected` : ''}>${accountName(a)}</option>`)}</select></label>` : h`<span class="E">${label}</span>`;
  }

  function fieldView(f, i) {
    const value = typed[f.name] ?? f.start;
    const about = f.hint.toLowerCase() === f.label.toLowerCase() ? '' : f.hint;
    const short = about.length <= 60 ? about : '';
    const common = { label: f.label, value, error: wrong[f.name], hint: short ? '' : about, placeholder: short, data: { arg: f.name, ...(i === 0 ? { focus: '' } : {}) } };
    if (f.kind === 'choice' || f.kind === 'yes') {
      const real = f.kind === 'yes' ? [['true', 'Yes'], ['false', 'No']] : f.options.map((v) => [String(v), String(v)]);
      return field({ ...common, hint: about, options: [...(f.must && value ? [] : [['', f.must ? 'Choose one' : 'Not set']]), ...real] });
    }
    if (f.kind === 'secret') return field({ ...common, type: 'password' });
    if (f.kind === 'long') return field({ ...common, area: true });
    if (f.kind === 'lines') return field({ ...common, area: true, hint: about || 'One on each line.', placeholder: '' });
    if (f.kind === 'json') return field({ ...common, area: true, mono: true, hint: about, placeholder: '{ }' });
    return field({ ...common, mode: f.kind === 'number' ? 'decimal' : '' });
  }

  function triedList() {
    const rows = [...nos, ...tried].sort((a, b) => Date.parse(b.at) - Date.parse(a.at)).slice(0, TRIED);
    if (!rows.length) return '';
    return h`<div class="apn-s" data-key="tried">${sec('What you tried')}${list(rows.map((x) => row({ lead: logo(app, 'ti'), title: h`<span class="apn-mo">${x.tool}</span>`, strong: false, act: 'again', data: { key: x.key }, cls: `sm ${out && x.key === out.key ? 'on' : ''}`, end: h`${note(x.word)}<span class="E q apn-at">${timeOf(x.at)}</span>` })))}</div>`;
  }
  const timeOf = (at) => { const text = when(at); return text === 'Now' || !/ago$/.test(text) || /days|weeks/.test(text) ? text : clock(at); };
  const took = (ms) => (ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(1)} seconds`);

  /* ---------- what is on the page ---------- */

  function choose(nextTool, { accountId = account?.id || id, args = {} } = {}) {
    tool = tools.find((t) => t.name === nextTool) || null;
    account = tool ? tool.accounts.find((a) => a.id === accountId) || tool.accounts.find((a) => a.enabled !== false) || tool.accounts[0] : null;
    fields = tool ? fieldsOf(account.tools.find((t) => t.name === tool.name)?.inputSchema) : [];
    typed = Object.fromEntries(fields.filter((f) => args[f.name] !== undefined).map((f) => [f.name, textOf(f, args[f.name])]));
    wrong = {};
    all = false;
    out = null;
  }
  const address = () => `#apps/${encodeURIComponent(account?.id || id)}${tool ? `/try/${encodeURIComponent(tool.name)}` : '/try'}`;

  /** What you ran in this app before. */
  async function loadTried() {
    const { entries } = await ui.api('/api/inspector/trace?limit=100');
    tried = entries.filter((e) => e.source === 'inspector' && e.request?.params?.name === 'loop__run').map((e) => {
      const { tool: target = '', arguments: args = {} } = e.request.params.arguments || {};
      const of = accounts.find((a) => target.startsWith(`${a.id}__`));
      return of && !askOf(e.response) ? { key: e.id, at: e.at, tool: target.slice(of.id.length + 2), account: of.id, as: e.agentId || '', args, word: e.ok ? 'Done' : 'It did not work', out: outOf(e) } : null;
    }).filter(Boolean);
    draw();
  }

  /* ---------- run it ---------- */

  async function run(button) {
    const args = {};
    wrong = {};
    for (const f of fields) {
      try {
        const value = readField(f, typed[f.name] ?? f.start);
        if (value !== undefined) args[f.name] = value;
      } catch (err) { wrong[f.name] = err.message; }
    }
    draw();
    const bad = fields.find((f) => wrong[f.name]);
    if (bad) { root.querySelector(`[data-arg="${CSS.escape(bad.name)}"]`)?.focus(); return; }

    const panel = root.querySelector('.apn-try');
    const rule = await busy(button, () => ui.send('POST', '/api/policies/check', { connectionId: account.id, tool: tool.name })).catch(() => ({}));
    let said = false; // the person said yes
    const sure = async () => {
      const why = rule.payment ? 'It can move money.' : tool.group === 'delete' ? 'Loop cannot undo it.' : tool.group === 'change' ? 'It can change things.' : 'You asked Loop to ask you first.';
      said ||= await confirmIn(panel, { text: `Run ${tool.name} in ${app.name}? ${why}`, yes: 'Run it', no: 'Cancel', red: tool.group === 'delete' });
      return said;
    };
    const call = (more = {}) => ui.send('POST', '/api/inspector/rpc', {
      rpc: { method: 'tools/call', params: { name: 'loop__run', arguments: { tool: `${account.id}__${tool.name}`, account: account.id, arguments: args, ...more } } },
      ...(as ? { agentId: as } : {}),
    });
    let wants = null; // the question of a rule: Loop runs the tool when it is answered
    const answer = (word, body = {}) => ui.send('POST', `/api/approvals/${encodeURIComponent(wants.approvalId)}/${word}`, body);
    const go = async (password) => {
      out = null;
      running = true;
      draw();
      try {
        return await busy(button, async () => {
          const got = wants ? null : await call();
          wants ||= askOf(got.response);
          if (!wants) return got;
          if (!await sure()) return null;
          await answer('approve', password ? { password } : {});
          return call({ approvalId: wants.approvalId, waitForApproval: true });
        });
      } finally { running = false; }
    };
    try {
      const asks = tool.group !== 'look' || (rule.decision || 'auto') !== 'auto';
      const done = (!asks || await sure()) && await withPin(panel, ui, go, { ask: rule.guard === true });
      if (done?.value) out = { ...outOf(done.value), key: done.value.traceId };
      else {
        if (wants) await answer('deny').catch(() => {});
        nos.unshift({ key: `no${nos.length}`, at: new Date().toISOString(), tool: tool.name, account: account.id, as, args, word: 'You said no', out: null });
      }
    } catch (err) { out = { key: '', ok: false, ms: 0, text: err.message, pictures: [] }; }
    draw();
    root.querySelector('.apn-out')?.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    loadTried().catch(() => {});
  }

  /* ---------- clicks and typing ---------- */

  acts(root, {
    run,
    pick: (hit) => {
      choose(hit.dataset.name);
      ask.set('');
      if (location.hash !== address()) ui.go(address());
      root.querySelector('[data-focus]')?.focus({ preventScroll: true });
    },
    again: (hit) => {
      const x = [...nos, ...tried].find((one) => one.key === hit.dataset.key);
      choose(x.tool, { accountId: x.account, args: x.args });
      as = x.as;
      out = x.out && { ...x.out, key: x.key };
      ask.set('');
      history.replaceState(null, '', address());
      window.scrollTo({ top: 0, behavior: 'smooth' });
    },
    'all-fields': () => { all = true; draw(); },
    'more-tools': () => { limit += 60; draw(); },
    copy: () => ui.copy(out.text, 'Copied'),
  });
  root.addEventListener('input', (e) => {
    const { arg } = e.target.dataset;
    if (arg === undefined) return;
    typed[arg] = e.target.value;
    if (wrong[arg]) { delete wrong[arg]; draw(); }
  });
  root.addEventListener('change', (e) => {
    if (e.target.matches('[data-as]')) as = e.target.value;
    if (e.target.matches('[data-account]')) { const args = { ...typed }; choose(tool.name, { accountId: e.target.value }); typed = args; draw(); }
  });
  root.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' || e.target.dataset?.arg === undefined || (e.target.tagName === 'TEXTAREA' && !e.metaKey && !e.ctrlKey)) return;
    e.preventDefault();
    root.querySelector('[data-act=run]')?.click();
  });

  choose(name);
  draw();
  loadTried().catch(() => {});
  return {
    route(next) {
      const [nextId, what, nextTool = ''] = next.path;
      if (what !== 'try' || !accounts.some((a) => a.id === nextId)) return false;
      if (nextTool !== tool?.name || nextId !== account?.id) choose(nextTool, { accountId: nextId });
      draw();
      return true;
    },
    shown,
    busy: () => running || Object.keys(typed).length > 0,
  };
}

/** The question that Loop asks before it runs the tool ({ approvalId }), or null. */
function askOf(response) {
  try {
    const got = JSON.parse(response?.result?.content?.[0]?.text || '');
    return got?.status === 'approval_required' && got.approvalId ? got : null;
  } catch { return null; }
}

/** What an agent gets, from the answer of Loop: { ok, ms, text, pictures }. */
function outOf({ response, durationMs }) {
  const result = response?.result;
  const parts = Array.isArray(result?.content) ? result.content : [];
  const words = parts.filter((p) => p.type !== 'image').map((p) => (p.type === 'text' ? pretty(p.text) : JSON.stringify(p, null, 2)));
  if (!words.length && result?.structuredContent) words.push(JSON.stringify(result.structuredContent, null, 2));
  return {
    ok: !response?.error && result?.isError !== true,
    ms: Number(durationMs) || 0,
    text: response?.error?.message || words.join('\n\n'),
    pictures: parts.filter((p) => p.type === 'image' && /^image\/(png|jpe?g|gif|webp)$/.test(p.mimeType) && /^[A-Za-z0-9+/=]+$/.test(p.data)).map((p) => `data:${p.mimeType};base64,${p.data}`),
  };
}
function pretty(text) {
  try {
    const value = JSON.parse(text);
    return value && typeof value === 'object' ? JSON.stringify(value, null, 2) : String(text);
  } catch { return String(text ?? ''); }
}
