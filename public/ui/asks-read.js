// What an agent asks, in words for a person. The words come from the call itself: its name and its arguments. Loop
// leaves no argument out and cuts none short, and it marks what a person cannot see (a hidden letter, a look-alike
// address), so that the text of an agent cannot fool the one who says yes.
import { appName, profileName } from './facts.js';
import { toolWords } from './did.js';
import { h, plural } from './kit.js';
import { isMadeKey, titleOf as vaultTitleOf } from './vault-words.js';

const list = (v) => (Array.isArray(v) ? v : []);
const isMap = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const capital = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);

/* ---------- text of an agent, shown so that it cannot fool ---------- */

// Letters with no shape, by number: the joiners, the fillers, the blank of braille.
const BLANK = new Set([0x34f, 0x61c, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x180e, 0x2800, 0x3164, 0xffa0]);
const SHAPELESS = /[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Cs}\p{Zl}\p{Zp}]/u;
const JOINS = /[\p{Extended_Pictographic}\p{Script=Arabic}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Malayalam}]/u;

/** Is the letter at i one that a person does not see? (A joiner inside an emoji or a Persian word is right there.) */
function isHidden(chars, i) {
  const c = chars[i];
  if (c === ' ' || c === '\n' || c === '\t') return false;
  const n = c.codePointAt(0);
  if (n === 0x200c || n === 0x200d) return !(JOINS.test(chars[i + 1] || '') && (JOINS.test(chars[i - 1] || '') || (chars[i - 1] || '').codePointAt(0) === 0xfe0f || JOINS.test(chars[i - 2] || '')));
  if (n >= 0xfe00 && n <= 0xfe0f) return !/\p{Emoji}/u.test(chars[i - 1] || '');
  return BLANK.has(n) || (n >= 0xe0100 && n <= 0xe01ef) || SHAPELESS.test(c);
}
const mark = (text) => h`<mark class="ak-hid">${text}</mark>`;

/** A text on the page: { html, hidden } (hidden = how many letters got a mark). A long run of blanks gets one too. */
export function shown(text) {
  const chars = Array.from(String(text ?? '').replace(/\r\n?/g, '\n'));
  const parts = [];
  let plain = '';
  let run = 0;
  let hidden = 0;
  const flush = () => {
    if (run) parts.push(mark(run === 1 ? 'hidden letter' : `${run} hidden letters`));
    run = 0;
    if (!plain) return;
    for (const piece of plain.split(/([\p{Zs}\t]{12,}|\n(?:[\p{Zs}\t]*\n){5,})/u)) {
      if (/^[\p{Zs}\t]{12,}$/u.test(piece)) parts.push(mark(`${piece.length} spaces`));
      else if (/^\n(?:[\p{Zs}\t]*\n){5,}$/u.test(piece)) parts.push(h`${'\n'}${mark(`${piece.split('\n').length - 2} empty lines`)}${'\n'}`);
      else parts.push(piece);
    }
    plain = '';
  };
  chars.forEach((c, i) => {
    if (isHidden(chars, i)) { if (plain) flush(); run += 1; hidden += 1; } else { if (run) flush(); plain += c; }
  });
  flush();
  return { html: h`<bdi>${parts}</bdi>`, hidden };
}

/** What is strange about the addresses in a text: sentences for the person. */
function strangeAddresses(text) {
  const out = [];
  for (const m of String(text ?? '').matchAll(/(?:https?:\/\/)?[^\s<>"'(),;]*(?:@|:\/\/|\.[a-z]{2,})[^\s<>"'(),;]*/gi)) {
    const word = m[0].replace(/[.:!?]+$/, '');
    const isMail = /^[^/:]+@/.test(word) && !/:\/\//.test(word);
    let host = '';
    try { host = new URL(isMail ? `https://${word.split('@').pop()}` : /:\/\//.test(word) ? word : `https://${word}`).hostname; } catch { continue; }
    if (!isMail && /:\/\/[^/]*@/.test(word)) out.push(`This address goes to ${host}: ${word}`);
    else if (/xn--/.test(word)) continue; // it shows itself
    else if (/(^|\.)xn--/.test(host)) out.push(`Some letters in “${word}” are not plain ones. It is really ${host}.`);
    else if (isMail && /[^!-~]/.test(word)) out.push(`Some letters in “${word}” are not plain ones.`);
  }
  return out;
}

/* ---------- the arguments of a call ---------- */

const LABELS = { to: 'To', cc: 'Cc', bcc: 'Bcc', id: 'ID', url: 'Address', uri: 'Address', html: 'HTML', sql: 'SQL', body: 'Text', cmd: 'Command', cwd: 'Folder' };
const words = (key) => String(key).replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[_\-.]+/g, ' ').trim().toLowerCase().replace(/\b(id|url|html|sql|api|pr)\b/g, (w) => w.toUpperCase());
const labelOf = (path) => (path.length === 1 && LABELS[String(path[0]).toLowerCase()]) || capital(path.map((p) => (typeof p === 'number' ? String(p) : words(p))).join(' ')) || 'Value';
const plainOf = (v) => (v === null || v === undefined || v === '' ? '' : v === true ? 'Yes' : v === false ? 'No' : String(v));

/** Every value of the arguments, flat and in their order: [{ path, label, value }]. A very long list ends in one text. */
function fieldsOf(value, most = 60) {
  const out = [];
  const add = (path, v) => out.push({ path, label: labelOf(path), value: v });
  const walk = (v, path) => {
    if (v === null || typeof v !== 'object') { add(path, plainOf(v)); return; }
    const inner = Array.isArray(v) ? v.map((x, i) => [i + 1, x]) : Object.entries(v);
    if (!inner.length) add(path, '');
    else if (path.length > 4) add(path, JSON.stringify(v, null, 2));
    else if (Array.isArray(v) && v.every((x) => x === null || typeof x !== 'object')) add(path, v.map(plainOf).join(v.some((x) => /[\n,]/.test(String(x))) ? '\n' : ', '));
    else for (const [k, x] of inner) walk(x, [...path, k]);
  };
  if (isMap(value)) for (const [k, v] of Object.entries(value)) walk(v, [k]); else if (value !== undefined && value !== null) walk(value, ['value']);
  if (out.length <= most) return out;
  return [...out.slice(0, most), { path: ['rest'], label: 'All the rest', value: out.slice(most).map((f) => `${f.label}: ${f.value}`).join('\n') }];
}

const LONG = 90;
const isLong = (v) => v.length > LONG || v.includes('\n');
const MONEY = /^(?:\p{Sc}|[A-Z]{3}\s)\s?\d[\d.,\s]*$|^\d[\d.,\s]*\s?(?:\p{Sc}|[A-Z]{3})$/u;
const isMoney = (f) => /(^|[^a-z])(amount|total|price|sum|cost|charge|payment|value)([^a-z]|$)/i.test(words(f.path.at(-1))) && MONEY.test(f.value.trim());

/* ---------- what the agent wants to do ---------- */

/** "send an email" → { question: 'Send this email?', yes: 'Send it' }. */
function askWords(act) {
  const [, does, thing] = /^(turn on|turn off|fill in|ask for|\S+)\s*(.*)$/.exec(act) || [];
  if (does === 'use' || !does) return { question: `Let it ${act || 'do this'}?`, yes: 'Allow' };
  if (does === 'read' || does === 'search' || does === 'check') return { question: `Let it ${act}?`, yes: 'Allow' };
  const [go, with2 = ''] = does.split(' ');
  const it = !thing || thing === 'something' ? 'this' : thing.replace(/^an? /, 'this ');
  return { question: `${capital(does)} ${it}?`, yes: capital(with2 && with2 !== 'for' ? `${go} it ${with2}` : `${does} it`) };
}

/** "Move “Demo with Priya” to Today, 4 PM?": a call that only moves an event. */
function moveWords(tool, fields) {
  if (!/(update|move|change|edit|patch|reschedule).*event|event.*(update|move|change|edit|patch|reschedule)/i.test(tool) || fields.length !== 2) return null;
  const name = fields.find((f) => /^(event|title|summary|name)$/i.test(f.path.at(-1)));
  const start = fields.find((f) => /^(start|start_?time|when|time)$/i.test(f.path.at(-1)));
  return name?.value && start?.value ? { question: `Move “${name.value}” to ${start.value}?`, yes: 'Move it', act: 'move an event' } : null;
}

const KINDS = { vault: 'secret', connection: 'app', mcp: 'app', skill: 'skill', memory: 'note', agent: 'agent', project: 'profile', profile: 'profile', schedule: 'schedule', task: 'task' };
const DETAIL = { canManage: 'Can change your Loop', memoryAccess: 'Your notes', approvalMode: 'Before it acts', accessSet: 'Its limit', allowedConnections: 'Only these apps', destination: 'Goes to', notice: 'What this means', referencedSecrets: 'The secret', referencedSecretLabels: 'The secret', approval: 'Before each use', description: 'What it is', type: 'Kind', key: 'Its name', count: 'How many', connection: 'App', content: 'Its text', needs: 'It needs' };
// What the server calls a thing, for a person.
const SAYS = {
  type: { ...KINDS, api_key: 'Key', login: 'Login', payment: 'Card', note: 'Private note', mcp_token: 'Sign-in of an app' },
  memoryAccess: { read_write: 'Reads and saves notes', read: 'Reads notes', none: 'Off' },
  approvalMode: { allow: 'Loop does not ask', ask: 'Loop asks you', guard: 'Your PIN' },
  approval: { auto: 'Loop does not ask', always_ask: 'Loop asks you', guard: 'Your PIN', inherit: 'The same as your other secrets' },
  note: { 'Single-use connect code valid for 10 minutes.': 'Its link works one time, for 10 minutes.', 'Its Connections, Skills, memories and Vault items stay in Loop.': 'Its apps, skills, notes and secrets stay in Loop.' },
};
const sayOf = (what, value) => (Object.hasOwn(SAYS, what) && Object.hasOwn(SAYS[what], String(value)) ? SAYS[what][value] : '');
const INPUTS = { profile: 'Profile', memoryAccess: 'Your notes', canManage: 'Can change your Loop' };

/** A sentence of the server: with the quotes of this page, and right for a key that has no name of its own. */
const tidy = (text) => String(text || '').replace('your saved key a saved', 'a saved').replace(/"([^"]+)"/g, '“$1”');

/** Human-readable display name for a Vault approval target, preferring payload label/description or Vault list metadata over opaque capture_* keys. */
function vaultSecretLabel(ask, detail, { overview, vaultSecrets = [] } = {}) {
  const target = String(ask.target || '');
  if (!/^(?:loop_save:)?vault:/.test(target)) return '';
  const rawKey = String(detail.key || /^(?:loop_save:)?vault:[a-z_]+:(.+)$/.exec(target)?.[1] || '').trim();
  const payloadLabel = [detail.label, detail.displayName, detail.title, detail.description]
    .map((v) => String(v || '').trim())
    .find((v) => v && v !== rawKey && !isMadeKey(v));
  if (payloadLabel) return payloadLabel.length > 80 ? `${payloadLabel.slice(0, 79).trimEnd()}…` : payloadLabel;
  if (!rawKey) return '';
  const matched = list(vaultSecrets).find((s) => s && s.key === rawKey);
  if (!matched) return '';
  const label = String(vaultTitleOf(matched, overview) || '').trim();
  return label && label !== rawKey ? label : '';
}

/** A change of Loop itself (a thing to delete, an agent to add): { question, yes, act, no }. */
function loopWords(ask, secretLabel = '') {
  const target = String(ask.target || '');
  const title = tidy(ask.title).trim();
  const [, kind = '', does = ''] = /^(?:loop_save:)?([a-z]+):([a-z_]+)/.exec(target) || [];
  const what = KINDS[kind] || 'thing';
  const a = /^[aeiou]/.test(what) ? 'an' : 'a';
  const called = (kind === 'vault' && secretLabel) || String(ask.detail?.title || '') || /“(.+)”$/.exec(title)?.[1] || '';
  if (does === 'secret_destination') return { question: title || 'Send your key to a new site?', careful: true, ...(list(ask.detail?.reasons).includes('unbound_secret') || !ask.detail?.reasons ? { yes: 'Allow this site', act: 'send a key to a new site' } : { yes: 'Allow it', act: 'add an app on your own network' }) };
  if (does === 'delete') {
    const all = isMap(ask.detail?.arguments) ? Object.keys(ask.detail.arguments) : [called]; // one, or a list of things
    if (all.length > 1) return { question: `Delete ${plural(all.length, what)}?`, yes: 'Delete them', act: `delete ${plural(all.length, what)}` };
    return { question: `Delete the ${what}${all[0] ? ` “${all[0]}”` : ''}?`, yes: 'Delete it', act: `delete ${a} ${what}` };
  }
  if (does === 'invite') return { question: 'Add this agent?', yes: 'Add it', act: 'add an agent', no: 'Not now' };
  if (does === 'add') return { question: `Add ${/wants to add (.+)$/.exec(title)?.[1] || `this ${what}`}?`, yes: 'Add it', act: `add ${a} ${what}`, no: 'Not now' };
  if (does === 'capture') return { question: 'Keep this secret?', yes: 'Keep it', act: 'save a secret' };
  if (does === 'save') return { question: `${/^Update/i.test(title) ? 'Change' : 'Save'} the ${what}${called ? ` “${called}”` : ''}?`, yes: /^Update/i.test(title) ? 'Change it' : 'Save it', act: `${/^Update/i.test(title) ? 'change' : 'save'} ${a} ${what}` };
  return { question: /\?$/.test(title) ? title : title ? `${title}?` : 'Let it do this?', yes: 'Allow', act: 'change your Loop' };
}

/** Where a key goes: "https://api.stripe.com", or the command of an app on a computer. */
function sinkText(sink) {
  if (typeof sink === 'string') return sink;
  if (!isMap(sink)) return '';
  return sink.origin || sink.url || [sink.command, ...list(sink.args)].filter(Boolean).join(' ') + (sink.cwd ? `\nin ${sink.cwd}` : '');
}

/** The answer that also says yes to the next ones, where the server lets the owner say so: { value, text }, or null. */
function alwaysOf(ask, detail, { act, by, place, agent, secrets, otherComputers }) {
  const rule = String(detail.rule || '');
  const isRun = ask.kind === 'run';
  if (ask.guard) return null;
  if (isRun && rule === 'remote_access:ask_approval') return otherComputers ? { value: 'other_computers', text: 'Always let every agent use your other computers' } : null;
  if (isRun && rule.startsWith('unbound_secret:') && list(detail.secretPlaces).length) return { value: 'secret', text: `Always let agents use ${secrets.map((name) => `“${name}”`).join(' and ')} there` };
  if (rule === 'action:delete') return { value: 'action', text: 'Always let every agent delete things in Loop' };
  // A rule for this agent and this tool; not for the agent of another person, nor for one that always asks.
  if (isRun && /^(default$|tool:|connection:)/.test(rule) && String(ask.target).includes('__') && agent.kind && !/^(ask|guard)$/.test(agent.approvalMode)) return { value: 'agent', text: `Always let ${agent.name} ${act} ${by} ${place}` };
  return null;
}

/** The fields of a question that the person can change before the yes (the profile of a new agent). */
function inputsOf(ask) {
  const spec = ask.uiSpec;
  return Object.values(isMap(spec?.elements) ? spec.elements : {}).filter((e) => ['Select', 'ChoiceGroup', 'Toggle', 'TextInput'].includes(e?.type) && e.props?.name).map(({ type, props }) => ({
    type, name: props.name, label: INPUTS[props.name] || props.label || capital(words(props.name)), hint: INPUTS[props.name] ? '' : props.hint || '', value: spec.state?.values?.[props.name] ?? props.defaultValue ?? '',
    options: list(props.options).map((o) => { const value = String(o.value ?? o); return [value, sayOf(props.name, value) || (props.name === 'profile' && value === 'all' ? 'General' : o.label || value)]; }),
  }));
}

export const agentOf = (ask, overview) => list(overview?.agentKeys).find((a) => a.id === ask.agentId) || { id: ask.agentId, name: ask.agentName || 'An agent' };

/**
 * readAsk(ask, { overview, otherComputers }) → what the page shows of one approval:
 *   agent, app { name, logo }   place 'Gmail Work'   by 'with'   act 'send an email'
 *   question, yes, no           lines [{ label, text }] every short value   texts [{ label, text }] every long one
 *   amount '$48.00' or ''       facts = the lines without that amount, for a page that shows it big
 *   warns [sentences]           inputs [fields]   more [[label, text]] what only a technical person needs
 *   always { value, text }      small: the whole request fits on a row, so the row can have a yes
 */
export function readAsk(ask, { overview, otherComputers = false, vaultSecrets = [] } = {}) {
  const detail = isMap(ask.detail) ? ask.detail : {};
  const accountOf = (id) => list(overview?.mcps).find((m) => m.id === id) || null;
  const account = accountOf(detail.connectionId);
  const isRun = ask.kind === 'run' && Boolean(detail.tool || detail.arguments);
  const name = account ? appName(account) : String(detail.connection || (isRun ? 'an app' : 'Loop'));
  const place = [name, detail.account || account?.accountLabel].filter(Boolean).join(' ');
  const inputs = inputsOf(ask);
  const nameOfAccount = (id) => { const m = accountOf(id); return m ? [appName(m), m.accountLabel].filter(Boolean).join(' ') : id; };
  const valueOf = (k, v) => {
    if (k === 'notice') return tidy(v);
    if (k === 'profile' || k === 'profiles') return Array.isArray(v) ? v.map((id) => profileName(id, overview)) : profileName(v, overview);
    if (k === 'allowedConnections') return list(v).map(nameOfAccount);
    return sayOf(k, v) || v;
  };
  const secrets = list(detail.referencedSecrets).map((s) => (isMap(s) ? s.label || s.key : s)).filter(Boolean).map(String);

  let say;
  let fields;
  let by = 'in';
  const more = [];
  if (isRun) {
    fields = fieldsOf(detail.arguments);
    const tool = detail.providerTool || detail.action || detail.tool;
    const did = toolWords(tool, { app: name });
    by = did.by || 'in';
    say = { act: did.base, ...askWords(did.base), ...moveWords(tool, fields) };
    for (const [k, v] of Object.entries(detail)) {
      if (['connection', 'connectionId', 'account', 'arguments', 'referencedSecrets', 'secretPlaces', 'rule', 'sink', 'destination', 'tool'].includes(k)) continue;
      for (const f of fieldsOf({ [k]: v })) more.push([f.label, f.value]);
    }
    more.unshift(['The tool', String(detail.tool || ask.target || '')], ['Goes to', detail.destination || sinkText(detail.sink)], ['Command', isMap(detail.sink) && detail.sink.command ? sinkText(detail.sink) : ''], ['Why Loop asks', String(ask.reason || '')]);
  } else {
    const secretLabel = vaultSecretLabel(ask, detail, { overview, vaultSecrets });
    say = loopWords(ask, secretLabel);
    const isDelete = detail.action === 'delete';
    fields = isDelete && isMap(detail.arguments) ? Object.entries(detail.arguments).map(([name, about]) => ({ path: ['thing'], label: name, value: plainOf(about) })) : []; // all that it wants to delete, one line each
    for (const [k, v] of Object.entries(detail)) {
      if (['rule', 'action', 'connectionId', 'contentLength'].includes(k) || inputs.some((i) => i.name === k)) continue;
      if (secretLabel && k === 'key') {
        fields.push({ path: ['key'], label: DETAIL.key, value: secretLabel });
        if (String(v || '').trim() && String(v).trim() !== secretLabel) more.push(['Internal key', String(v)]);
        continue;
      }
      if (secretLabel && (k === 'label' || k === 'displayName') && detail.key) continue;
      if (k === 'accountChoice' && isMap(v)) { // which account of an app a new agent gets
        for (const [key, id] of Object.entries(v)) {
          const of = list(overview?.mcps).find((m) => m.serviceKey === key);
          fields.push({ path: [k, key], label: of ? appName(of) : key, value: id === '*' ? 'Any account' : id === '!none' ? 'No account' : accountOf(id)?.accountLabel || 'Main' });
        }
        continue;
      }
      if (k === 'referencedSecrets') { if (!detail.referencedSecretLabels && secrets.length) fields.push({ path: [k], label: DETAIL[k], value: secrets.join(', ') }); continue; }
      if (k === 'sink') { const to = sinkText(v); if (to && !fields.some((f) => f.value.startsWith(to))) fields.push({ path: [k], label: 'Goes to', value: to }); continue; }
      const part = fieldsOf(k === 'arguments' ? v : { [k]: valueOf(k, v) });
      if (k === 'reasons' || (k === 'type' && !/^vault:/.test(ask.target)) || (isDelete && /^(id|type|count|arguments)$/.test(k))) more.push(...part.map((f) => [f.label, f.value])); // which one is in the question
      else for (const f of part) fields.push({ ...f, label: f.path.length === 1 && DETAIL[k] ? DETAIL[k] : f.label });
    }
    more.push(['Loop calls it', String(ask.target || '')], ['Why Loop asks', String(ask.reason || '')]);
  }

  const lineOf = ({ label, value, isSecret = false }) => ({ label, text: value, isSecret });
  const nameOf = new Map([
    ...list(vaultSecrets).filter((s) => s?.key).map((s) => [String(s.key), String(vaultTitleOf(s, overview) || s.key)]),
    ...list(detail.referencedSecrets).filter(isMap).map((s) => [String(s.key), String(s.label || s.key)]),
  ]);
  for (const f of fields) {
    const [, key, code] = /^\{\{vault:([^{}:]+)(:code)?\}\}$/.exec(f.value) || [];
    if (key) Object.assign(f, { value: `${code ? 'The code of ' : ''}${nameOf.get(key) || key} from your Vault`, isSecret: true });
  }
  const money = fields.filter(isMoney);
  const amount = money.length === 1 ? money[0].value.trim() : '';
  const lines = fields.filter((f) => !isLong(f.value)).map((f) => ({ ...lineOf(f), isAmount: Boolean(amount) && f === money[0] }));
  const texts = fields.filter((f) => isLong(f.value)).map((f) => ({ ...lineOf(f), main: /^(body|text|message|content|html|markdown|description|note)$/i.test(f.path.at(-1)) }));
  if (secrets.length && isRun) lines.push({ label: secrets.length > 1 ? 'It uses the secrets' : 'It uses the secret', isSecret: true, text: `${secrets.join(', ')}${detail.destination ? `, for ${String(detail.destination).replace(/^https?:\/\//, '')}` : ''}` });
  const facts = lines.filter((l) => !l.isAmount);

  const all = [say.question, ...fields.flatMap((f) => [f.label, f.value])];
  const hidden = all.reduce((n, t) => n + shown(t).hidden, 0);
  const cut = !isRun && detail.contentLength > 0 ? [`This is not all of its text: Loop shows ${String(detail.content || '').length.toLocaleString('en-US')} of ${Number(detail.contentLength).toLocaleString('en-US')} letters.`] : [];
  const warns = [...new Set([...cut, ...(hidden ? ['Some letters here cannot be seen. Loop marks them.'] : []), ...all.flatMap(strangeAddresses)])];
  const inQuestion = say.act === 'move an event';
  const known = !/^use /.test(say.act || '') || lines.length > 0;
  const small = isRun && known && !ask.guard && !warns.length && !secrets.length && !inputs.length && !texts.length && !amount && lines.length <= 3
    && (inQuestion ? say.question.length : lines.reduce((n, l) => n + l.label.length + l.text.length, 0)) <= 110;

  return {
    id: ask.id, ask, guard: Boolean(ask.guard), agent: agentOf(ask, overview), app: { name, logo: account?.logo || (isRun ? '' : 'loop') }, place, by,
    act: say.act, question: say.question, yes: say.yes, no: say.no || 'No', careful: Boolean(say.careful), inQuestion,
    lines: inQuestion ? [] : lines, facts, texts, amount, secrets, warns, inputs, more: more.filter(([, v]) => v), small,
    always: alwaysOf(ask, detail, { act: say.act, by, place, agent: agentOf(ask, overview), secrets, otherComputers }),
  };
}
