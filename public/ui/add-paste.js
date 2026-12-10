// What a person pastes into the field of Add, and what Loop understands from it. It asks nothing and keeps nothing.
//
//   understand('npx -y @playwright/mcp') → { kind: 'command', name: 'Playwright', command: 'npx', args: ['-y', '@playwright/mcp'], env: {} }
//
// null = plain words: search for them. `mask` = the text holds a secret: the field shows this in its place.
// Kinds: link api command config · key env login logins words card · note email · skill skilltext repo · shared bundle invite theirs agentlink self page · computer code script
import { nice } from './names.js';

/* ---------- secrets ---------- */

const DOTS = '•'.repeat(20);
/** "sk_live_…4f2a" → "••••••••••••••••••••4f2a" */
const hide = (secret) => DOTS + (secret.length > 12 ? secret.slice(-4) : '');

// [how the key looks, its app, its name in the Vault, the only site it may go to, where the person finds it]
const KEYS = [
  [/^(sk|rk)_(live|test)_\w{8,}$/, 'Stripe', 'STRIPE_KEY', 'api.stripe.com'],
  [/^whsec_\S{10,}$/, 'Stripe', 'STRIPE_WEBHOOK_SECRET', ''],
  [/^sk-ant-\S{10,}$/, 'Anthropic', 'ANTHROPIC_API_KEY', 'api.anthropic.com'],
  [/^sk-or-\S{10,}$/, 'OpenRouter', 'OPENROUTER_API_KEY', 'openrouter.ai'],
  [/^(gh[opsur]_\w{20,}|github_pat_\w{20,})$/, 'GitHub', 'GITHUB_TOKEN', 'api.github.com'],
  [/^glpat-\S{10,}$/, 'GitLab', 'GITLAB_TOKEN', 'gitlab.com'],
  [/^(xox[abeoprs]|xapp)-\S{10,}$/, 'Slack', 'SLACK_TOKEN', 'slack.com'],
  [/^lin_api_\w{10,}$/, 'Linear', 'LINEAR_API_KEY', 'api.linear.app'],
  [/^(ntn_\w{20,}|secret_\w{40,})$/, 'Notion', 'NOTION_KEY', 'api.notion.com'],
  [/^(AIza[\w-]{30,}|ya29\.\S{20,}|GOCSPX-\S{10,})$/, 'Google', 'GOOGLE_API_KEY', ''],
  [/^A[KS]IA[A-Z0-9]{16}$/, 'AWS', 'AWS_ACCESS_KEY_ID', ''],
  [/^SG\.[\w-]{10,}\.[\w-]{10,}$/, 'SendGrid', 'SENDGRID_API_KEY', 'api.sendgrid.com'],
  [/^re_\w{16,}$/, 'Resend', 'RESEND_API_KEY', 'api.resend.com'],
  [/^sb(p|_secret|_publishable)_\w{16,}$/, 'Supabase', 'SUPABASE_KEY', ''],
  [/^hf_\w{16,}$/, 'Hugging Face', 'HUGGING_FACE_TOKEN', 'huggingface.co'],
  [/^npm_\w{20,}$/, 'npm', 'NPM_TOKEN', 'registry.npmjs.org'],
  [/^shp(at|ss|ca|pa)_\w{16,}$/, 'Shopify', 'SHOPIFY_TOKEN', ''],
  [/^pat\w{14}\.[a-f0-9]{40,}$/, 'Airtable', 'AIRTABLE_TOKEN', 'api.airtable.com'],
  [/^fig[du]_\S{16,}$/, 'Figma', 'FIGMA_TOKEN', 'api.figma.com'],
  [/^pat-(na|eu)\d-\S{16,}$/, 'HubSpot', 'HUBSPOT_TOKEN', 'api.hubapi.com'],
  [/^ph[cx]_\w{20,}$/, 'PostHog', 'POSTHOG_KEY', ''],
  [/^gsk_\w{20,}$/, 'Groq', 'GROQ_API_KEY', 'api.groq.com'],
  [/^r8_\w{20,}$/, 'Replicate', 'REPLICATE_API_TOKEN', 'api.replicate.com'],
  [/^xai-\S{16,}$/, 'xAI', 'XAI_API_KEY', 'api.x.ai'],
  [/^pplx-\S{16,}$/, 'Perplexity', 'PERPLEXITY_API_KEY', 'api.perplexity.ai'],
  [/^tvly-\S{10,}$/, 'Tavily', 'TAVILY_API_KEY', 'api.tavily.com'],
  [/^fc-[a-f0-9]{20,}$/, 'Firecrawl', 'FIRECRAWL_API_KEY', 'api.firecrawl.dev'],
  [/^(AC|SK)[a-f0-9]{32}$/, 'Twilio', 'TWILIO_KEY', 'api.twilio.com'],
  [/^dop_v1_\w{20,}$/, 'DigitalOcean', 'DIGITALOCEAN_TOKEN', 'api.digitalocean.com'],
  [/^vc[a-z]_\w{16,}$/, 'Vercel', 'VERCEL_TOKEN', 'api.vercel.com'],
  [/^sntry[su]_\S{16,}$/, 'Sentry', 'SENTRY_TOKEN', 'sentry.io'],
  [/^sk-(proj-|svcacct-)?[\w-]{20,}$/, 'OpenAI', 'OPENAI_API_KEY', 'api.openai.com'],
];
const AGENT_KEY = /^loop_[\w-]{20,}$/; // a key of one of the agents of a Loop

/** A key, a token: { kind: 'key', app, vault, site, key, mask }. */
function keyOf(text, label = '') {
  const value = text.replace(/^(authorization\s*[:=]\s*)?bearer\s+/i, '').replace(/^["'`]|["'`]$/g, '');
  if (!value || /\s/.test(value)) return null;
  const base = { kind: 'key', key: value, mask: hide(value), app: '', vault: label, site: '', hub: '' };
  if (/^u?ak_[\w-]{12,}$/.test(value)) return { ...base, app: 'Composio', hub: 'composio', vault: label || 'COMPOSIO_API_KEY' };
  if (/^treg_[\w-]{12,}$/.test(value) || /^TREG\w*KEY$/i.test(label)) return { ...base, app: 'treg', hub: 'treg', vault: label || 'TREG_API_KEY' };
  if (AGENT_KEY.test(value)) return { ...base, agent: true };
  const known = KEYS.find(([test]) => test.test(value));
  if (known) return { ...base, app: known[1], vault: label || known[2], site: known[3] };
  if (label || /^eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*$/.test(value)) return base;
  // A long word with digits and letters in it, that is not an address, a file or a version.
  const odd = value.length >= 24 && /\d/.test(value) && /[a-z]/i.test(value) && /^[\w.~+/=:-]+$/.test(value) && !/^(https?:|[a-z]+:\/\/|\.?\/)/i.test(value) && !/\.(com|net|org|io|dev|json|md|js|py)\b/i.test(value);
  return odd && value.split(/[-_.]/).some((part) => part.length >= 16) ? base : null;
}

/** The keys of apps in a text: "here is the key: sk_live_…" → [{ name: 'STRIPE_KEY', value, key }] */
function keysIn(text) {
  const found = new Map();
  for (const word of new Set(text.split(/[\s"'`<>(),;]+/))) {
    const key = keyOf(word.replace(/[.:]+$/, ''));
    if (!key?.app) continue;
    const name = found.has(key.vault) ? `${key.vault}_${found.size + 1}` : key.vault;
    found.set(name, { name, value: key.key, key });
  }
  return [...found.values()];
}

/** The lines of a .env file: [{ name, value }], or null when one line is something else. */
function readEnv(text) {
  const out = [];
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const at = /^(?:export\s+|set\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
    if (!at) return null;
    const quoted = /^(["'`])(.*)\1\s*(?:#.*)?$/.exec(at[2]);
    const value = quoted ? quoted[2] : at[2].replace(/\s+#.*$/, '').trim();
    if (value) out.push({ name: at[1], value });
  }
  return out.length ? out : null;
}

const luhn = (digits) => [...digits].reverse().reduce((sum, ch, i) => { const n = Number(ch) * (i % 2 ? 2 : 1); return sum + (n > 9 ? n - 9 : n); }, 0) % 10 === 0;

/* ---------- commands ---------- */

/** The words of a command line; a word in quotes is one word. */
function shellWords(line) {
  const out = [];
  let word = '';
  let quote = '';
  let open = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote) {
      if (ch === quote) quote = '';
      else if (ch === '\\' && quote === '"' && '"\\$`'.includes(line[i + 1])) { i += 1; word += line[i]; } else word += ch;
    } else if (ch === '"' || ch === "'") { quote = ch; open = true; } else if (ch === '\\') { i += 1; if (line[i] && line[i] !== '\n') word += line[i]; } else if (/\s/.test(ch)) {
      if (word || open) out.push(word);
      word = '';
      open = false;
    } else word += ch;
  }
  if (word || open) out.push(word);
  return out;
}

const PACKAGE_RUNNERS = new Set(['npx', 'bunx', 'pnpx', 'uvx', 'pipx']);
const FILE_RUNNERS = new Set(['node', 'deno', 'bun', 'python', 'python3', 'uv', 'pnpm', 'yarn', 'tsx']);
const BOXES = new Set(['docker', 'podman']);
const isRunner = (word) => PACKAGE_RUNNERS.has(word) || FILE_RUNNERS.has(word) || BOXES.has(word);
const isUrl = (word) => /^https?:\/\/\S+$/i.test(word || '');

/** "@playwright/mcp@latest" → "Playwright"; "mcp-server-git" → "Git"; "/Users/me/acme/dist/index.js" → "Acme" */
export function nameOfPackage(spec) {
  const path = String(spec).replace(/^git\+/, '').replace(/(.)@[^/@]*$/, '$1').replace(/(\[.*\]|==.*)$/, '').replace(/:[\w.-]+$/, '');
  const steps = path.split('/').filter(Boolean);
  const bare = (word) => word.replace(/^@/, '').replace(/\.(m?js|c?js|ts|py|git)$/i, '').replace(/^(mcp[-_]?server[-_]?|server[-_]|mcp[-_]?)/i, '').replace(/([-_]?mcp([-_]server)?|[-_]server)$/i, '');
  for (const step of steps.reverse()) {
    const word = bare(step);
    if (word && !/^(index|main|server|cli|src|dist|build|bin|run|app|start|latest|modelcontextprotocol)$/i.test(word)) return nice(word);
  }
  return '';
}

function nameOfCommand(command, args) {
  const base = command.split('/').pop();
  if (BOXES.has(base)) {
    const takes = /^(-e|--env|-v|--volume|--mount|--name|--network|-p|--publish|--env-file|-w|-u|--user|--platform|--entrypoint|--pull|-l|--add-host)$/;
    for (let i = args.indexOf('run') + 1; i < args.length; i += 1) {
      if (takes.test(args[i])) i += 1;
      else if (!args[i].startsWith('-')) return nameOfPackage(args[i]);
    }
    return '';
  }
  if (!isRunner(base)) return nameOfPackage(base);
  for (let i = 0; i < args.length; i += 1) {
    if (/^(-p|--package|--from|-m)$/.test(args[i]) && args[i + 1]) return nameOfPackage(args[i + 1]);
    if (/^(run|dlx|exec|x|tool)$/.test(args[i]) || args[i].startsWith('-')) { if (/^(--directory|--project|--with|-C)$/.test(args[i])) i += 1; continue; }
    return nameOfPackage(args[i]);
  }
  return '';
}

/** Takes `--env KEY=value` and `--header "Name: value"` and the like out of the words of `claude mcp add …`. */
function mcpAdd(words) {
  const env = {};
  const headers = {};
  const rest = [];
  let transport = '';
  let url = '';
  for (let i = 0; i < words.length; i += 1) {
    const word = words[i];
    if (word === '--') { rest.push(...words.slice(i + 1)); break; }
    const [flag, inline] = /^(--?[\w-]+)=(.+)$/.exec(word)?.slice(1) || [word];
    const take = () => inline ?? words[(i += 1)] ?? '';
    if (/^(-e|--env)$/.test(flag)) { const [k, ...v] = take().split('='); if (k) env[k] = v.join('='); } else if (/^(-H|--header)$/.test(flag)) { const at = take(); const cut = at.indexOf(':'); if (cut > 0) headers[at.slice(0, cut).trim()] = at.slice(cut + 1).trim(); } else if (/^(-t|--transport)$/.test(flag)) transport = take();
    else if (/^(-u|--url|--httpUrl)$/.test(flag)) url = take();
    else if (/^(-s|--scope|--client-id|--callback-port|--bearer-token-env-var)$/.test(flag)) take();
    else if (rest.length < 2 && word.startsWith('-')) continue;
    else rest.push(word);
  }
  return { env, headers, rest, transport, url };
}

function command(line, origin) {
  let words = shellWords(line.replace(/^[$>]\s+/, ''));
  const env = {};
  while (/^[A-Za-z_]\w*=/.test(words[0] || '')) { const [k, ...v] = words.shift().split('='); env[k] = v.join('='); }
  if (words[0] === 'env') words = words.slice(1);
  const base = (words[0] || '').split('/').pop();
  if (!base || words.length < 2) return null;

  if (words[1] === 'mcp' && /^(add|add-json)$/.test(words[2]) && /^(claude|codex|gemini|cursor|opencode|qwen|droid|amp|openclaw|copilot)$/.test(base)) {
    if (words[2] === 'add-json') return config(words.slice(4).join(' ') || '', words[3]);
    const got = mcpAdd(words.slice(3));
    const [name, ...run] = got.rest;
    const url = got.url || (isUrl(run[0]) ? run[0] : isUrl(name) ? name : '');
    if (url) return link(url, origin, { headers: got.headers, name: isUrl(name) ? '' : nice(name || '') });
    return run.length ? commandOf(run, { ...env, ...got.env }, nice(name)) : null;
  }
  if (/^(code|cursor|code-insiders)$/.test(base) && words[1] === '--add-mcp') return config(words[2] || '');
  if (base === 'curl') return curl(words.slice(1), origin);
  if (PACKAGE_RUNNERS.has(base)) {
    const at = words.findIndex((w, i) => i > 0 && !w.startsWith('-'));
    const pack = (words[at] || '').replace(/(.)@[^/@]*$/, '$1');
    if (pack === 'skills' || pack === 'add-skill') { const target = words.slice(at + 1).find((w) => w !== 'add' && !w.startsWith('-')); return target ? { kind: 'skill', url: target, name: nameOfPackage(target) } : null; }
    if (/^(mcp-remote|add-mcp|@mcp\/remote)$/.test(pack)) {
      const got = mcpAdd(words.slice(at + 1));
      if (isUrl(got.rest[0])) return link(got.rest[0], origin, { headers: got.headers });
      if (got.rest[0]) return commandOf(['npx', '-y', ...got.rest], { ...env, ...got.env });
    }
    return at > 0 ? commandOf(words, env) : null;
  }
  if (BOXES.has(base)) return words.includes('run') ? commandOf(words, env) : null;
  if (FILE_RUNNERS.has(base)) return words.slice(1).some((w) => /[/.@:-]/.test(w)) ? commandOf(words, env) : null;
  return /^(\/|~\/|\.\/)/.test(words[0]) ? commandOf(words, env) : null;
}

function commandOf(words, env = {}, name = '') {
  const [run, ...args] = words;
  const secrets = Object.keys(env);
  const line = [run, ...args].map((w) => (/\s/.test(w) ? `"${w}"` : w)).join(' ');
  return {
    kind: 'command',
    name: name || nameOfCommand(run, args) || 'An app',
    command: run,
    args,
    env,
    line,
    ...(secrets.length || args.some((a) => keyOf(a)) ? { mask: [...secrets.map((k) => `${k}=••••`), ...[run, ...args].map((w) => (keyOf(w) ? '••••' : w))].join(' ') } : {}),
  };
}

function curl(words, origin) {
  const got = mcpAdd(words.filter((w) => !/^-(sS|fsSL|s|S|f|L|sSL)$/.test(w)));
  const url = words.find(isUrl);
  if (!url) return null;
  return link(url, origin, { headers: got.headers });
}

/* ---------- the settings of another app: JSON or TOML ---------- */

const webAddress = (url) => (isUrl(url) ? url : '');
/** The names of what an API can do. */
const toolsOf = (spec) => Object.values(spec.paths || {}).flatMap((path) => Object.entries(path || {}).filter(([how]) => /^(get|post|put|patch|delete)$/.test(how)).map(([how, one]) => String(one?.operationId || one?.summary || how)));

function config(text, only = '') {
  let body = text;
  if (only) body = `{"mcpServers":{${JSON.stringify(only)}:${text}}}`;
  const found = new Map(); // its name there → the command that it runs ('' = it is a link)
  const add = (name, run = '') => { if (name && !found.has(name)) found.set(name, run); };
  /** The command of an app, with each key in it as dots. */
  const runOf = (x) => (x.command ? [...Object.keys(x.env || {}).map((k) => `${k}=••••`), x.command?.path || x.command, ...(Array.isArray(x.args || x.command?.args) ? x.args || x.command.args : [])].flat().map((w) => (keyOf(String(w)) ? '••••' : String(w))).join(' ') : '');
  let json = null;
  try { json = JSON.parse(body); } catch { try { json = JSON.parse(`{${body.replace(/,\s*$/, '')}}`); } catch { /* not plain JSON */ } }
  if (json && typeof json === 'object') {
    if (json.openapi || json.swagger) return { kind: 'api', how: 'openapi', specText: text, name: String(json.info?.title || 'An API'), url: webAddress(json.servers?.[0]?.url || (json.host ? `https://${json.host}${json.basePath || ''}` : '')), tools: toolsOf(json) };
    if (json.type === 'service_account' || json.private_key) return { kind: 'key', app: 'Google', vault: 'GOOGLE_SERVICE_ACCOUNT', site: '', hub: '', key: text, mask: 'A Google service account key' };
    const isApp = (x) => x && typeof x === 'object' && !Array.isArray(x) && (x.command || x.url || x.serverUrl || x.httpUrl);
    const walk = (node, depth) => {
      if (!node || typeof node !== 'object' || depth > 5) return;
      if (Array.isArray(node)) { node.forEach((x) => { if (isApp(x)) add(x.name || x.id || '', runOf(x)); }); return; }
      for (const [key, value] of Object.entries(node)) { if (isApp(value)) add(key, runOf(value)); else walk(value, depth + 1); }
    };
    if (isApp(json)) add(json.name || nameOfCommand(String(json.command?.path || json.command || ''), (json.args || []).map(String)) || (json.url ? nameOfHost(new URL(json.url).hostname) : ''), runOf(json));
    else walk(json, 0);
    if (!found.size) return null;
  } else {
    const plainRun = (text) => [/(?:^|[\s,{])"?command"?\s*[:=]\s*"([^"]*)"/.exec(text)?.[1], ...(/(?:^|[\s,{])"?args"?\s*[:=]\s*\[([^\]]*)\]/.exec(text)?.[1].match(/"[^"]*"/g) || []).map((w) => w.slice(1, -1))].filter(Boolean).map((w) => (keyOf(w) ? '••••' : w)).join(' ');
    const heads = [...body.matchAll(/^\s*\[(?:mcp_servers|mcpServers|mcp\.servers)\.("?)([^\].]+)\1\]\s*$/gm)];
    heads.forEach((m, i) => add(m[2], plainRun(body.slice(m.index, heads[i + 1]?.index))));
    if (!found.size) {
      const apps = [...body.matchAll(/"([\w .@/-]{1,60})"\s*:\s*\{\s*(?:\/\/[^\n]*\n\s*)*"(?:command|url|type|serverUrl|httpUrl|args|transport|env)"/g)];
      apps.forEach((m, i) => add(m[1], plainRun(body.slice(m.index, apps[i + 1]?.index))));
    }
    if (!found.size || !/(command|url)["\s]*[:=]/.test(body)) return null;
  }
  const names = [...found.keys()].map((name) => nameOfPackage(name) || nice(name));
  return { kind: 'config', text: body, names, runs: [...found.values()].filter(Boolean), mask: names.length === 1 ? `The settings of ${names[0]}` : `The settings of ${names.length} apps` };
}

/** cursor://…/mcp/install?name=x&config=<base64> and vscode:mcp/install?<json> */
function deepLink(text) {
  const cursor = /^cursor:\/\/\S*\/mcp\/install\?(.+)$/i.exec(text);
  const code = /^vscode(?:-insiders)?:mcp\/install\?(.+)$/i.exec(text);
  try {
    if (cursor) { const q = new URLSearchParams(cursor[1]); return config(atob(q.get('config') || ''), q.get('name') || 'app'); }
    if (code) { const { name, ...rest } = JSON.parse(decodeURIComponent(code[1])); return config(JSON.stringify(rest), name || 'app'); }
  } catch { /* not a link that Loop can read */ }
  return null;
}

/* ---------- links ---------- */

const HOSTED = /\.(vercel\.app|fly\.dev|workers\.dev|pages\.dev|railway\.app|onrender\.com|herokuapp\.com|netlify\.app|ngrok\.(app|io)|ngrok-free\.app|run\.app|azurewebsites\.net|github\.io)$/;
/** The site of a host: "mcp.linear.app" → "linear.app". Two hosts of one site are one app. */
export function siteOf(host) {
  const labels = String(host || '').toLowerCase().split('.').filter(Boolean);
  if (labels.length <= 2 || HOSTED.test(`.${labels.join('.')}`)) return labels.join('.');
  return labels.slice(/^(co|com|net|org|gov|ac|edu)$/.test(labels.at(-2)) && labels.at(-1).length === 2 ? -3 : -2).join('.');
}
export function nameOfHost(host) {
  const h = String(host || '').toLowerCase();
  if (/^(localhost|127\.|\[|10\.|192\.168\.)/.test(h)) return 'My app';
  const label = HOSTED.test(h) ? h.split('.')[0] : siteOf(h).split('.')[0];
  return nice(label.replace(/^mcp[-_]|[-_]mcp$/g, '') || label);
}

function link(text, origin, { headers = {}, name = '' } = {}) {
  let url;
  try { url = new URL(text); } catch { return null; }
  const host = url.hostname.toLowerCase().replace(/^www\./, '');
  const path = url.pathname;
  const here = url.origin === origin;
  const device = url.searchParams.get('loop-device') || '';
  if (device && (here || host === 'useloop.sh')) return { kind: 'code', code: device };
  if (here || /(^|\.)useloop\.sh$/.test(host)) {
    const shared = /^\/s\/([\w-]{6,})\/?$/.exec(path);
    if (shared) return { kind: 'shared', here, token: shared[1], url: url.href };
    if (/^#install=v1\.[\w-]+$/.test(url.hash)) return { kind: 'bundle', hash: url.hash };
    if (/^\/connect\/[0-9a-f]{48}$/.test(path)) return { kind: 'theirs', here, url: url.href, mask: `${url.host}/connect/••••` };
    if (/^\/p\//.test(path) || /^\/invite/.test(path)) return { kind: 'invite', here, url: url.href, mask: `${url.host}${path.slice(0, 8)}••••` };
    if (/^\/a\//.test(path)) return { kind: 'agentlink', here, url: url.href, mask: `${url.host}/a/••••` };
    if (path === '/mcp') return { kind: 'self' };
    if (here) return { kind: 'page', hash: url.hash.length > 1 ? url.hash : '#home' };
  }
  const file = path.split('/').filter(Boolean);
  if (/(^|\/)SKILL\.md$/i.test(path) || host === 'skills.sh') return { kind: 'skill', url: url.href, name: nice(file.at(/skill\.md$/i.test(path) ? -2 : -1) || 'A skill') };
  if (host === 'npmjs.com' && file[0] === 'package') return commandOf(['npx', '-y', file.slice(1, file[1]?.startsWith('@') ? 3 : 2).join('/')]);
  if (host === 'pypi.org' && file[0] === 'project') return commandOf(['uvx', file[1] || '']);
  if (/^(github|gitlab)\.com$/.test(host) && file.length >= 2 && !/^(settings|apps|marketplace|orgs|features|login)$/.test(file[0])) {
    const repo = `${file[0]}/${file[1].replace(/\.git$/, '')}`;
    return /(^|\/)skills?(\/|$)/i.test(file.slice(1).join('/')) ? { kind: 'skill', url: url.href, name: nice(file.at(-1)) } : { kind: 'repo', url: url.href, name: repo };
  }
  const last = file.at(-1) || '';
  const secret = Boolean(url.username || url.password || Object.keys(headers).length || [...url.searchParams].some(([k, v]) => /key|token|secret|auth|pass|sig/i.test(k) || keyOf(v)));
  const base = {
    url: url.href,
    host,
    name: name || nameOfHost(host),
    headers,
    ...(secret ? { mask: `${url.protocol}//${url.host}${path === '/' ? '' : path}${url.search ? '?••••' : ''}` } : {}),
  };
  if (/^(openapi|swagger|api-docs)[\w.-]*$/i.test(last) && !/mcp/.test(host)) return { ...base, kind: 'api', how: 'openapi' };
  if (/^graphql$/i.test(last)) return { ...base, kind: 'api', how: 'graphql' };
  return { ...base, kind: 'link', server: /(^|\.)mcp\./.test(host) || file.some((step) => /^(mcp|sse)$/i.test(step)) };
}

const DOMAIN = /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(com|ai|io|dev|app|net|org|sh|co|so|me|us|uk|de|fr|es|it|nl|ch|at|be|ca|au|in|jp|eu|gg|xyz|tech|cloud|run|site|to|fm|tv|gov|edu|info|biz|pro|studio|design|agency|tools|page|land|world|digital)(:\d+)?(\/\S*)?$/i;

/* ---------- the question of this file ---------- */

const unwrap = (text) => text.replace(/^```[\w-]*\n([\s\S]*?)\n?```$/, '$1').replace(/^`([^`]+)`$/, '$1').replace(/^<(https?:\/\/[^>]+)>$/, '$1').trim();

/** The parts of a pasted login, with the names that the form of the Vault has. */
export function loginIn(text) {
  const line = (words) => new RegExp(`^\\s*(?:${words})\\s*[:=]\\s*(.+?)\\s*$`, 'im').exec(text)?.[1] || '';
  if (/^otpauth:/i.test(text)) {
    const [, who = ''] = /\/\/[^/]*\/([^?]*)/.exec(text) || [];
    const [, issuer = ''] = /[?&]issuer=([^&]*)/i.exec(text) || [];
    const plain = (part) => { try { return decodeURIComponent(part.replace(/\+/g, ' ')).trim(); } catch { return ''; } };
    return { name: plain(issuer) || (plain(who).includes(':') ? plain(who).split(':')[0] : ''), username: plain(who).replace(/^.*:\s*/, ''), otp: text };
  }
  const address = line('url|link|site|web ?site|address') || /https?:\/\/\S+/.exec(text)?.[0] || '';
  let sites = '';
  try { sites = new URL(/^https?:/i.test(address) ? address : `https://${address}`).hostname.replace(/^www\./, ''); } catch { /* it has no address */ }
  return { name: line('name|title|app|service') || (sites ? nice(siteOf(sites).split('.')[0]) : ''), sites, username: line('user ?name|user|e-?mail|login|account'), value: line('pass(?:word|code|phrase)?|pwd'), otp: line('otp|2fa|totp|one-time code') };
}

/** What this text is, or null for plain words. `pasted` = it came from the clipboard, so a long text is a note. */
export function understand(raw, { origin = globalThis.location?.origin || '', pasted = false } = {}) {
  const text = unwrap(String(raw ?? '').trim());
  if (!text) return null;
  const lines = text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const oneWord = !/\s/.test(text);

  if (/^-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) return { kind: 'key', app: '', vault: 'PRIVATE_KEY', site: '', hub: '', key: text, mask: 'A private key' };
  if (/^[{[]/.test(text) || /^"[\w .-]+"\s*:\s*\{/.test(text) || /^\s*\[(mcp_servers|mcpServers|mcp\.servers)\./m.test(text)) { const got = config(text); if (got) return got; }
  if (/^(openapi|swagger):\s*["']?\d/m.test(text) && lines.length > 3) return { kind: 'api', how: 'openapi', specText: text, name: /title:\s*["']?(.+?)["']?\s*$/m.exec(text)?.[1] || 'An API', url: webAddress(/^servers:\s*\n\s*-\s*url:\s*["']?(\S+?)["']?\s*$/m.exec(text)?.[1]) };
  if (/^---\r?\n(?:.*\r?\n)*?name:\s*\S.*\r?\n(?:.*\r?\n)*?---\s*(\r?\n|$)/.test(text)) return { kind: 'skilltext', text, name: nice(/^name:\s*["']?(.+?)["']?\s*$/m.exec(text)[1]) };
  if (/^[$>\s]*(curl|wget)\b.*\|\s*(sudo\s+)?(ba|z)?sh\b/s.test(text)) return { kind: /\/\/([\w-]+\.)*useloop\.sh\//.test(text) ? 'computer' : 'script' };
  if (/^(cursor|vscode|vscode-insiders):/i.test(text)) { const got = deepLink(text); if (got) return got; }
  if (/^otpauth:\/\//i.test(text)) return { kind: 'login', text, mask: 'The code of a login' };

  const env = /^(export\s+)?[A-Za-z_]\w*\s*=/.test(lines.find((line) => !line.startsWith('#')) || '') ? readEnv(text) : null;
  if (env && (env.length > 1 || (/^[A-Z][A-Z0-9_]+$/.test(env[0].name) && !/\s/.test(env[0].value)))) {
    if (env.length > 1) return { kind: 'env', entries: env, mask: `${env.length} secrets` };
    return keyOf(env[0].value, env[0].name) || { kind: 'key', app: '', vault: env[0].name, site: '', hub: '', key: env[0].value, mask: hide(env[0].value) };
  }

  if (!oneWord) {
    const run = command(text.replace(/\\\r?\n/g, ' ').split(/\r?\n/)[0].trim(), origin);
    if (run) return run;
    const header = /^(authorization|x-api-key|api-key|x-auth-token)\s*[:=]\s*(.+)$/i.exec(text);
    if (header || /^bearer\s+\S{12,}$/i.test(text)) { const got = keyOf(header ? header[2] : text); if (got) return got; }
  }
  if (/^#install=v1\.[\w-]+$/.test(text)) return { kind: 'bundle', hash: text };
  if (oneWord && isUrl(text)) return link(text, origin);
  const inside = text.match(/https?:\/\/\S+/g);
  if (!oneWord && inside?.length === 1 && text.length - inside[0].length < 24) return link(inside[0].replace(/[).,;]+$/, ''), origin);
  if (/^LP-[A-Z0-9]{4}-[A-Z0-9]{4}$/i.test(text)) return { kind: 'computer' };
  if (/^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/.test(text)) return { kind: 'code', code: text };
  if (/^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(text)) return { kind: 'email', email: text };
  const digits = text.replace(/[ -]/g, '');
  if (/^\d{13,19}$/.test(digits) && luhn(digits)) return { kind: 'card', number: digits, mask: `•••• •••• •••• ${digits.slice(-4)}` };
  if (oneWord) {
    const key = keyOf(text);
    if (key) return key;
    if (DOMAIN.test(text) || /^(localhost|127\.0\.0\.1)(:\d+)?(\/\S*)?$/i.test(text)) { const got = link(`${/^(localhost|127)/i.test(text) ? 'http' : 'https'}://${text}`, origin); return got ? { ...got, soft: !/\//.test(text) && !got.server } : null; }
  }
  if (!oneWord) { // a secret never becomes a note
    const keys = keysIn(text);
    if (keys.length === 1) return keys[0].key;
    if (keys.length) return { kind: 'env', entries: keys, mask: `${keys.length} secrets` };
    if (lines.length > 1 && lines[0].includes(',') && /\bpassword\b/i.test(lines[0])) return { kind: 'logins', mask: `${lines.length - 1} logins` };
    if (/^(pass(word|code|phrase)?|pwd)\s*[:=]\s*\S/im.test(text)) return { kind: 'login', text, mask: 'A login' };
    if (/^([a-z]{3,8}\s+){11,23}[a-z]{3,8}$/.test(text)) return { kind: 'words', text, mask: 'Secret words' };
  }
  if (lines.length > 1 || (pasted && text.length > 80) || text.length > 160) return { kind: 'note', text };
  return null;
}
