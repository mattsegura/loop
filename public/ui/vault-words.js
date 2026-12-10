// What the Vault says about a secret: its name, its logo, where it may go. And what Loop can tell from a text that a
// person pastes: the app of a key, a card, a .env file. Nothing here asks the server or draws a page.
import { appName, isGeneral, knownLogo } from './facts.js';
import { h, logo, names, tile } from './kit.js';

const text = (v) => String(v ?? '').trim();
const list = (v) => (Array.isArray(v) ? v : []);

/* ---------- a secret of the Vault ---------- */

export const KINDS = { api_key: 'key', login: 'login', payment: 'card', note: 'note' };
export const kindOf = (secret) => KINDS[secret?.type] || 'key';
/** An app signs in with this key: no agent can send it anywhere else. */
export const isOfApp = (secret) => secret?.effectiveKind === 'connection_auth';
export const appOfSecret = (secret, overview) => list(overview?.mcps).find((m) => m.id === secret?.generatedFor) || null;
/** A secret that wants the PIN for each use in an older way ("step up"). It is Guard, under another name. */
export const stepsUp = (secret) => secret?.credential?.mode === 'delegated_step_up';
/** The rule that a secret has of its own: 'guard' (also "step up"), 'always_ask' or 'auto'. '' = it takes the rule of its kind. */
export const ownModeOf = (secret) => (stepsUp(secret) ? 'guard' : ['auto', 'always_ask', 'guard'].includes(secret?.approval) ? secret.approval : '');
/** The page does not have the rules of the kinds, and this secret takes the rule of its kind. */
export const UNKNOWN_MODE = 'unknown';
/**
 * 'auto' (Allow), 'always_ask' (Ask me) or 'guard': the rule of this secret, or of its kind. A rule of its own needs
 * no rules of the kinds, so Guard and "step up" on the secret always show. With no rules of the kinds (`policies` is
 * empty: they load, or Loop did not give them) a secret that takes the rule of its kind is 'unknown'. It is never
 * Allow then: the kind can be on Guard.
 */
export const modeOf = (secret, policies) => ownModeOf(secret) || (policies ? policies.vaultTypes?.[secret?.type] || 'auto' : UNKNOWN_MODE);
/** How the page has the rules of the kinds (GET /api/policies): it reads them, it has them, or the read failed. */
export const RULES = Object.freeze({ loading: 'loading', known: 'known', failed: 'failed' });
/** What a read of the rules gave: { policies, read }. A failed read keeps the rules that the page had before. */
export const rulesOf = (answer, before = null) => (answer?.policies ? { policies: answer.policies, read: RULES.known } : { policies: before, read: before ? RULES.known : RULES.failed });

const TAIL = new Set(['api', 'key', 'keys', 'token', 'secret', 'access', 'id', 'password', 'pass', 'login', 'auth', 'bearer', 'private', 'public', 'live', 'test', 'sid']);
const SPELLED = { openai: 'OpenAI', github: 'GitHub', gitlab: 'GitLab', aws: 'AWS', elevenlabs: 'ElevenLabs', sendgrid: 'SendGrid', hubspot: 'HubSpot', huggingface: 'Hugging Face', hf: 'Hugging Face', linkedin: 'LinkedIn', youtube: 'YouTube', tiktok: 'TikTok', posthog: 'PostHog', digitalocean: 'DigitalOcean', openrouter: 'OpenRouter', paypal: 'PayPal', mongodb: 'MongoDB', postgresql: 'PostgreSQL', npm: 'npm', xai: 'xAI', url: 'URL', api: 'API', db: 'database', id: 'ID', dsn: 'DSN', jwt: 'JWT', smtp: 'SMTP', ssh: 'SSH', gcp: 'GCP', pin: 'PIN' };
const spell = (words) => words.map((w, i) => SPELLED[w] || (i ? w : w[0].toUpperCase() + w.slice(1))).join(' ');
const splitKey = (key) => text(key).replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
/** "TWILIO_AUTH_TOKEN" → "Twilio auth token". */
export const wordsOfKey = (key) => spell(splitKey(key)) || text(key);
/** "RESEND_API_KEY" → "Resend", "DATABASE_URL" → "Database URL". */
export function nameOfKey(key) {
  const words = splitKey(key);
  while (words.length > 1 && TAIL.has(words.at(-1))) words.pop();
  return spell(words) || text(key);
}

/** A key with a name that Loop made: it says nothing to a person. */
export const isMadeKey = (key) => /^(capture_|CARD_[0-9a-f]{20,}|conn_)/i.test(text(key));

/** The name of a secret on the page. */
export function titleOf(secret, overview) {
  const own = text(secret.description);
  if (isOfApp(secret)) {
    const app = appOfSecret(secret, overview);
    if (app) return appName(app);
  }
  if (kindOf(secret) === 'card') {
    const end = /^(.*?)[\s•*·.-]*(\d{4})$/.exec(own);
    return end ? `${text(end[1]) || 'Card'}, ends in ${end[2]}` : own || 'Card';
  }
  return own || nameOfKey(secret.key);
}

/** "the Stripe key", "the Vercel login", "Alarm code": the secret inside a sentence. */
export function inWords(secret, overview) {
  const kind = kindOf(secret);
  const name = titleOf(secret, overview);
  if (kind === 'note') return `“${name}”`;
  const [brand] = name.split(','); // "Visa, ends in 4242"
  if (kind === 'card') return /card$/i.test(brand) ? `the ${brand}` : `the ${brand} card`;
  return new RegExp(kind === 'login' ? '\\b(login|password)$' : '\\b(key|token|secret)$', 'i').test(name) ? `the ${name}` : `the ${name} ${kind}`;
}
export const capital = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);

/** The sites that a secret may go to: "origin:https://api.stripe.com" → "api.stripe.com". */
export const siteOf = (sink) => text(sink).replace(/^(origin:|api:)/, '').replace(/\|.*$/, '').replace(/^https:\/\//, '').replace(/\/$/, '');
export const sitesOf = (secret) => [...new Set(list(secret?.allowedSinks).map(siteOf).filter(Boolean))];
const forSites = (secret) => { const s = sitesOf(secret); return s.length > 2 ? `for ${s.length} sites` : s.length ? `for ${names(s)}` : ''; };

/** The small line of a secret in the list. `users` = the agents that can use it. */
export function subOf(secret, { overview, policies, users = [] } = {}) {
  if (secret.heldBy?.name) return `From ${secret.heldBy.name}`;
  if (secret.source === '1password') return secret.username ? `${secret.username}, from 1Password` : 'From 1Password';
  if (isOfApp(secret)) return appOfSecret(secret, overview) ? 'The app signs in with it' : ['An app signs in with it', forSites(secret)].filter(Boolean).join(', ');
  switch (kindOf(secret)) {
    case 'login': return [secret.username || (isMadeKey(secret.key) ? 'A login' : secret.key), secret.hasCode ? 'with a one-time code' : ''].filter(Boolean).join(', ');
    case 'card': return secret.once ? `One payment, up to $${secret.once.toLocaleString('en-US')}` : { guard: 'Your PIN approves each payment', always_ask: 'Loop asks you before each payment', auto: 'Agents pay with it', [UNKNOWN_MODE]: 'Loop does not have the rule for payments now' }[modeOf(secret, policies)];
    case 'note': return users.length ? `${capital(names(users.map((a) => a.name)))} can read it` : 'Only you can see it';
    default: return [isMadeKey(secret.key) ? '' : secret.key, forSites(secret)].filter(Boolean).join(', ') || 'For any site';
  }
}

/** A logo for a name: an app of this Loop, or one that Loop knows. */
export function logoFor(name, overview, sites = []) {
  const full = text(name).toLowerCase();
  const first = full.split(/[\s(,]/)[0];
  const domains = sites.map((s) => text(s).split(/[/:]/)[0].split('.').slice(-2)[0]).filter(Boolean);
  const own = list(overview?.mcps).find((m) => m.logo && [full, first].includes(appName(m).toLowerCase()));
  if (own) return own.logo;
  for (const word of [full, first, ...domains]) {
    if (/^(chatgpt|codex)$/.test(word)) return knownLogo('openai');
    if (/^(anthropic|claude)$/.test(word)) return '/agent-logos/claude.svg';
    if (/^(googleapis|gemini)$/.test(word)) return word === 'gemini' ? '/agent-logos/gemini.svg' : knownLogo('google');
    const known = knownLogo(word);
    if (known) return known;
  }
  return '';
}
export function logoOf(secret, overview, cls = '') {
  const kind = kindOf(secret);
  if (kind === 'note') return tile('note', cls);
  if (kind === 'card') return cardLogo(text(secret.description), cls);
  const app = isOfApp(secret) ? appOfSecret(secret, overview) : null;
  const name = titleOf(secret, overview);
  return logo({ name, logo: app?.logo || logoFor(name, overview, sitesOf(secret)) || (secret.source === '1password' ? '/catalog-logos/1password.svg' : '') }, cls);
}
function cardLogo(name, cls = '') {
  if (/visa/i.test(name)) return h`<i class="G vt-visa ${cls}" aria-hidden="true">VISA</i>`;
  if (/master/i.test(name)) return h`<i class="G vt-mc ${cls}" aria-hidden="true"></i>`;
  return tile('card', cls);
}

/* ---------- who can use it ---------- */

/** A secret that was kept for some agents only, in an older way: 'agent' (one agent), 'own' (not an agent that gets no personal secrets), 'none' (Loop cannot read the rule, so nobody), or ''. */
export const keptFor = (secret) => (!secret?.credential || stepsUp(secret) ? '' : { bot_dedicated: 'agent', person_own: 'own' }[secret.credential.mode] || 'none');
const keeps = { agent: (agent, secret) => secret.credential.holder === `agent:${agent.id}`, own: (agent) => agent.noPersonalCredentials !== true, none: () => false };
/** The server's rule: the key is in the list of the agent, and an agent in a profile needs its profile on the secret. */
export const mayUse = (agent, secret) => list(agent?.secrets).includes(secret.key) && (isGeneral(agent.profile) || list(secret.profiles).includes(agent.profile)) && (keeps[keptFor(secret)]?.(agent, secret) ?? true);
export const usersOf = (secret, overview) => list(overview?.agentKeys).filter((a) => mayUse(a, secret));
/** "Every agent", "Only you", "Codex and MausBot". `ids` is a Set of agent ids. */
export function whoText(ids, agents) {
  const some = agents.filter((a) => ids.has(a.id));
  if (!some.length) return 'Only you';
  return some.length === agents.length ? 'Every agent' : names(some.map((a) => a.name));
}

/* ---------- the last use ---------- */

/** From the log (GET /api/activity?filter=vault): Map of key → { at, agentId, agentName, agents: [ids, the newest first] }. */
export function usesOf(entries) {
  const uses = new Map();
  for (const e of list(entries)) {
    if (e.method !== 'secret/use' || e.ok === false) continue;
    for (const key of text(e.vaultKey).split(',').map(text).filter(Boolean)) {
      const use = uses.get(key) || { at: e.at, agentId: e.agentId, agentName: e.agentName, agents: [] };
      if (e.agentId && !use.agents.includes(e.agentId)) use.agents.push(e.agentId);
      uses.set(key, use);
    }
  }
  return uses;
}

/* ---------- a text that a person pastes ---------- */

// What a key starts with → the app that it is for, and the one site that takes it ('' = there is more than one).
const STARTS = [
  [/^sk-ant-/, 'Anthropic', 'api.anthropic.com'], [/^sk-or-/, 'OpenRouter', 'openrouter.ai'],
  [/^sk-(proj|svcacct|admin)-|^sk-[A-Za-z0-9]{20}T3BlbkFJ/, 'OpenAI', 'api.openai.com'],
  [/^(sk_(live|test)|rk)_/, 'Stripe', 'api.stripe.com'], [/^(gh[pousr]|github_pat)_/, 'GitHub', 'api.github.com'],
  [/^glpat-/, 'GitLab', 'gitlab.com'], [/^(xox[abeprs]|xapp)-/, 'Slack', 'slack.com'],
  [/^(SK|AC)[0-9a-f]{32}$/, 'Twilio', 'api.twilio.com'], [/^SG\.[\w-]{10}/, 'SendGrid', 'api.sendgrid.com'],
  [/^re_[A-Za-z0-9]{6}/, 'Resend', 'api.resend.com'], [/^(AKIA|ASIA)[A-Z0-9]{16}$/, 'AWS', ''],
  [/^(AIza[\w-]{30}|ya29\.|GOCSPX-)/, 'Google', ''], [/^ntn_/, 'Notion', 'api.notion.com'],
  [/^lin_(api|oauth)_/, 'Linear', 'api.linear.app'], [/^(sbp|sb_secret)_/, 'Supabase', ''],
  [/^hf_[A-Za-z]{10}/, 'Hugging Face', 'huggingface.co'], [/^r8_/, 'Replicate', 'api.replicate.com'],
  [/^gsk_/, 'Groq', 'api.groq.com'], [/^xai-/, 'xAI', 'api.x.ai'], [/^pplx-/, 'Perplexity', 'api.perplexity.ai'],
  [/^do[op]_v1_/, 'DigitalOcean', 'api.digitalocean.com'], [/^figd_/, 'Figma', 'api.figma.com'],
  [/^pat-(na|eu)\d-/, 'HubSpot', 'api.hubapi.com'], [/^pat[A-Za-z0-9]{14}\./, 'Airtable', 'api.airtable.com'],
  [/^shp(at|ca|pa|ss)_/, 'Shopify', ''], [/^npm_[A-Za-z0-9]{20}/, 'npm', 'registry.npmjs.org'],
  [/^sntry[su]_/, 'Sentry', 'sentry.io'], [/^ph[xs]_/, 'PostHog', ''], [/^tvly-/, 'Tavily', 'api.tavily.com'],
  [/^fc-[0-9a-f]{20}/, 'Firecrawl', 'api.firecrawl.dev'], [/^\d{8,10}:[\w-]{35}$/, 'Telegram', 'api.telegram.org'],
  [/^sk_[0-9a-f]{48}$/, 'ElevenLabs', 'api.elevenlabs.io'],
];
/** The app that a key is for, from its first letters: { name, site } or null. */
export function appOfValue(value) {
  const hit = STARTS.find(([re]) => re.test(text(value)));
  return hit ? { name: hit[1], site: hit[2] } : null;
}
const BEGIN = /-----BEGIN [A-Z ]+-----/;
/** A text that nobody types as a name: long, with no spaces, letters and digits mixed. */
function looksSecret(value) {
  const v = text(value);
  if (BEGIN.test(v)) return true;
  if (/\s/.test(v) || v.length < 12) return false;
  if (appOfValue(v)) return true;
  if (/^https?:\/\/[^@]*$/i.test(v) || /^[\w.+-]+@[\w-]+(\.[\w-]+)+$/.test(v)) return false;
  return v.length >= 20 ? /\d/.test(v) && /[A-Za-z]/.test(v) : /\d/.test(v) && /[a-z]/.test(v) && /[A-Z]/.test(v);
}

export const digitsOf = (value) => text(value).replace(/[\s-]/g, '');
export function looksCard(value) {
  const n = digitsOf(value);
  if (!/^\d{13,19}$/.test(n)) return false;
  let sum = 0;
  for (let i = 0; i < n.length; i += 1) {
    let d = Number(n[n.length - 1 - i]);
    if (i % 2) d = d > 4 ? d * 2 - 9 : d * 2;
    sum += d;
  }
  return sum % 10 === 0;
}
export function brandOf(number) {
  const n = digitsOf(number);
  return /^4/.test(n) ? 'Visa' : /^(5[1-5]|2[2-7])/.test(n) ? 'Mastercard' : /^3[47]/.test(n) ? 'Amex' : /^6(011|4|5)/.test(n) ? 'Discover' : 'Card';
}

const NAME = '[A-Za-z_][A-Za-z0-9_.-]{0,99}';
const LINE = new RegExp(`^[ \\t]*(?:export[ \\t]+|set[ \\t]+)?(${NAME})[ \\t]*(=|:)[ \\t]*(.*)$`);
/** The names and values in a .env file, a JSON or lines: [{ name, value }]. */
export function readMany(source) {
  const src = String(source || '').trim();
  if (/^[{[]/.test(src)) {
    try { return fromJson(JSON.parse(src)); } catch { /* not JSON: read its lines */ }
  }
  const out = new Map();
  const lines = src.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const m = LINE.exec(lines[i]);
    if (!m || (m[2] === ':' && /^\/\//.test(m[3]))) continue;
    let value = m[3].trim();
    const quote = /^["'`]/.exec(value)?.[0];
    if (quote) {
      value = value.slice(1);
      while (!value.includes(quote) && i + 1 < lines.length) { i += 1; value += `\n${lines[i]}`; }
      value = value.includes(quote) ? value.slice(0, value.indexOf(quote)) : value;
    } else value = value.replace(/\s+#.*$/, '').trim();
    out.set(m[1], value);
  }
  return [...out].map(([name, value]) => ({ name, value }));
}
function fromJson(json) {
  if (json?.type === 'service_account' || Array.isArray(json?.keys)) return []; // one key that is a whole file
  const out = new Map();
  const walk = (value, name) => {
    if (value === null || value === undefined) return;
    if (Array.isArray(value)) {
      for (const item of value) if (item && typeof item === 'object') { const n = item.name ?? item.key; const v = item.value; if (typeof n === 'string' && typeof v === 'string') walk(v, n); }
    } else if (typeof value === 'object') for (const [k, v] of Object.entries(value)) walk(v, name ? `${name}_${k}` : k);
    else {
      const key = text(name).replace(/[^A-Za-z0-9_.-]+/g, '_').slice(0, 100);
      if (/^[A-Za-z_]/.test(key)) out.set(key, String(value));
    }
  };
  walk(json, '');
  return [...out].map(([name, value]) => ({ name, value }));
}

const PLAIN_NAME = /(^|_)(DEBUG|ENV|ENVIRONMENT|PORT|HOST|HOSTNAME|LEVEL|LOG|MODE|REGION|VERSION|TIMEOUT|LIMIT|SIZE|COUNT|PATH|DIR|NAME|ENABLED|DISABLED|LOCALE|LANG|TZ|TIMEZONE|THEME)$/i;
const SECRET_NAME = /(KEY|TOKEN|SECRET|PASS|PASSWD|PWD|CREDENTIAL|AUTH|PRIVATE|CERT|DSN|DATABASE_URL|WEBHOOK|SALT|SIGNING|COOKIE|BEARER|PIN)(_|$)/i;
/** Is this line of a .env file a secret, or a setting such as DEBUG=true? */
export function isSecretLine({ name, value }) {
  const v = text(value);
  if (!v || /^(true|false|yes|no|on|off|null|none|\d{1,8})$/i.test(v)) return false;
  if (/^https?:\/\/(localhost|127\.|\[::1\])/i.test(v)) return false;
  if (looksSecret(v)) return !/(^|_)PUBLIC(_|$)/i.test(name) || !/URL$/i.test(name);
  if (PLAIN_NAME.test(name)) return false;
  if (SECRET_NAME.test(name)) return true;
  return /^[a-z][a-z0-9+.-]*:\/\/[^/\s]*:[^/\s]*@/i.test(v); // an address with a password in it
}

/** What the text in the field is: { kind: 'empty' | 'many' | 'key' | 'card' | 'find', … }. */
export function readText(value, { pasted = false } = {}) {
  const v = text(value);
  if (!v) return { kind: 'empty' };
  const pairs = v.includes('\n') || /^[{[]/.test(v) || /=/.test(v) ? readMany(v) : [];
  if (pairs.length > 1) return { kind: 'many', pairs };
  const line = pairs.length === 1 && /^\s*(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*[=:]/.test(v) ? pairs[0] : null;
  if (line?.value) return { kind: 'key', value: line.value, key: line.name, app: appOfValue(line.value) };
  if (looksCard(v)) return { kind: 'card', value: digitsOf(v) };
  if (looksSecret(v) || (pasted && v.includes('\n'))) return { kind: 'key', value: v, app: appOfValue(v) };
  return { kind: 'find', value: v };
}

/** The name of a secret for agents: "Stripe" → "STRIPE_KEY". */
export function keyFor(name, kind) {
  const base = text(name).normalize('NFKD').replace(/\p{M}/gu, '').toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 80);
  const end = { key: 'KEY', login: 'LOGIN' }[kind];
  if (!base) return `SECRET_${randomHex(6).toUpperCase()}`;
  return end && !new RegExp(kind === 'login' ? '(LOGIN|PASSWORD)$' : '(KEY|TOKEN|SECRET)$').test(base) ? `${base}_${end}` : base;
}
export function randomHex(bytes) {
  return [...crypto.getRandomValues(new Uint8Array(bytes))].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function isSite(site) {
  try { const host = new URL(site).hostname; return /^([\p{L}\d-]+\.)+[\p{L}\d-]{2,}$|^localhost$/u.test(host); } catch { return false; }
}
/** What a person types as a site → what Loop saves: "api.stripe.com, stripe.com" → ["https://api.stripe.com", …]. */
export const sinksFrom = (value) => text(value).split(/[\s,]+/).filter(Boolean).map((s) => (/^[a-z]+:/i.test(s) ? s : `https://${s}`));

// Where a person finds the key of an app.
const FIND = {
  'stripe.com': 'https://dashboard.stripe.com/apikeys', 'openai.com': 'https://platform.openai.com/api-keys', 'anthropic.com': 'https://console.anthropic.com/settings/keys',
  'twilio.com': 'https://console.twilio.com', 'github.com': 'https://github.com/settings/tokens', 'resend.com': 'https://resend.com/api-keys',
  'elevenlabs.io': 'https://elevenlabs.io/app/settings/api-keys', 'cloudflare.com': 'https://dash.cloudflare.com/profile/api-tokens', 'sendgrid.com': 'https://app.sendgrid.com/settings/api_keys',
  'notion.com': 'https://www.notion.so/my-integrations', 'linear.app': 'https://linear.app/settings/api', 'slack.com': 'https://api.slack.com/apps', 'vercel.com': 'https://vercel.com/account/tokens',
  'supabase.com': 'https://supabase.com/dashboard/account/tokens', 'huggingface.co': 'https://huggingface.co/settings/tokens', 'groq.com': 'https://console.groq.com/keys',
  'replicate.com': 'https://replicate.com/account/api-tokens', 'perplexity.ai': 'https://www.perplexity.ai/settings/api', 'digitalocean.com': 'https://cloud.digitalocean.com/account/api/tokens',
  'airtable.com': 'https://airtable.com/create/tokens', 'telegram.org': 'https://t.me/BotFather', 'tavily.com': 'https://app.tavily.com', 'firecrawl.dev': 'https://www.firecrawl.dev/app/api-keys', 'openrouter.ai': 'https://openrouter.ai/settings/keys',
};
/** The page of an app that shows its keys, or ''. `site` is "api.stripe.com" or "https://api.stripe.com/v1", `name` "Stripe". */
export function findPage(site, name = '') {
  const host = text(site).replace(/^(origin:|api:)/, '').replace(/^https?:\/\//, '').split(/[/:?|]/)[0].toLowerCase();
  const word = text(name).toLowerCase().replace(/[^a-z0-9]/g, '');
  const hit = Object.keys(FIND).find((d) => (host ? host === d || host.endsWith(`.${d}`) : word === d.split('.')[0]));
  return hit ? FIND[hit] : '';
}
