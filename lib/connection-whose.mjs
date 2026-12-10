// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Whose account is it? After a sign-in Loop has only the name of the app ("Gmail"). For the apps below it knows
// one tool that only reads and that says who signed in. Loop calls it one time for each sign-in, and the answer
// becomes the name of the account ("sam@example.com"). A name that the owner gave stays, and a call that fails
// changes nothing.

import { executeHubTool } from './hubs/index.mjs';
import { serviceKeyOf } from './services.mjs';
import { isToolEnabled } from './tool-enabled.mjs';

// The app → [its tool, what the name is in the answer ("email", or the name of a field), what the tool gets].
const SERVERS = new Map(Object.entries({
  'api.githubcopilot.com': ['get_me', 'login'],
  'mcp.asana.com': ['asana_get_user', 'email', { user_id: 'me' }],
  'mcp.atlassian.com': ['atlassianUserInfo', 'email'],
  'mcp.figma.com': ['whoami', 'email'],
  'mcp.hubspot.com': ['get_user_details', 'email'],
  'mcp.linear.app': ['get_user', 'email', { query: 'me' }],
  'mcp.notion.com': ['notion-get-users', 'email', { user_id: 'self' }],
  'mcp.sentry.dev': ['whoami', 'email'],
  'mcp.slack.com': ['slack_read_user_profile', 'email'],
  'mcp.stripe.com': ['get_stripe_account_info', 'display_name'],
  'mcp.supabase.com': ['list_organizations', 'name'],
  'mcp.vercel.com': ['list_teams', 'name'],
}));
const COMPOSIO = new Map(Object.entries({
  airtable: ['AIRTABLE_GET_USER_INFO', 'email'],
  asana: ['ASANA_GET_CURRENT_USER', 'email'],
  calendly: ['CALENDLY_GET_CURRENT_USER', 'email'],
  clickup: ['CLICKUP_GET_AUTHORIZED_USER', 'email'],
  discord: ['DISCORD_GET_MY_USER', 'username'],
  figma: ['FIGMA_GET_CURRENT_USER', 'email'],
  github: ['GITHUB_GET_THE_AUTHENTICATED_USER', 'login'],
  gmail: ['GMAIL_GET_PROFILE', 'email'],
  googlecalendar: ['GOOGLECALENDAR_GET_CALENDAR', 'email', { calendar_id: 'primary' }],
  googledrive: ['GOOGLEDRIVE_GET_ABOUT', 'email'],
  jira: ['JIRA_GET_CURRENT_USER', 'email'],
  linear: ['LINEAR_GET_CURRENT_USER', 'email'],
  notion: ['NOTION_GET_ABOUT_ME', 'workspace_name'],
  outlook: ['OUTLOOK_GET_PROFILE', 'email'],
  shopify: ['SHOPIFY_GET_SHOP_DETAILS', 'name'],
  slack: ['SLACK_FETCH_TEAM_INFO', 'name'],
  twitter: ['TWITTER_USER_LOOKUP_ME', 'username'],
}));

const EMAIL_FIELDS = ['email', 'emailAddress', 'mail', 'userPrincipalName'];
const EMAIL = /[\p{L}\p{N}._%+-]+@[a-z\d-]+(?:\.[a-z\d-]+)+/giu;
const A_NAME = /^[\p{L}\p{N}][\p{L}\p{N} ._@&',+-]{0,59}$/u;
const CALL_MS = 20_000;

/** The value of a field, nearest to the top of the answer. Two values there are no answer. */
function valueOf(data, field) {
  let level = [data];
  for (let deep = 0; deep < 9 && level.length; deep += 1) {
    const found = new Set(level.map((item) => item[field]).filter((value) => value && typeof value === 'string'));
    if (found.size) return found.size === 1 ? [...found][0] : '';
    level = level.flatMap((item) => Object.values(item)).filter((value) => value && typeof value === 'object').slice(0, 500);
  }
  return '';
}

/** The name of the account in the answer of the app, or ''. */
export function nameIn(result, field) {
  if (!result || result.isError) return '';
  let text = (Array.isArray(result.content) ? result.content : []).map((part) => part?.text || '').join('\n').slice(0, 100_000);
  let data = result.structuredContent;
  if (data) text = JSON.stringify(data);
  else try { data = JSON.parse(text); } catch { /* it is a sentence */ }
  if (!data || typeof data !== 'object') data = {};
  const emails = field === 'email' ? [...new Set(text.match(EMAIL))] : [];
  const name = field !== 'email' ? valueOf(data, field)
    : EMAIL_FIELDS.map((one) => valueOf(data, one)).find((value) => emails.includes(value)) || (emails.length === 1 ? emails[0] : '');
  return A_NAME.test(name) ? name : '';
}

/** The tool that says whose account this is: { tool, field, args }, or null. */
function questionOf(conn) {
  if (!conn || conn.enabled === false || conn.authRequired || conn.lastError || conn.signInBroken || conn.credential?.mode) return null;
  if (conn.transport === 'hub') {
    const [tool, field, args = {}] = (conn.hubProvider === 'composio' && COMPOSIO.get(conn.hubApp)) || [];
    return tool ? { tool, field, args } : null;
  }
  let host = '';
  try { host = new URL(conn.url).hostname; } catch { return null; }
  const [tool, field, args = {}] = SERVERS.get(host) || [];
  const own = conn.tools?.find((one) => one.name === tool);
  // Only when the app has this tool today, takes these words, and does not say that the tool changes something.
  const fits = own && isToolEnabled(conn, tool) && own.annotations?.readOnlyHint !== false && own.annotations?.destructiveHint !== true
    && Object.keys(args).every((key) => own.inputSchema?.properties?.[key]);
  return fits ? { tool, field, args } : null;
}

/** The owner named it. "Account 2" is the name that the page gives when the person types none. */
const isNamed = (conn) => Boolean(conn.accountLabel) && conn.accountLabel !== conn.whose?.label && !/^Account \d+$/.test(conn.accountLabel);

async function ask(conn, { tool, args }, { store, pool, vault }) {
  const signal = AbortSignal.timeout(CALL_MS);
  if (conn.transport !== 'hub') return pool.callTool(conn.id, tool, args, { signal, singleAttempt: true });
  const parentConn = await store.get(conn.parentConnectionId);
  if (!parentConn || parentConn.enabled === false || parentConn.authRequired) return null;
  return executeHubTool({
    childConn: { ...conn, hubToolMap: { [tool]: { slug: tool, toolkit: conn.hubApp } } },
    parentConn, toolName: tool, args, pool, vault, signal,
    fetchImpl: await pool.hubFetchFor(parentConn, { timeoutMs: CALL_MS }),
  });
}

/** Looks up whose account this is, if nobody named it and Loop did not ask after this sign-in. → the new name, or ''. */
export async function nameAccount(conn, loop) {
  const { store } = loop;
  const question = questionOf(conn);
  const signIn = conn?.oauth?.grantId || conn?.hubAccountId || 'key';
  const open = (now) => !isNamed(now) && now.whose?.signIn !== signIn;
  if (!question || !open(conn)) return '';
  const others = (await store.list({ clone: false })).filter((c) => c.id !== conn.id && serviceKeyOf(c) === serviceKeyOf(conn));
  if (conn.transport === 'hub' && !conn.hubAccountId && others.length) return ''; // the hub would choose the account
  if (!await store.updateIf(conn.id, open, { whose: { ...conn.whose, signIn } })) return '';
  const label = nameIn(await ask(conn, question, loop), question.field);
  if (!label || others.some((c) => c.accountLabel?.toLowerCase() === label.toLowerCase())) return '';
  const named = await store.updateIf(conn.id, (now) => !isNamed(now) && now.whose?.signIn === signIn, (now) => ({
    accountLabel: label,
    whose: { signIn, label },
    ...(now.accountLabel && now.name.endsWith(` (${now.accountLabel})`) ? { name: now.name.slice(0, -(now.accountLabel.length + 3)) } : {}),
  }));
  return named ? label : '';
}
