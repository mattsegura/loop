// The agents that Loop knows by name, and how each one gets Loop. People paste these commands: they must stay exact.
import { hostNeedsCloud, hostSetup } from '../host-setup.js';
import { isGeneral } from './facts.js';

// [id, name], the ones that most people have first. The ids are the kinds of the API, but for ChatGPT.
export const KINDS = [
  ['claude-code', 'Claude Code'], ['codex', 'Codex'], ['cursor', 'Cursor'], ['gemini', 'Gemini'], ['vscode', 'VS Code'],
  ['windsurf', 'Windsurf'], ['zed', 'Zed'], ['opencode', 'OpenCode'], ['grok-bot', 'Grok Bot'], ['openmausbot', 'MausBot'],
  ['openclaw', 'OpenClaw'], ['antigravity', 'Antigravity'], ['kimi-code', 'Kimi'], ['hermes', 'Hermes'], ['chatgpt', 'ChatGPT'],
  ['claude-desktop', 'Claude Desktop'], ['muse', 'Muse Code'], ['pi', 'Pi'], ['orca', 'Orca'], ['prime-agent', 'Prime Agent'],
  ['meta-muse', 'Meta Muse'], ['claude-duet', 'Claude Duet'], ['openbot', 'OpenBot'],
].map(([id, name]) => ({ id, name, kind: id === 'chatgpt' ? 'other' : id }));

// The face of ChatGPT is the mark of OpenAI, which is the face of Codex, too.
const faceKind = (id) => (id === 'chatgpt' ? 'codex' : id);
/** { name, kind } for face(): the picture of a kind. */
export const kindFace = (k) => ({ name: k.name, kind: faceKind(k.id) });

export const kindOf = (id) => KINDS.find((k) => k.id === id) || null;

/** The kind of a program that gave only its name ("cursor-vscode 1.2"). */
export function kindOfProgram(program) {
  const said = [program?.name, program?.clientName].map((v) => String(v || '').toLowerCase().replace(/[^a-z0-9]+/g, '-'));
  const is = (name) => said.some((s) => s === name || s.startsWith(`${name}-`));
  return KINDS.find((k) => is(k.id) || is(k.name.toLowerCase().replace(/[^a-z0-9]+/g, '-'))) || null;
}

// The settings of these are on the internet, so a Loop on one computer cannot reach them.
const needsCloud = (id) => hostNeedsCloud(id) || id === 'chatgpt' || id === 'claude-desktop';
const isPublic = (endpoint) => { try { const u = new URL(endpoint); return u.protocol === 'https:' && u.hostname.includes('.'); } catch { return false; } };

/** The kinds that can join this Loop. */
export const kindsFor = (endpoint) => KINDS.filter((k) => isPublic(endpoint) || !needsCloud(k.id));

/* ---------- addresses and commands ---------- */

const clean = (endpoint) => { const u = new URL(endpoint || '/mcp', location.origin); u.search = ''; u.hash = ''; return u; };

/** The address that an agent gets: of all of Loop, or of one profile. */
export function addressOf(endpoint, profile) {
  const u = clean(endpoint);
  if (!isGeneral(profile)) return `${u.href}?profile=${encodeURIComponent(profile)}`;
  // The address of a person's own Loop is long. The sign-in finds it from the short one.
  return /\/w\/[0-9a-f]{64}\/mcp$/.test(u.pathname) ? `${u.origin}/mcp` : u.href;
}

/** The command that puts Loop in the settings of an agent. The agent signs in with the browser of that computer. */
export const connectCommand = (endpoint, kind, profile) => `curl -fsSL ${clean(endpoint).origin}/connect.mjs | node - --agents ${kind}${isGeneral(profile) ? '' : ` --profile ${JSON.stringify(profile)}`}`;

/** What to paste to an agent, so that it connects itself. */
export const promptFor = (endpoint, profile) => `Fetch ${new URL('/agent-setup.md', location.origin).href} in full and follow it to connect to ${addressOf(endpoint, profile)}. If your web tool summarizes pages, use curl.`;

const b64 = (value) => btoa(JSON.stringify(value));
// These open their own question "Add Loop?" from a link.
const OPENS = {
  cursor: (url) => `cursor://anysphere.cursor-deeplink/mcp/install?name=loop&config=${encodeURIComponent(b64({ url }))}`,
  vscode: (url) => `vscode:mcp/install?${encodeURIComponent(JSON.stringify({ name: 'loop', type: 'http', url }))}`,
};

// Where the person adds Loop by hand. Each line ends with the address in a box.
const STEPS = {
  'grok-bot': 'In Grok Bot, open Connect apps, then Add a custom connector, then Remote HTTPS. Name it Loop and paste this.',
  openmausbot: 'In MausBot, open Plugins, then MCP servers, then Add server. Name it Loop and paste this.',
  'claude-desktop': 'In Claude, open Customize, then Connectors, then Add custom connector. Name it Loop and paste this.',
  'claude-duet': 'In Claude, open Customize, then Connectors, then Add custom connector. Name it Loop and paste this.',
  chatgpt: 'In ChatGPT, open Settings, then Apps and connectors. Turn on Developer mode, then Create. Name it Loop and paste this.',
  'meta-muse': 'Ask your Muse to add a connector. Name it Loop and paste this.',
  openbot: 'In OpenBot, open Connections, then Add custom MCP. Paste this.',
  orca: 'In Orca, ask the bot to add an MCP server only for itself. Name it Loop and paste this.',
};

/**
 * How an agent of this kind gets Loop:
 *   { way: 'open', link }       a link that opens the agent, which asks "Add Loop?"
 *   { way: 'steps', text, box, link?, prompt? }   a few clicks in the agent; `box` is what to paste
 *   { way: 'command', box }     one command for the computer where the agent is
 */
export function wayOf(id, { endpoint, profile }) {
  const url = addressOf(endpoint, profile);
  if (OPENS[id]) return { way: 'open', link: OPENS[id](url) };
  const host = hostSetup(id, url);
  if (id === 'openclaw' && host) return { way: 'command', box: `${host.command} && openclaw mcp login loop` };
  if (STEPS[id]) return { way: 'steps', text: STEPS[id], box: url, link: host?.open || '', prompt: host?.prompt || '' };
  return { way: 'command', box: connectCommand(endpoint, id, profile) };
}
