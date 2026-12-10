// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The commands of the Loop CLI: the one table that `loop help`, `loop <command> --help`, the aliases, the check of
// the options and the machine-readable help (`--help --json`) read. scripts/loop-cli.mjs runs the commands.
//
// A new command or option goes here. `usage` and the flags are as a person types them, after "loop ". A new flag
// also needs its option name in CLI_VALUE_FLAGS or CLI_SWITCHES of scripts/loop-cli.mjs.
//
//   options  the options of the command: [flag, text]. Each `--flag` in the first part is one that it reads.
//   hidden   options that it reads and that the help does not show
//   parts    words after the command that the help explains: [word, text]
//   args     how many arguments with no "--" it takes (default 0)
//   agents   true: `--agents` takes only the agent ids that Loop knows

const JSON_OPTION = ['--json', 'Print the result as JSON on stdout. Progress and warnings go to stderr'];
const LOCAL_PORT_OPTION = ['--port <port>', 'Port of the Loop on this computer (default: 8799 or $LOOP_HUB_PORT)'];
const LOCAL_URL_OPTION = ['--url <url>', 'Address of the Loop (default: http://127.0.0.1:8799 or $LOOP_HUB_URL)'];
const LOCAL_API_OPTIONS = [LOCAL_URL_OPTION, LOCAL_PORT_OPTION, JSON_OPTION];
const TOKEN_OPTION = ['--token <token>', 'Key of a Loop agent (default: $LOOP_HUB_TOKEN or $LOOP_TOKEN)'];
const CALLER_OPTIONS = [TOKEN_OPTION, ['--role <role>', 'Role of the caller'], ['--actor <name>', 'Name of the caller']];
const DRY_RUN_OPTION = ['--dry-run', 'Show what would change. Nothing is changed'];
const NO_OPEN_OPTION = ['--no-open, --headless', 'Print the sign-in address and open no browser'];
const CLOUD_OPTION = ['--cloud, --url <url>', 'Address of your Loop (default: https://useloop.sh)'];
const NO_AGENTS_OPTION = ['--no-agents', 'Do not change the Loop address of the agents of this computer'];
const OWNER_NOTE = 'Owner only: set LOOP_OWNER_PASSWORD (local Loop) or LOOP_OWNER_COOKIE.';
const STRICT_NOTE = 'An unknown option, an option without its value, or an unknown agent id stops the command before it changes anything.';

const command = (spec) => Object.freeze({
  aliases: [], options: [], hidden: [], parts: [], args: 0, agents: false, notes: [], examples: [], ...spec,
});

export const COMMANDS = Object.freeze([
  command({
    name: 'connect',
    aliases: ['add'],
    summary: 'Sign in to Loop and link the AI agents of this computer, or pair this computer',
    usage: ['connect [options]', 'connect --pair <CODE>'],
    args: 2, // `loop connect pair <CODE>`
    agents: true,
    options: [
      ['--url <url>', 'Loop to sign in to (for example https://useloop.sh or http://127.0.0.1:8799)'],
      ['--agents <a,b>', 'Agent ids with commas (for example claude-code,codex,cursor,antigravity). Default: all that Loop finds'],
      ['--all', 'All the agents that Loop finds'],
      ['--profile <id>', 'Loop Profile to select first'],
      ['--name, --server-name <name>', 'MCP server name (default: loop). With --pair, --name is the computer name'],
      ['--claim <CODE>', 'Use a single-use agent handoff code (no browser sign-in)'],
      ['--pair <CODE>', 'Pair this computer with your Loop, as "loop pair <CODE>". It also reads --cloud and --no-agents'],
      ['--cloud <url>', 'With --pair: address of your Loop (default: https://useloop.sh)'],
      ['--no-agents', 'With --pair: do not change the Loop address of the agents of this computer'],
      ['--no-pair', 'Do not pair this computer during the sign-in'],
      ['--oauth', 'Write OAuth entries for the agents now; each agent signs in later, as "loop install"'],
      ['--token <loop_...>', 'Write a static Loop key, as "loop install --token"'],
      ['--remove', 'Remove the entry from the agents, as "loop install --remove"'],
      ['--force', 'With --oauth, --token or --remove, as "loop install --force"'],
      ['--unify-scopes', 'With --oauth, --token or --remove, as "loop install --unify-scopes"'],
      ['--update', 'Update the released loop skill (no sign-in)'],
      ['--check', 'Only check the released loop skill (no sign-in)'],
      ['--no-files', 'Do not link the loop skill'],
      NO_OPEN_OPTION,
      LOCAL_PORT_OPTION,
      ['--dry-run', 'Show what would change. No sign-in, and no file is changed'],
      ['--json', 'Print the result as JSON on stdout. Progress and the sign-in address go to stderr'],
    ],
    notes: [
      'It has three forms: a sign-in (the default), --pair, and --oauth, --token or --remove, which read the options of "loop install".',
      'An option that the form does not read stops the command. Nothing is changed then.',
      'It adds only Loop. It does not delete or change the other MCP entries of your agents.',
    ],
  }),
  command({
    name: 'install',
    summary: 'Write the Loop MCP entry and skill for the AI agents of this computer',
    usage: ['install [options]'],
    agents: true,
    options: [
      ['--all', 'All the agents that Loop finds (the default without --agents)'],
      ['--url <mcp-url>', 'Loop MCP address (it keeps a path, and adds /mcp to an origin). Default: the paired Loop, else the address that your agents already have for this name, else the Local Loop. A default never moves an entry'],
      ['--name, --server-name <id>', 'MCP server name (default: loop; another name gets no skill)'],
      ['--agents <a,b>', 'Agent ids with commas (for example muse,prime-agent,claude-code,codex,cursor,antigravity)'],
      ['--oauth', 'OAuth entries without a static key (the default without --token)'],
      ['--token <loop_...>', 'Write a static Loop key in place of OAuth'],
      ['--no-files', 'Do not install the loop skill'],
      ['--unify-scopes', 'Also update the same entries of projects (for example Claude Code projects)'],
      ['--force', 'Replace skill files that are not from Loop, and write entries that did not change'],
      DRY_RUN_OPTION,
      ['--remove', 'Remove the entry from the agents (for "loop": its skill link too). The key of the agent stays: remove the agent in Loop for that'],
      ['--port <port>', 'Port of the Local Loop (default: 8799 or $LOOP_HUB_PORT). It moves an entry of a Local Loop to that port, never an entry of a hosted Loop'],
      ['--json', 'Print the result as JSON on stdout: "ok", each agent under "mcp" with its action or error, and "warnings"'],
    ],
    notes: [
      STRICT_NOTE,
      'Before Loop changes a settings file, it keeps a private copy next to it: <file>.loop-backup-<time>. To go back, put a copy in its place.',
      'The skill belongs to "loop" only. A hosted Loop gives its released skill (~/.loop/agent-files); a Local Loop gives the skill of its own install.',
    ],
    examples: [
      ['loop install', 'Repair "loop" on the address that it has now'],
      ['loop install --url https://useloop.sh', 'Point "loop" at a hosted Loop'],
      ['loop install --name loop-dev --url http://127.0.0.1:8799', 'Add a development Loop beside it'],
      ['loop install --name loop-dev --remove', 'Remove the development entry'],
    ],
  }),
  command({
    name: 'pair',
    summary: 'Put this computer in your Loop: start its relay, pair it, and point its agents at your Loop',
    usage: ['pair <CODE> [options]'],
    args: 1,
    options: [
      CLOUD_OPTION,
      ['--name <device-name>', 'Name of this computer in Loop'],
      NO_AGENTS_OPTION,
      ['--dry-run', 'Show what would change. The code is not used'],
      JSON_OPTION,
    ],
    notes: ['The code is in Loop: Add a computer. The relay starts again at each login of this computer.'],
  }),
  command({
    name: 'relay',
    summary: 'Control the relay of this computer (a background program with no port)',
    usage: ['relay start | stop | restart | status | unlink [--json]'],
    args: 1,
    parts: [
      ['start', 'Start the relay, also at each login'],
      ['stop', 'Stop the relay and remove its login service'],
      ['restart', 'Restart the relay'],
      ['status', 'Show the pairing and the relay (the default)'],
      ['unlink', 'Take this computer out of your Loop, and remove the login service'],
    ],
    options: [JSON_OPTION],
    notes: ['LOOP_NO_RELAY_SERVICE=1: never install the login service.'],
  }),
  command({
    name: 'share',
    summary: 'Share a command-line program of this computer with your Loop',
    usage: ['share <program> [options]', 'share --list'],
    args: Infinity, // runShareCommand says how to give more than one
    options: [
      ['--name <label>', 'Name of the program in Loop'],
      ['--allow "<subcommand>"', 'Allow only this subcommand. You can give it more than one time'],
      ['--remote <who>', 'Who may use it: ask_approval | local_only | remote_auto'],
      ['--timeout <seconds>', 'Longest time of one run'],
      ['--description "<text>"', 'What the program does, for your agents'],
      CLOUD_OPTION,
      ['--name-device <name>', 'Name of this computer in Loop, when it is not in your Loop yet'],
      NO_AGENTS_OPTION,
      NO_OPEN_OPTION,
      ['--list', 'List the programs that this computer shares, as "loop shares"'],
      DRY_RUN_OPTION,
      JSON_OPTION,
    ],
    notes: ['You approve it one time in the browser. A computer that is not in your Loop yet is added in the same step.'],
    examples: [['loop share gh --allow "pr list"', 'Your agents can run only "gh pr list"']],
  }),
  command({
    name: 'shares',
    summary: 'List the programs that this computer shares',
    usage: ['shares [--json]'],
    options: [JSON_OPTION],
  }),
  command({
    name: 'unshare',
    summary: 'Stop sharing a program of this computer',
    usage: ['unshare <name-or-id> [--json]'],
    args: 1,
    options: [JSON_OPTION],
  }),
  command({
    name: 'status',
    summary: 'Show what works, and what needs you',
    usage: ['status [options]'],
    options: [
      ['--all', 'Also the version, the folder, the pairing and each agent'],
      ['--name, --server-name <name>', 'MCP server name to check (default: loop)'],
      LOCAL_PORT_OPTION,
      JSON_OPTION,
    ],
  }),
  command({
    name: 'start',
    summary: 'Start the relay of a paired computer, or else the Local Loop',
    usage: ['start [options]'],
    options: [
      ['--local', 'Start the Local Loop, also on a paired computer'],
      ['--relay', 'Start the relay'],
      ['--port <port>', 'Start the Local Loop on this port (default: 8799 or $LOOP_HUB_PORT)'],
      ['--no-open', 'Do not open the dashboard'],
    ],
    notes: ['The relay has no port and no second dashboard. It also starts at each login (launchd on macOS, systemd of the user on Linux).'],
  }),
  command({
    name: 'restart',
    summary: 'Restart the relay of this computer, and the Local Loop service (macOS launchd)',
    usage: ['restart [--local] [--json]'],
    options: [['--local', 'Only the Local Loop service'], JSON_OPTION],
  }),
  command({
    name: 'version',
    summary: 'Show the installed Loop version and its folder',
    usage: ['version [--json]', '--version | -v'],
    options: [JSON_OPTION],
  }),
  command({
    name: 'check',
    summary: 'Check if there is a newer Loop release',
    usage: ['check [--url <origin>] [--json]'],
    options: [['--url <origin>', 'Release server (default: https://useloop.sh)'], JSON_OPTION],
  }),
  command({
    name: 'update',
    summary: 'Download, verify (SHA-256), test and install the newest Loop, then restart it',
    usage: ['update [options]'],
    options: [
      ['--url <origin>', 'Release server (default: https://useloop.sh)'],
      ['--agents-only', 'Update only the loop skill (no new sign-in)'],
      ['--check', 'Check for an update and install nothing'],
      ['--force', 'Install again, also when Loop is up to date'],
      ['--no-restart', 'Do not restart Loop after the update'],
      JSON_OPTION,
    ],
    hidden: ['--no-hooks'],
  }),
  command({
    name: 'rollback',
    summary: 'Go back to the release that was installed before',
    usage: ['rollback [--no-restart] [--json]'],
    options: [['--no-restart', 'Do not restart Loop'], JSON_OPTION],
    hidden: ['--no-hooks'],
  }),
  command({
    name: 'skills',
    summary: 'Manage pinned Loop Skills and their local links',
    usage: ['skills list | pin <slug> | unpin <slug> | sync [options]'],
    args: 2,
    options: [
      ['--all', 'All the Skills, for a sync'],
      DRY_RUN_OPTION,
      ['--data-dir <dir>', 'Data folder of Loop'],
      TOKEN_OPTION,
      ...LOCAL_API_OPTIONS,
    ],
  }),
  command({
    name: 'profile',
    aliases: ['profiles'],
    summary: 'Export or import a Loop Profile bundle (loop.profile.v1)',
    usage: ['profile export <id> [--json]', 'profile import <file-or-link> [--dry-run] [--json]'],
    args: 2,
    options: [['--dry-run', 'Show what an import would change. Nothing is changed'], ...LOCAL_API_OPTIONS],
    hidden: ['--profile'],
  }),
  command({
    name: 'defaults',
    aliases: ['default'],
    summary: 'Manage Job Defaults (the connection or tool for a job)',
    usage: ['defaults [list]', 'defaults set <job> <target>', 'defaults delete <id>'],
    args: 3,
    options: [['--profile <p>', 'Use one Profile'], ['--note <text>', 'A note for the job'], ...LOCAL_API_OPTIONS],
    notes: [OWNER_NOTE],
  }),
  command({
    name: 'capability-map',
    aliases: ['cap-map'],
    summary: 'Show the startup Capability Map of a Profile or agent',
    usage: ['capability-map [options]'],
    options: [['--profile <p>', 'Use one Profile'], ['--agent <id>', 'Use one agent'], ...LOCAL_API_OPTIONS],
  }),
  command({
    name: 'tools',
    summary: 'List the Loop tools over the REST API',
    usage: ['tools [options]'],
    options: [...CALLER_OPTIONS, ...LOCAL_API_OPTIONS],
  }),
  command({
    name: 'call',
    summary: 'Run a Loop tool over the REST API',
    usage: ["call <tool> [--json '{...}'] [options]"],
    args: 2,
    options: [
      ["--json '{...}'", 'Arguments of the tool. Without a value: print the answer as JSON'],
      ...CALLER_OPTIONS,
      LOCAL_URL_OPTION,
      LOCAL_PORT_OPTION,
    ],
    hidden: ['--args'],
  }),
  command({
    name: 'policy',
    summary: 'Show what the policy rules decide for one tool call, and each rule that took part',
    usage: ["policy check <connectionId> <tool> [--args '{...}'] [--json]"],
    args: 3,
    options: [["--args '{...}'", 'Arguments of the tool'], ...LOCAL_API_OPTIONS],
    notes: [OWNER_NOTE],
  }),
  command({
    name: 'activity',
    summary: 'Show what your agents did in the last 30 days',
    usage: ['activity [callId] [options]'],
    args: 1,
    options: [
      ['--agent <id>', 'Only one agent'],
      ['--outcome <state>', 'Only one outcome: ok | error | blocked | waiting'],
      ['--filter <text>', 'Only entries with this text'],
      ['--limit <n>', 'How many entries to show'],
      ['--before <iso>', 'Only entries before this time'],
      ['--all', 'With the technical names'],
      ...LOCAL_API_OPTIONS,
    ],
    hidden: ['--call-id', '--ref', '--actor'],
    notes: [OWNER_NOTE],
  }),
  command({
    name: 'hooks',
    summary: 'Remove the Loop agent hooks of an older install (Loop uses no hooks now)',
    usage: ['hooks [status | uninstall | remove] [--dry-run] [--json]'],
    args: 1,
    options: [DRY_RUN_OPTION, JSON_OPTION],
  }),
  command({
    name: 'help',
    summary: 'Show the commands, or the options of one command',
    usage: ['help [command] [--json]'],
    args: 1,
    options: [['--json', 'Print the help as JSON']],
  }),
]);

const BY_NAME = new Map(COMMANDS.flatMap((cmd) => [cmd.name, ...cmd.aliases].map((name) => [name, cmd])));

/** The command with this name or alias, or null. */
export function findCommand(raw) {
  return BY_NAME.get(String(raw ?? '').trim().toLowerCase()) || null;
}

/** Each option that the command reads: ['--url', '--json', …]. */
export function commandFlags(cmd) {
  return [...new Set([...cmd.options.flatMap(([flag]) => flag.match(/--[a-z][a-z-]*/g) || []), ...cmd.hidden])];
}

/** "Usage: loop …", the text of an error. */
export function usageText(name) {
  const cmd = findCommand(name);
  return `Usage: ${cmd.usage.map((line) => `loop ${line}`).join(' | ')}`;
}

/* ---------- the help ---------- */

const WIDTH = 100;

function wrap(text, width) {
  const lines = [''];
  for (const word of text.split(' ')) {
    const last = lines.length - 1;
    if (lines[last] && lines[last].length + 1 + word.length > width) lines.push(word);
    else lines[last] = lines[last] ? `${lines[last]} ${word}` : word;
  }
  return lines;
}

// "  <head>   <text>", with the text on lines of its own when the head is long.
function rows(pairs, left = 30) {
  return pairs.flatMap(([head, text]) => {
    const words = text ? wrap(text, WIDTH - left - 2) : [];
    if (head.length > left - 2) return [`  ${head}`, ...words.map((line) => `  ${' '.repeat(left)}${line}`)];
    return words.length ? words.map((line, i) => `  ${(i === 0 ? head : '').padEnd(left)}${line}`) : [`  ${head}`];
  });
}

/** The lines of `loop help`. */
export function globalHelpLines() {
  return [
    'Loop CLI — pair this computer, connect your agents, and run a Local Loop.',
    '',
    'Usage: loop <command> [options]',
    ...rows(COMMANDS.flatMap((cmd) => cmd.usage.map((usage, i) => [usage, i === 0 ? cmd.summary : '']))),
    '',
    'Run "loop <command> --help" for the options of a command, or "loop help --json" for all the help as JSON.',
    ...wrap(STRICT_NOTE, WIDTH),
    'A command that fails exits with a status that is not 0.',
  ];
}

/** The lines of `loop <command> --help`. */
export function commandHelpLines(cmd) {
  const [first, ...more] = cmd.usage;
  return [
    `loop ${cmd.name} — ${cmd.summary}.`,
    '',
    `Usage: loop ${first}`,
    ...more.map((usage) => `       loop ${usage}`),
    ...(cmd.aliases.length ? [`Also:  ${cmd.aliases.map((name) => `loop ${name}`).join(', ')}`] : []),
    ...(cmd.parts.length ? ['', ...rows(cmd.parts)] : []),
    ...(cmd.options.length ? ['', ...rows(cmd.options)] : []),
    ...(cmd.notes.length ? ['', ...cmd.notes.flatMap((note) => wrap(note, WIDTH))] : []),
    ...(cmd.examples.length ? ['', 'Examples:', ...rows(cmd.examples, 60)] : []),
  ];
}

/** The same help for a program: one command, or all of them. */
export function helpData(cmd = null) {
  const pairs = (list, key) => list.map(([value, description]) => ({ [key]: value, description }));
  const data = ({ name, aliases, summary, usage, parts, options, notes, examples }) => ({
    name,
    aliases,
    summary,
    usage: usage.map((line) => `loop ${line}`),
    arguments: pairs(parts, 'argument'),
    options: pairs(options, 'flag'),
    notes,
    examples: pairs(examples, 'command'),
  });
  return cmd ? { ok: true, help: true, command: data(cmd) } : { ok: true, help: true, commands: COMMANDS.map(data) };
}
