#!/usr/bin/env node
// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// The MCP server of the CLI tool (lib/cli-tool.mjs): one tool, "run", that runs one fixed program.
// Loop starts it for a Connection with `command: "loop-cli-tool"`; its arguments are the settings
// (`--program acme --allow "sandbox list" -- api`), and its environment holds the keys of the Connection.

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

import {
  MAX_ARGS,
  MAX_INPUT_CHARS,
  checkCallArgs,
  checkedCliExecutable,
  parseCliToolArgs,
  resolveProgram,
  runProgram,
  runResultText,
  secretValuesOf,
  stopAllPrograms,
} from './cli-tool.mjs';

function fail(message) {
  process.stderr.write(`loop-cli-tool: ${message}\n`);
  process.exit(2);
}

let settings;
let program;
try {
  settings = parseCliToolArgs(process.argv.slice(2), { launch: true });
  program = await resolveProgram(settings.program, { pinned: settings.resolved });
  await checkedCliExecutable(program, { expectedRealPath: settings.realPath || '' });
} catch (err) {
  fail(err?.message || String(err));
}

const name = settings.program.split(/[\\/]/).pop();
const shown = [name, ...settings.fixedArgs].join(' ');
const allowText = settings.allow.length
  ? ` It runs only these commands: ${settings.allow.map((w) => `"${[...settings.fixedArgs, ...w].join(' ')}"`).join(', ')}; put options after the command words.`
  : '';
const secrets = secretValuesOf(process.env);

const RUN_TOOL = {
  name: 'run',
  title: `Run ${name}`,
  description:
    `Runs the program "${shown}" on the user's computer with the arguments that you give, and returns its exit code and output.${allowText} ` +
    'There is no shell: each argument goes to the program as it is, so quotes, pipes, $VARS and * do nothing. ' +
    'The keys of this Connection are in the program\'s environment, and Loop hides them in the output: never ask the user for them. ' +
    `It stops a run after ${settings.timeoutS} seconds and keeps at most ${settings.maxOutputBytes} bytes of output.`,
  inputSchema: {
    type: 'object',
    properties: {
      args: {
        type: 'array',
        items: { type: 'string' },
        maxItems: MAX_ARGS,
        description: `The arguments after "${shown}", one item each, for example ["sandbox", "list", "--json"].`,
      },
      input: { type: 'string', maxLength: MAX_INPUT_CHARS, description: 'Text for the standard input of the program (optional).' },
      timeoutSeconds: { type: 'integer', minimum: 1, maximum: settings.timeoutS, description: `A shorter time limit for this run (at most ${settings.timeoutS}).` },
    },
    required: ['args'],
    additionalProperties: false,
  },
  // The program can change things and reach the network. An owner who sets the tools that can delete data
  // to "Always ask" is asked before each call.
  annotations: { title: `Run ${name}`, readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
};

const server = new Server(
  { name: `loop-cli-tool (${name})`, version: '1.0.0' },
  {
    capabilities: { tools: {} },
    instructions: `Runs the command-line program "${shown}" with the keys that the owner gave it in Loop. Call the tool "run" with args.`,
  },
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [RUN_TOOL] }));

server.setRequestHandler(CallToolRequestSchema, async (req, extra) => {
  const { name: tool, arguments: raw = {} } = req.params;
  if (tool !== RUN_TOOL.name) return { content: [{ type: 'text', text: `Unknown tool "${tool}". This Connection has one tool: "run".` }], isError: true };
  const callArgs = raw && typeof raw === 'object' ? raw : {};
  let args;
  let executable;
  try {
    executable = await checkedCliExecutable(program, { expectedRealPath: settings.realPath || '' });
    args = checkCallArgs(callArgs.args, settings.allow);
    if (callArgs.input !== undefined && (typeof callArgs.input !== 'string' || callArgs.input.length > MAX_INPUT_CHARS)) {
      throw new Error(`input is a string of at most ${MAX_INPUT_CHARS} characters.`);
    }
    if (callArgs.timeoutSeconds !== undefined && (!Number.isInteger(callArgs.timeoutSeconds) || callArgs.timeoutSeconds < 1 || callArgs.timeoutSeconds > settings.timeoutS)) {
      throw new Error(`timeoutSeconds is a whole number from 1 to ${settings.timeoutS}.`);
    }
  } catch (err) {
    return { content: [{ type: 'text', text: err.message }], isError: true };
  }
  const timeoutS = callArgs.timeoutSeconds ?? settings.timeoutS;
  const result = await runProgram({
    program: executable,
    args: [...settings.fixedArgs, ...args],
    input: callArgs.input,
    env: process.env,
    timeoutMs: timeoutS * 1000,
    maxOutputBytes: settings.maxOutputBytes,
    secrets,
    signal: extra?.signal || null,
  });
  const failed = Boolean(result.error) || result.timedOut || result.runaway || result.exitCode !== 0;
  // Only text: Loop hides the Vault values of this Connection in it (and so does runProgram).
  return {
    content: [{ type: 'text', text: runResultText(result, { timeoutS, maxOutputBytes: settings.maxOutputBytes }) }],
    isError: failed,
  };
});

// When Loop stops this server, the programs that it started stop too.
let stopping = false;
const stop = () => {
  if (stopping) return;
  stopping = true;
  stopAllPrograms('SIGTERM');
  setTimeout(() => {
    stopAllPrograms('SIGKILL');
    process.exit(0);
  }, 500);
};
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
process.stdin.on('close', stop);

await server.connect(new StdioServerTransport());
