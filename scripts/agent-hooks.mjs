#!/usr/bin/env node
// npm run hooks -- install | uninstall | status [--agent claude-code|codex|antigravity|gemini] [--no-skill]
// install also links Loop's `loop` skill into each agent's skills folder; --no-skill leaves skills alone.
import { agentHookStatus, installAgentHooks, uninstallAgentHooks } from '../lib/agent-hooks.mjs';

const USAGE = 'Usage: agent-hooks.mjs install | uninstall | status [--agent claude-code|codex|antigravity|gemini] [--no-skill]';

const [action = 'status', ...rest] = process.argv.slice(2);
if (action === 'help' || action === '--help' || action === '-h' || rest.includes('--help') || rest.includes('-h')) {
  console.log(USAGE);
  process.exit(0);
}
const flag = (name) => {
  const at = rest.indexOf(name);
  return at !== -1 ? rest[at + 1] : undefined;
};
const opts = {};
if (flag('--agent')) opts.agents = [flag('--agent')];
if (rest.includes('--no-skill')) opts.skill = false;

const SKILL_NOTES = {
  created: 'skill linked',
  repaired: 'skill link repaired',
  linked: 'skill already linked',
  removed: 'skill link removed',
  kept: 'skill path left alone (something else is there)',
  error: 'skill link failed',
};
const skillNote = (r) => (SKILL_NOTES[r.skill] ? `; ${SKILL_NOTES[r.skill]}${r.skill === 'error' && r.skillReason ? `: ${r.skillReason}` : ''}  ${r.skillPath}` : '');

if (action === 'install' || action === 'uninstall') {
  const results = await (action === 'install' ? installAgentHooks(opts) : uninstallAgentHooks(opts));
  for (const r of results) console.log(`${r.label}: ${r.status}${r.reason ? ` (${r.reason})` : ''}  ${r.file}${skillNote(r)}`);
  if (action === 'install' && results.some((r) => r.id === 'codex' && r.status === 'updated')) {
    console.log('Codex asks you to review new hooks the next time it starts. Approve the Loop hook there.');
  }
  process.exit(results.some((r) => r.status === 'error') ? 1 : 0);
} else if (action === 'status') {
  for (const s of await agentHookStatus(opts)) {
    const state = s.error ? `error (${s.error})` : !s.agentInstalled ? 'agent not installed' : s.installed ? 'installed' : 'not installed';
    const skill = !s.agentInstalled || !s.skillPath ? '' : s.skill === 'linked' ? '; skill linked' : s.skill === 'other' ? '; skill path holds something else' : s.skill === 'broken' ? '; skill link is broken' : '; skill not linked';
    console.log(`${s.label}: ${state}  ${s.file}${skill}`);
  }
} else {
  console.error(USAGE);
  process.exit(1);
}
