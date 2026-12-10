// A program that a person adds with a command: the computers that can run it, the question before it runs, the start.
import { OVERVIEW, addQuietly } from './add-works.js';
import { appName, computersOf, isGeneral, knownLogo } from './facts.js';
import { idOf } from './find.js';
import { btn, h, logo, tile } from './kit.js';

/** Where a program can run: [{ id ('' = the computer of this Loop), name, online }], the ones that are on first. */
export async function computersFor(ui) {
  const [{ computer = {} }, overview] = await Promise.all([ui.api('/api/services').catch(() => ({})), ui.load(OVERVIEW).catch(() => null)]);
  const here = computer.canRunLocal && computer.name ? [{ id: '', name: computer.name, online: true }] : [];
  const others = computersOf(overview).filter((c) => !here.some((one) => one.name === c.name));
  return [...here, ...others].sort((a, b) => Boolean(b.online) - Boolean(a.online));
}

const no = btn('No', { act: 'card-no', kind: 'g', size: 'sm' });
/** The question, as a card { lead, title, text, code, buttons }: the whole command can be read before it runs. Its buttons are "run" (data-id = the computer), "new-computer" and "card-no". */
export function runCard(thing, computers) {
  const on = computers.filter((c) => c.online);
  const code = thing.mask || thing.line;
  if (!computers.length) return { lead: tile('mac'), title: `${thing.name} runs on a computer`, text: 'Add yours to Loop, and it runs there.', buttons: h`${btn('Add a computer', { act: 'new-computer', size: 'sm' })}${no}` };
  if (!on.length) return { lead: tile('mac'), title: `${computers[0].name} is off`, text: `${thing.name} runs there when it is on.`, buttons: btn('OK', { act: 'card-no', size: 'sm' }) };
  if (on.length > 1) return { lead: logo({ name: thing.name, logo: knownLogo(thing.name) }), title: `Where should ${thing.name} run?`, text: 'It works while that computer is on.', code, buttons: h`${on.slice(0, 4).map((c, i) => btn(c.name, { act: 'run', kind: i ? 'o' : '', size: 'sm', data: { id: c.id } }))}` };
  return { lead: tile('term'), title: `Run this on ${on[0].name}?`, code, buttons: h`${btn('Run it', { act: 'run', size: 'sm', data: { id: on[0].id } })}${no}` };
}

const withEnv = ({ env }) => (Object.keys(env || {}).length ? { env } : {});
const withNames = ({ secretNames }) => (secretNames?.length ? { secretNames } : {});

/** Saves the program, so that another computer can install it. → its id there. */
export async function setupOf(ui, thing) {
  const { setup } = await ui.send('POST', '/api/connect/tool-setups', { name: thing.name, command: thing.command, args: thing.args, ...withEnv(thing) });
  if (setup.portable === false) throw new Error(`${thing.name} can run only on the computer that has it now.`);
  return setup.id;
}

/** Runs it on a computer of computersFor(). after(account id) runs when it is in Loop. In the click. */
export async function runOn(ui, thing, computer, { profile = '', after = null } = {}) {
  if (!computer.id) {
    addQuietly(ui, { name: thing.name, logo: knownLogo(thing.name) }, async () => {
      const { mcp } = await ui.send('POST', '/api/mcps', { name: thing.name, transport: 'stdio', command: thing.command, args: thing.args, ...withEnv(thing), ...withNames(thing), ...(isGeneral(profile) ? {} : { profiles: ['all', profile] }) });
      await after?.(mcp.id);
      return { mcp };
    });
    return;
  }
  const done = await ui.send('POST', `/api/connect/tool-setups/${encodeURIComponent(await setupOf(ui, thing))}/install`, { deviceId: computer.id });
  if (!done.ok) throw new Error(done.install?.missingStep || done.install?.lastError || `It did not start on ${computer.name}.`);
  const { mcps } = await ui.fresh(OVERVIEW);
  const account = mcps.find((m) => m.place === 'computer' && m.placeName === computer.name && idOf(appName(m)) === idOf(thing.name));
  ui.toast(`${thing.name} runs on ${computer.name}`);
  ui.go(account ? `#add/${encodeURIComponent(account.id)}` : `#agents/computer/${encodeURIComponent(computer.id)}`);
}
