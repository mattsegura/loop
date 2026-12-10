// "Your data" in Settings: the file has no secret in it, and it takes the place of nothing when it comes back.
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { MemoryStore } from '../lib/memory.mjs';
import { SkillStore } from '../lib/skills.mjs';
import { LoopStore } from '../lib/store.mjs';
import { packData, unpackData } from '../lib/your-data.mjs';

const KEY = `sk_live_${'51Habcdefghijklmnopqrstuv'}`; // one that Loop sees by its look
const PASSWORD = 'blue-harbor-9'; // one that only the Vault knows

async function aLoop(t) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-your-data-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const vault = { list: async () => [{ key: 'DOOR' }], known: async () => PASSWORD };
  return { dir, store: new LoopStore(dir), skillStore: new SkillStore(dir), memoryStore: new MemoryStore(dir), vault };
}

test('the file of your data has no secret, and adds only what is not there', async (t) => {
  const one = await aLoop(t);
  await one.store.createProfile({ id: 'sales', name: 'Sales', description: `The door opens with ${PASSWORD}` });
  await one.skillStore.saveSkillFiles('call', [{ path: 'SKILL.md', content: '# Call' }, { path: 'a/door.txt', content: PASSWORD }, { path: 'a/pic.png', content: Buffer.from([0x89, 0, 1]) }], { profiles: ['sales'] });
  await writeFile(path.join(one.dir, 'skills/call/SKILL.md'), `# Call\nUse ${KEY}`); // from a time before Loop looked for keys
  const { memory } = await one.memoryStore.save({ content: 'Call in the morning', profile: 'sales' });

  const text = JSON.stringify(await packData(one));
  assert.ok(!text.includes(KEY) && !text.includes(PASSWORD) && text.includes('[secret]'));

  const two = await aLoop(t);
  await two.store.createProfile({ id: 'sales', name: 'Mine' });
  const came = await unpackData(JSON.parse(text), two);
  assert.deepEqual(came, { profiles: 0, skills: 1, notes: 1, there: 1, skipped: [] });
  assert.equal((await two.store.getProfile('sales')).name, 'Mine');
  assert.deepEqual((await two.skillStore.get('call')).profiles, ['sales']);
  assert.deepEqual([...await readFile(path.join(two.dir, 'skills/call/a/pic.png'))], [0x89, 0, 1]);
  assert.equal((await two.memoryStore.list())[0].id, memory.id);
  assert.equal((await unpackData(JSON.parse(text), two)).there, 3); // a second time: all of it is there

  const bad = await unpackData({
    skills: [
      { id: 'call', files: [{ path: 'SKILL.md', text: 'another' }] },
      { id: 'out', files: [{ path: 'SKILL.md', text: '# Out' }, { path: '../../out.txt', text: 'out' }] },
      { id: 'key', files: [{ path: 'SKILL.md', text: `# Key\n${KEY}` }] },
    ],
    notes: [{ content: KEY }],
  }, two);
  assert.deepEqual([bad.skills, bad.notes, bad.there, bad.skipped.length], [0, 0, 1, 3]);
  assert.match((await two.skillStore.get('call')).content, /Call/);
});
