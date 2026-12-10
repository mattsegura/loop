// An acknowledged write survives a process crash: LoopStore.add and LoopStore.remove resolve only after the change is
// in config.json on disk (atomic write: temp file, then rename), so a kill -9 right after the promise resolves loses
// nothing. A child process adds and removes connections in a loop and reports each one only after its promise
// resolved (a synchronous write to stdout); the parent kills it with SIGKILL at a random point and opens the folder
// again. A remove that was not reported may or may not have happened; everything that was reported must be there.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { LoopStore } from '../lib/store.mjs';

const storeModule = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'lib', 'store.mjs');

test('LoopStore.add resolves only after config.json on disk has the connection; remove likewise', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-store-ack-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const store = new LoopStore(dir);
  const added = await store.add({ name: 'Acked', transport: 'http', url: 'https://example.com/mcp' });
  const onDisk = JSON.parse(await readFile(path.join(dir, 'config.json'), 'utf8'));
  assert.ok(onDisk.mcps.some((m) => m.id === added.id), 'the add is in config.json when its promise resolves');
  assert.ok((await new LoopStore(dir).list()).some((m) => m.id === added.id), 'a new store (a restart) sees it');
  await store.remove(added.id);
  const afterRemove = JSON.parse(await readFile(path.join(dir, 'config.json'), 'utf8'));
  assert.equal(afterRemove.mcps.some((m) => m.id === added.id), false, 'the remove is on disk when its promise resolves');
});

test('kill -9 at a random point never loses an acknowledged connection add or brings back an acknowledged remove', async (t) => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'loop-store-crash-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const script = `
    import { writeSync } from 'node:fs';
    import { LoopStore } from ${JSON.stringify(storeModule)};
    const [dir, round] = process.argv.slice(1);
    const store = new LoopStore(dir);
    for (let n = 0; ; n += 1) {
      const conn = await store.add({ name: 'r' + round + 'c' + n, transport: 'http', url: 'https://example.com/mcp/' + round + '/' + n });
      writeSync(1, 'add ' + conn.id + '\\n');
      if (n % 2 === 0) {
        writeSync(1, 'removing ' + conn.id + '\\n');
        await store.remove(conn.id);
        writeSync(1, 'remove ' + conn.id + '\\n');
      }
    }
  `;
  const alive = new Set();
  const removed = new Set();
  const removing = new Set();
  for (let round = 1; round <= 6; round += 1) {
    const child = spawn(process.execPath, ['--input-type=module', '-e', script, dir, String(round)], {
      env: { ...process.env, LOOP_NO_SKILL_STUBS: '1', LOOP_TEST_FAST_DB: '0' },
      stdio: ['ignore', 'pipe', 'inherit'],
    });
    let out = '';
    let started;
    const firstAck = new Promise((resolve) => { started = resolve; });
    child.stdout.on('data', (chunk) => { out += chunk; started(); });
    const exited = new Promise((resolve) => child.once('exit', resolve));
    // The kill comes at a random point after the child has started writing.
    await Promise.race([firstAck, exited, new Promise((resolve) => setTimeout(resolve, 10_000))]);
    await new Promise((resolve) => setTimeout(resolve, Math.floor(Math.random() * 300)));
    child.kill('SIGKILL');
    await exited;
    for (const line of out.split('\n')) {
      const [kind, id] = line.split(' ');
      if (kind === 'add') alive.add(id);
      if (kind === 'removing') removing.add(id);
      if (kind === 'remove') { alive.delete(id); removing.delete(id); removed.add(id); }
    }
    const ids = new Set((await new LoopStore(dir).list()).map((m) => m.id));
    for (const id of alive) {
      // A remove that was sent and not acknowledged at the kill may have happened: either answer is right.
      if (!removing.has(id)) assert.ok(ids.has(id), `round ${round}: acknowledged add ${id} was lost`);
    }
    for (const id of removed) assert.equal(ids.has(id), false, `round ${round}: acknowledged remove ${id} came back`);
    // From now on such a connection counts as whatever is on disk.
    for (const id of removing) {
      if (ids.has(id)) continue;
      alive.delete(id);
      removed.add(id);
    }
    removing.clear();
  }
  assert.ok(alive.size + removed.size > 0, 'the child acknowledged some writes');
});
