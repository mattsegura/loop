// A caller may take back its own fresh save with no approval, and it stops when anyone else
// changes the item or after TAKE_BACK_MS expires.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { OwnSaves, TAKE_BACK_MS } from '../lib/own-saves.mjs';

test('a memory note stays the caller\'s own until modified by someone else or another caller checks', () => {
  const own = new OwnSaves();
  const memory = { id: 'mem_1', title: 'Tea', content: 'likes tea', updatedAt: 't1' };
  own.saved('agent:a', 'memory', memory, { created: true });
  assert.equal(own.canTakeBack('agent:a', 'memory', memory), true);
  // A change by anyone else ends it.
  assert.equal(own.canTakeBack('agent:a', 'memory', { ...memory, content: 'likes coffee' }), false);
  assert.equal(own.canTakeBack('agent:a', 'memory', { ...memory, updatedAt: 't2' }), false);
  // A different caller never owns it.
  assert.equal(own.canTakeBack('agent:b', 'memory', memory), false);
  assert.equal(own.canTakeBack(null, 'memory', memory), false);
});

test('the right ends after an hour, after a removal, and after a save over an item of someone else', () => {
  let now = 0;
  const own = new OwnSaves({ now: () => now });
  const skill = { id: 'sk_1', name: 'Deploy', content: '# Deploy', updatedAt: 't1' };
  own.saved('agent:a', 'skill', skill, { created: true });
  now = TAKE_BACK_MS;
  assert.equal(own.canTakeBack('agent:a', 'skill', skill), true);
  now = TAKE_BACK_MS + 1;
  assert.equal(own.canTakeBack('agent:a', 'skill', skill), false);

  now = 0;
  own.saved('agent:a', 'skill', skill, { created: true });
  own.removed('agent:a', 'skill', 'sk_1');
  assert.equal(own.canTakeBack('agent:a', 'skill', skill), false);

  // An update of an item that was not the caller's own does not make it so.
  const theirs = { id: 'sk_2', name: 'Other', content: '# Other', updatedAt: 't1' };
  own.saved('agent:a', 'skill', { ...theirs, content: '# Mine?' }, { created: false, previous: theirs });
  assert.equal(own.canTakeBack('agent:a', 'skill', { ...theirs, content: '# Mine?' }), false);
  // An update of its own fresh save keeps it.
  own.saved('agent:a', 'skill', skill, { created: true });
  own.saved('agent:a', 'skill', { ...skill, content: '# Deploy v2' }, { created: false, previous: skill });
  assert.equal(own.canTakeBack('agent:a', 'skill', { ...skill, content: '# Deploy v2' }), true);
});
