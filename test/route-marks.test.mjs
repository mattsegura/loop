// A job that the dashboard can do and that agents do not know about is a gap. So each /api/ route says what an agent
// can do of it (scripts/route-marks.mjs), and a new route without a mark fails here.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { routeMarkProblems } from '../scripts/route-marks.mjs';

test('each dashboard route says what an agent can do of it', async () => {
  assert.deepEqual(await routeMarkProblems(), []);
});
