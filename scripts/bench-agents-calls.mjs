// Load benchmark (arch-v2 step 1.9): many agents send tool calls through one local Loop to one slow
// upstream service. Everything runs on loopback in a temporary folder; no credentials or network.
//
//   node scripts/bench-agents-calls.mjs [agents=100] [calls=5000] [concurrency=128] [delayMs=20]
//
// Prints one JSON line: failures, calls that reached the service, the most calls in flight at once,
// calls in the activity log, calls per second and the p50, p95 and p99 times in ms. The exit code is 1
// if a call failed or was lost. LOOP_MAX_UPSTREAM_CALLS changes the limit of the upstream gate.
import { runLoadScenario } from '../test/fixtures/load-scenario.mjs';

function integer(value, fallback, max) {
  const n = Number(value ?? fallback);
  if (!Number.isSafeInteger(n) || n < 1 || n > max) throw new Error(`Expected an integer between 1 and ${max}, got ${value}`);
  return n;
}

const agents = integer(process.argv[2], 100, 1000);
const calls = integer(process.argv[3], 5000, 1_000_000);
const concurrency = integer(process.argv[4], 128, 4096);
const delayMs = integer(process.argv[5], 20, 60_000);

const result = await runLoadScenario({ agents, calls, concurrency, delayMs });
const { failures, ...rest } = result;
console.log(JSON.stringify({ ...rest, failures: failures.length, firstFailures: failures.slice(0, 3), node: process.version }));
const lost = result.upstream.calls !== calls || result.recorded !== calls;
process.exitCode = failures.length > 0 || lost ? 1 : 0;
