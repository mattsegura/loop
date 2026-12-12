# Loop 4.2 release checks

## Scope

| Area | Release treatment |
| --- | --- |
| Pairing, discovery, grants, invocation, revocation and recovery | Required for the native binary. Preserve workspace scope and permission checks across restarts. |
| Contacts and bounded sharing | Native. Test with Python absent from PATH. Require a verified endpoint, explicit limits and an explicit replacement before resetting a budget. |
| Signed bindings, versioned actions and task handoff | Advanced commands. Require feature support before sending a bound action. Keep legacy unbound commands interoperable. |
| Owner recovery and offline leases | Opt-in. Keep recovery separate from normal onboarding. |
| Named integrations, cloud inventory and package authoring | Optional Python helpers. The guided command previews fixed actions and packages. The [browser console](CONSOLE.md) requires Python 3.10+. Test remote HTTPS separately. |
| Local artifacts and test identities | Exclude from distribution. Only stage reviewed release fixtures. |

## Automated checks

Run from the checkout on macOS or Linux. All test providers use disposable directories, synthetic inputs and direct connections. For the mixed build check, set LEGACY_LOOP to the path of a trusted v4.1.0 executable. CI builds that executable from the pinned release commit.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked
export LOOP_TEST_BINARY="$PWD/target/debug/loop"
python3 -B -m unittest discover -s skills/loop/scripts
python3 -I -B extensions/test_adapters.py
python3 -I -B extensions/model/test_adapter.py
python3 -ISB conformance/requests.py "$LOOP_TEST_BINARY"
python3 -ISB conformance/home.py "$LOOP_TEST_BINARY"
python3 -ISB conformance/people.py "$LOOP_TEST_BINARY"
python3 -ISB conformance/follow_up.py "$LOOP_TEST_BINARY"
python3 -ISB conformance/outbox.py "$LOOP_TEST_BINARY"
python3 -ISB conformance/request_lifecycle.py "$LOOP_TEST_BINARY"
python3 -ISB conformance/delivery.py "$LOOP_TEST_BINARY"
python3 -ISB conformance/clients.py "$LOOP_TEST_BINARY"
python3 -ISB conformance/https.py "$LOOP_TEST_BINARY"
python3 -ISB conformance/cloud_actions.py "$LOOP_TEST_BINARY"
python3 -ISB examples/directory/check.py "$LOOP_TEST_BINARY"
python3 -ISB conformance/guided.py "$LOOP_TEST_BINARY"
python3 -ISB conformance/share_lifetime.py "$LOOP_TEST_BINARY"
python3 -ISB conformance/console.py "$LOOP_TEST_BINARY"
python3 -ISB conformance/recovery.py --loop "$LOOP_TEST_BINARY"
python3 -ISB conformance/check.py --loop "$LOOP_TEST_BINARY" --legacy-loop "$LEGACY_LOOP"
python3 -ISB conformance/tasks.py "$LOOP_TEST_BINARY"
python3 -ISB examples/proofs/check.py --loop "$LOOP_TEST_BINARY" --demo
```

On macOS with the [model dependencies](extensions/model/README.md), run `python3 -I -B extensions/model/smoke.py`. This exercises the actual worker with generated weights, including approved dispatch, balance and revocation.

Use `--isolation process` for the Loop/1 conformance suite only on Linux runners that lack unprivileged user namespaces. This setting does not exercise the provider sandbox.

The scheduled workflow runs the first two stress commands. Use a dedicated machine for the full-day check. Choose a fresh log path for each run. The harness refuses to overwrite an existing log. It starts isolated foreground daemons for the timed phase and measures only those children. Linux uses procfs. macOS requires `ps` and `lsof`.

The harness flushes one JSON record per worker at startup, every minute and at completion. Each record includes resident memory in KiB and open file descriptors per daemon, total fixture bytes, the number of calls since the previous sample, and mean and maximum end-to-end CLI latency in milliseconds. Use `--sample-secs` to change the interval. Compare memory, descriptors and latency after warmup and investigate persistent growth even when every call succeeds.

```sh
python3 -ISB conformance/reliability.py --loop "$LOOP_TEST_BINARY" --workers 4 --restarts 1000
python3 -ISB conformance/scale.py --loop "$LOOP_TEST_BINARY" --devices 100 --tools 10000
python3 -ISB conformance/reliability.py --loop "$LOOP_TEST_BINARY" --restarts 0 --seconds 86400 --metrics target/loop-soak.jsonl
```

## Upgrade and recovery

1. Stop the existing daemon and preserve a complete private copy of its directory before upgrading. The built-in `pre-4.2/` snapshot covers migration inputs only. Never distribute it.
2. Verify the same endpoint ID, exact grant list, receipt history and remaining use counters. Check the CLI and daemon versions with `loop status`. Older peers may report an unknown version.
3. If the provider goes away during a write, inspect the receipt and reconcile the effect. Reusing the same operation ID must not duplicate the write. Never restore stale ledgers to a live identity.
4. For direct pairs, at least one address must remain reachable after a move. From the side that still knows a reachable address, run `loop map --peer NAME`. Loop follows the selected path throughout an authenticated connection. A new direct address updates the saved IP hints. A different selected relay updates the saved relay without discarding direct addresses. Network members retain their signed directory.

## Interactive client checks

Use a local build, disposable identities and synthetic inputs. The terminal exercise runs in a Unix pseudo-terminal. The browser checks need Python Playwright and the selected browsers installed. On macOS the Chromium option uses Google Chrome. The expiry check waits for a real one-minute session to close.

```sh
export LOOP_TEST_BINARY="$PWD/target/release/loop"
python3 -ISB conformance/terminal.py "$LOOP_TEST_BINARY"
python3 -IB conformance/console.py "$LOOP_TEST_BINARY" --browser
for engine in chromium webkit firefox; do
  python3 -IB conformance/browser_journeys.py "$LOOP_TEST_BINARY" --engine "$engine" --expiry || exit 1
done
```

On macOS, check Apple client roles, links and request payloads independently of the app build.

```sh
roles_dir="$(mktemp -d)"
xcrun swiftc apps/apple/Loop/Link.swift conformance/apple/main.swift -o "$roles_dir/loop-roles" && "$roles_dir/loop-roles"
```

## Browser acceptance

After the automated checks, use [the dashboard guide](CONSOLE.md) to test a real phone on a private network with a trusted IP certificate. Keep using temporary identities and a synthetic action.

1. Pair a caller and publish a single action. Open a restricted review link on the phone. Check that another caller’s input stays private.
2. Approve one exact prompt, then inspect the result from the caller. Confirm the same ticket cannot execute twice. Repeat with a decline.
3. Verify that expiry, server shutdown and offer replacement prevent further approvals on the old link. Verify the owner view refuses a non-loopback bind.
4. Disconnect and reconnect the phone during a request. Check the outcome on the provider before retrying. Record platform, browser, build and pass or fail. Exclude links, tickets, private keys and inputs from shared reports.

## Physical release gates

Use two fresh identities on separate macOS and Linux hosts. Capture build IDs and elapsed time, keeping tickets private. Test both provider directions with the same fixed echo fixture. Start with an ungranted call, permit five calls, complete one, restart both endpoints, and verify exactly four more calls succeed. Then issue a fresh grant and revoke it before use.

Repeat on separate networks with relay support enabled. Inspect the dashboard path during an active session. Test sleep, wake, switching networks and recovery after a temporary loss of connectivity. Confirm a pending or exhausted grant stays distinct from an offline device. Time a first-time user's path from opening the dashboard to a successful remote action.

Verify the packaged installer and examples from a trusted local artifact directory with `examples/verify-release.sh custom`. Checksum verification alone does not establish the publisher's identity. Do not mark a release as signed without validating its signature.
