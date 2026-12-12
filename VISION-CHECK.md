# Loop vision check

On December 12, 2026, two fresh devices paired through the dashboard and exercised a limited share through revocation. A separate pair exchanged a private question, recovered the answer after the sender closed the tab, and completed a separately approved one-time action. No standing grant remained. Both journeys and a real one-minute session expiry passed with synthetic identities on one Mac in Chrome 158, WebKit 26.5 and Firefox 151.

## What passed

| Journey | Evidence | Limit |
| --- | --- | --- |
| Start a Loop | [Browser journeys](conformance/browser_journeys.py) paired devices without access, then granted, used, paused, resumed and revoked a private action. [Home](conformance/home.py) preserved identity through transfer and offline recovery, isolated names and rejected invalid updates. | One active network per device. Signed names require import. |
| Ask a person | [People](conformance/people.py) and [lifecycle](conformance/request_lifecycle.py) exercised opt-in, simultaneous replies, cancellation, expiration, deduplication, access withdrawal, 64 pending requests across eight senders and 1,024 retained receipts. | A person is reached through a verified device. |
| Reuse an answer | [Follow-up](conformance/follow_up.py) linked a reviewed action to a reply. Withdrawing it blocked use. [Share lifetime](conformance/share_lifetime.py) checked interruption, independent grants and crash recovery. | A reply grants no access. The action must already exist. Unknown write outcomes require reconciliation. |
| Deliver later | [Outbox](conformance/outbox.py) and [delivery](conformance/delivery.py) exercised restart, three distinct occurrences, missed intervals, lost acknowledgments, opt-out, corrupted data and scope changes. | Only disposable fixture timestamps advanced. Both devices must overlap online. |
| Return to work | [Dashboard](conformance/console.py) and [browser journeys](conformance/browser_journeys.py) covered 320–1280 px layouts, draft retention, stale tabs, recovery and expiry. [Terminal](conformance/terminal.py) handled Unicode paste and review at 48 × 14. | Browser sizes simulate phones. Alerts need an open tab. |
| Switch clients | [Client tests](conformance/clients.py) crossed CLI, named MCP agents, Node and Python. [HTTPS](conformance/https.py) checked certificate trust, origins, guest cancellation, review and display roles. [Apple checks](conformance/apple/main.swift) passed and unsigned iOS and tvOS apps compiled. | HTTPS ran on loopback. Native app behavior on devices is unverified. |
| Choose a provider | [Directory](examples/directory/check.py), [model](extensions/model/smoke.py) and [Cloud actions](conformance/cloud_actions.py) checked limited discovery, local CPU inference, quotas and rejection after policy or account changes. | Team and business entries are local labels. No live external accounts or third-party writes. |

The sibling Cloud checkout passed two overlapping test runs of 43 and 8 tests. The latter used the local Core binary, isolated HTTP routes and Chrome. It exercised the owner bridge, reply after reload, cancellation and restricted views. Hosted delivery, a mailbox, background push and organization-wide role management remain outside this implementation.

## Fixes verified in this pass

- Separated the per-minute request limit from the number of unanswered requests. Previously an older waiting request could consume both limits.
- Preserved names across network switches and kept offline ownership recovery tied to a stable ID. **Upgrade note** — enrolling a network or upgrading an offline-enrolled network from an earlier development build changes its ID once. Use `loop home --name "My Loop"` or import a fresh signed name. See [Home](HOME.md).
- Stopped queued deliveries when workspace policy becomes unreadable or excludes the recipient, including while offline.
- Fixed lost drafts, stale review and activity views, navigation clipping and session cleanup. Supplying a certificate and key now enables HTTPS even on loopback. An incomplete pair fails.

## Build and endurance

The working tree was based on `62cff69`. The tested macOS release-profile binary `target/release/loop` had SHA-256 `6a1eff5a7f8cf2bed5e3bd7c2084bc7e443fa9e588f239132360806c9d4339e1`. Local evidence is under `target/vision/acceptance-Wuuva9/`. Build artifacts are disposable.

- 131 Rust tests and 34 Python unit tests passed. Release Clippy with warnings denied, formatting, local installer and package checks, mixed v4.1.0 compatibility and the two-dashboard example passed.
- [Reliability](conformance/reliability.py) passed 1,000 restarts across four pairs and a 120-second observation. Each of the eight processes ended with 14 open files and lower resident memory than the first sample. This short run cannot rule out a slow leak.
- [Scale](conformance/scale.py) checked 10,000 tools and 100 devices in separate local fixtures. These measurements exclude setup and do not represent a fleet of physical devices.

## Still required before release

Run the [release checks](RELEASE-4.2.md) across physical macOS and Linux machines, real phones and TV, separate networks and a relay. Exercise sleep, network switching, loss of connectivity and a 24-hour run. The remote machine listing returned HTTP 502, local Docker was unavailable and no Apple simulator was available. No service was deployed.

To repeat the local demo after building, run `python3 -ISB examples/two_loops.py --check`.

## Earlier development checks

### What the owner and caller can do

| Goal | Evidence | Remaining work |
| --- | --- | --- |
| Ask for one action without general access | [Two-node exercise](conformance/requests.py) checks explicit publication, private discovery, exact prompt review, automatic dispatch, access-only decisions and denial. | Extend beyond fixed commands. Show the actual account and destination for each supported external connector. |
| Keep control of a share | Tests cover the first debit, pause, reduce, resume, last-use contention, cancellation, withdrawal and revocation while another grant survives. [Live revocation](conformance/share_lifetime.py) stopped the targeted action while another call on the same connection completed. | The current grant key is one recipient and action. Several independently editable grants to the same recipient and action need new accounting. Peer-wide changes can still interrupt other actions. |
| Run a local model | [Generated GGUF smoke test](extensions/model/smoke.py) passed standalone remote inference, reviewed inference, quota accounting, revocation and local inference with a signed binding. | Verify on separate physical machines, test resource exhaustion and evaluate GPU isolation. The example is CPU-only. |
| Publish other resources | The two-node test reads a synthetic summary and records one synthetic outbox entry despite repeated submission. | These are trusted local fixtures. No real accounting or third-party write integration was validated. |
| Recover from failure | Tests cover pending request recovery after restart, duplicate suppression, stale offers, failed delivery and controller recovery. The [crash test](conformance/share_lifetime.py) killed the provider after a synthetic write. The recovered attempt stayed charged with an unknown outcome and no replay. | External services still need their own reconciliation. |
| Use one client interface | The CLI, dashboard review, Python Unix-socket client and three MCP tools use the same request operations. Terminal tests check paging at 48 × 14. | The [browser console](CONSOLE.md) covers fixed commands, pairing and individual shares. Restricted web and Python clients cover requesting, reviewing and read-only display. Native clients, remote HTTPS validation and physical device testing remain open. |
| Keep Cloud optional | No-relay tests run without Cloud. Inventory unit tests combine source-tagged Core actions and Cloud connection metadata, including duplicate names. | Live Cloud action discovery, authenticated routing, push and encrypted store-and-forward delivery remain unverified or unimplemented. |
| Connect a provider | [Guided setup](conformance/guided.py) checks cancellation, private registration, digest-based installation and refusal after a package policy changes or disappears. | A trusted command still has the local account’s authority. Arbitrary providers need enforceable file, network, resource and administration limits on each supported OS. External runtimes and dependencies are outside the package digest. |

### Verification

- `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, `cargo build --locked` and `git diff --check` passed. The Rust suites reported 125 tests.
- The skill, extension and model Python suites reported 34 tests. The [release checklist](RELEASE-4.2.md) recovery, Loop/1 with a local 4.1.0 binary, tasks, demo proofs and the bound custom client passed. The CI configuration includes request, setup, share lifetime and browser API checks. Hosted CI was not run here.
- Four pairs completed 1,000 total restarts and a 90-second soak. Separate scale fixtures passed for 10,000 tools and 100 devices. All 100 devices were separate local daemons on one Mac. Discovery took 1.04 seconds for the synthetic tools and 0.03 seconds for the connected devices. These timings exclude setup.
- The local offline installer verified checksums and installed the macOS arm64 development binary in a temporary home. The packaged sample passed. Release signing, production artifacts and upgrade tests across physical hosts remain open.
- Chrome exercised the owner dashboard, 390-pixel requester and reviewer, and read-only display on loopback. A separate paired guest could ask without a grant. The review link for the first caller could neither list nor review that guest’s request.
- The tested debug binary had SHA-256 `0861cb959e085dd8ccf330402669db0b69197b129a8bca30619b7695e37eafb2`. Local build artifacts under `target/vision/next/` include `rust.log`, `verify.log`, `life.log`, `wizard.log`, `browser3.log`, `recheck.jsonl`, `rescale.log` and `installer.log`.
- The [full-day soak and physical release checks](RELEASE-4.2.md) remain outstanding. Keep the build experimental.

## Next acceptance test

Use separate macOS and Linux machines with fresh identities. Publish a synthetic report and a fixed outbox write. Disconnect the caller before approval, interrupt the provider during the write, reconnect and inspect the original operation. Confirm one observed write at most and an honest unknown outcome when evidence is missing. Then check that the owner can withdraw one share without terminating unrelated work.
