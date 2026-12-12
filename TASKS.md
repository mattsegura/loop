# Offline ownership and bounded tasks

This opt-in development profile adds an offline membership check to a Loop network. A private worker can prepare one local result. A separate outbound task can submit one reviewed request to a bound Loop/1 provider. The provider still needs to grant the caller access.

## Try it without sending anything

Run these commands from the checkout on macOS or Linux x86-64 or ARM64.

```sh
cargo build --locked
python3 -ISB conformance/tasks.py target/debug/loop
```

The [exercise](conformance/tasks.py) creates temporary identities, runs three no-relay daemons, writes to a synthetic outbox and removes the fixtures. It tests a lost reply after the outbox changes, withdrawal of a grant, one-use approval, local event replay and loss of the network signer.

## Enroll devices

Use matching builds. Back up stopped data directories before enabling this profile. The first enrolled startup writes state version 5. Older daemons cannot read it. Keep the offline directory on an independent, disconnected machine. The CLI separates key files but cannot make a machine offline.

1. On each stopped device, run `loop --dir DEVICE_DIR owner device`. Record the full public key. This command creates the key if needed.
2. On the offline machine, run `loop --dir ROOT_DIR owner init` once. Protect the entire directory, including the current signed directory and its revision history. Keep an independent offline backup. Losing this single signing key prevents renewal.
3. Issue a complete directory on the offline machine. For example, `loop --dir ROOT_DIR owner issue 86400 DEVICE_A DEVICE_B > lease.json` allows both keys for one day. Use the full public keys. **Omitting a previously included device permanently retires its key.** The limit is 256 active keys and 512 retired keys. An issuance lasts at most 30 days.
4. Copy only the signed JSON to each device. Verify the root public key independently. Run `loop --dir DEVICE_DIR owner install ROOT_PUBLIC_KEY < lease.json` while stopped, then start the daemon. The root and revision are pinned on startup. Install a fresh complete directory before expiry. The daemon shuts down at expiry.
5. Pair, bind and grant as described in [Sharing](SHARING.md). Membership alone grants no capability. Both endpoints of a reviewed send need the same signed directory. Unenrolled devices cannot call an enrolled daemon.

For a lost network signer, run `loop --dir ROOT_DIR owner recover 86400 LOST_KEY SURVIVING_KEY > recovery.json` offline. Choose a surviving member with the latest synchronized roster. Install that signed lease on all survivors and restart the successor first. Verify the new signer and membership with `loop network status` on each survivor before issuing another lease. The successor signs the next revision of the same network. Routes to the lost key are withdrawn. Replacement hardware needs its own device key, a new complete directory and a new invitation. Review any replacement bindings and grants.

A disconnected machine with an older directory can accept calls until it updates or expires. These checks depend on trusted local storage and clocks. Restoring all state from a stale backup can also roll back revocations and replay protection. A forked or incomplete network roster needs operator review.

## Review one exact result

The trusted operator owns the CLI, task directory and daemon socket. Keep these away from agents. On the provider, `loop task inspect mail.send` shows the configured action and any installed package declarations. Inspect the adapter and its account privileges independently. The following example assumes a bound provider accepting the fields `account`, `to` and `body` under the specified class. Loop includes no default mail service.

```sh
printf 'One reviewed line\nPrivate background\n' | loop task draft draft1 300 first-line
loop task review draft1 send1 120 mail.send example.mail.send@1 work recipient@example.invalid
```

Read the returned JSON, including the body, account, destination, endpoint, class and deadline. The provider receives a request for current terms without the body. The digest identifies the entire reviewed invocation. It is public to the trusted operator. A process with access to the owner CLI can also approve requests.

- To authorize that exact send, run `loop task release send1 REVIEWED_DIGEST`. This can cause a real external effect. A different recipient or message requires a fresh review.
- To discard a pending step, run `loop task cancel send1`. Discarding a draft leaves separately prepared reviews intact. Cancel those individually.
- To inspect an uncertain outcome, run `loop task status send1` and `loop task reconcile send1`. Reconciliation queries existing receipts without repeating the send. A provider process exit cannot establish external delivery. Check the original service if the result remains unknown.
- For other versioned actions, pipe a JSON object into `loop task prepare ID SECONDS TARGET CLASS`. The same digest review and release rules apply. Ordinary health checks can still use the existing CLI.

Each step lasts 1–900 seconds. A review cannot outlive its draft. The provider verifies the owner directory, caller, signed binding, class, configuration, grant issuance and expiry. The caller records dispatch before submitting the request. If the controller cannot confirm the reviewed terms before sending the payload, the receipt records failure and the release reports `preflightDenied`. An interrupted dispatch consumes the review, even if a receipt never arrives. Task IDs cannot be reused. The local ledger holds up to 4,096 steps. It rejects new work at capacity.

## Isolation and event limits

Private drafts accept at most 16 KiB of UTF-8 on stdin. The built-in workers support `count` (lines), `first-line` and `copy`. Each starts in a fresh process with an empty environment, closed inherited descriptors and restricted system calls. macOS uses the system sandbox. Linux uses seccomp. A worker checks filesystem and socket denial before reading input. Unsupported confinement fails closed. No arbitrary agent, cloud model or third-party program runs inside these workers.

The trusted parent can see input and output. Treat review JSON and the local task directory as private. Drafts and pending reviews are stored in the owner-only ledger until consumed, cancelled or cleaned on a task command after expiry. There is no secure deletion guarantee. An approved result leaves this boundary. The recipient controls its subsequent use. Existing commands, provider adapters, shells and shared chat sessions do not gain confinement from these commands.

Local subscriptions expose task IDs, transitions, times and sequence numbers. Use opaque IDs. A subscriber can replay existing history. Up to 128 named subscriptions can be retained. Renewing a name preserves its cursor. Unsubscribing removes that cursor.

```sh
loop task subscribe audit 300
loop task wait audit 30
loop task events audit
loop task ack audit LAST_PROCESSED_SEQUENCE
loop task unsubscribe audit
```

Wait returns readiness or a timeout. Events returns up to 64 entries and repeats them until acknowledged. No task payload is included. These notifications cover the local task ledger. Cross-peer subscriptions, general file tracking and enforcement inside remote hosts remain outside this profile.
