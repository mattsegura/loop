# Ask a person or request an action

Send a question to someone who accepts requests from you, even if they have no matching tool. If they already offer an action, ask to use it directly. Both paths work between paired devices on matching development builds without a Cloud account. Try them with disposable identities and synthetic inputs.

```sh
cargo build --locked
python3 -ISB conformance/people.py target/debug/loop
python3 -ISB conformance/requests.py target/debug/loop
# On a supported Mac with the local inference dependencies installed
python3 -I -B extensions/model/smoke.py
```

For delayed or repeating delivery, use the [local outbox](OUTBOX.md). The owner's `loop requests inbox` includes a `sent` recovery list with up to 256 recent outgoing question IDs, destinations and last observed states for seven days. It omits message bodies. Check the original ID at the provider for current status. An unknown state can mean the message arrived but the caller missed the response.

## Ask a person

Alex needs today's build status. The owner of `studio` can answer manually. Pair the devices first and verify each full endpoint ID. The examples use short names for readability. For ongoing use, substitute the verified endpoint IDs.

On `studio`, allow questions from Alex's device. Pairing alone leaves this off.

```sh
loop requests receive alex on
```

On Alex's device, check the provider and `acceptsRequests` in the listing. Send only the text you want the recipient to see. Save the operation ID `daily-01` before sending.

```sh
loop --json requests list studio
printf '%s' "What is today's build status?" | loop requests ask-person studio daily-01 --stdin
```

On `studio`, replace `TICKET` with the ticket in the inbox. Review the sender and question before replying. A reply delivers text only. It cannot grant access, run code or start a recurring job. To refuse, use `loop requests decline TICKET`.

```sh
loop requests inbox
loop requests review TICKET
printf '%s' 'Passed' | loop requests reply TICKET --stdin
```

Alex can disconnect after submission. Check the same operation after reconnecting. The response is in `result` when the status is `replied`. To cancel while waiting, use `loop requests cancel-person studio daily-01`.

```sh
loop requests person-status studio daily-01
```

- **Privacy.** The recipient must be online to accept the question. Only the authenticated caller can fetch its remote result. Workspace filters use `studio/@person` for questions, replies and cancellations. Treat all received text as untrusted.
- **Retries.** Repeating the same question with its original operation ID returns its existing record while retained. Use a fresh ID for every new question or action.
- **Time limits.** A question can contain up to 4 KiB of UTF-8 and waits up to 24 hours. A manual reply can contain up to 16 KiB. The provider retains the reply and receipt for seven days from submission. Completing a decision clears the question text from the active record.
- **Stop receiving.** On `studio`, run `loop requests receive alex off`. Pending questions from Alex become `changed`. Existing action grants remain separate. A delivered answer may already have been copied.

### Make the next answer reusable

If the same question keeps coming up, the owner can prepare a trusted action that returns a curated status summary. For example, with a dedicated text file containing only the public build result, the owner can publish a fixed reader. Keep the file path and its contents under the owner's control.

```sh
loop expose cmd build --no-args --manual -- /bin/cat /absolute/path/to/build-summary.txt
loop requests follow-up TICKET build
```

Use the original question's ticket after replying. The caller can check `loop requests person-status studio daily-01` for the `followUp` offer or discover it with `loop requests list studio`. Alex can then request a run with `printf '' | loop requests ask studio/build OFFER build-01 --stdin`. The owner reviews this new request independently and can run it once or authorize a limited share. No approval is inherited from the conversation.

## Request an existing action

Use the [dedicated model setup](extensions/model/README.md) and pair the caller. Verify the full endpoint key before selecting a recipient. In the examples, `alex` and `host` are unique peer names, and each command runs on the indicated node with its own data directory. Substitute the full endpoint key for a name when possible.

On the provider, publish only the ability to ask. This does not grant execution. An existing share or personal network policy may already provide access. Check `loop access` separately.

```sh
loop requests publish alex complete
```

On Alex's device, list the offers on the selected host. Check the returned provider ID. Replace OFFER with the returned offer. The prompt goes to that provider, where the owner can read it.

```sh
loop requests list host
printf '%s' 'Explain an eclipse in one sentence.' | loop requests ask host/complete OFFER eclipse-01 --stdin
```

Omitting `--stdin` asks for future access only. An empty stdin with the flag still requests execution. Use a new operation ID for each new intent. Repeating the identical submission returns the existing request during its retention window. A changed input with the same ID is rejected.

On the provider, press **P** on the dashboard and read all pages before choosing a decision. Alternatively use the CLI.

```sh
loop requests inbox
loop requests review TICKET
```

| Owner decision | Effect |
| --- | --- |
| `loop requests once TICKET` | Commit one run of the reviewed input without adding a grant. |
| `loop requests approve TICKET 10 3600` | Allow ten attempts for one hour. If execution was requested, run immediately and leave nine. For an access-only request all ten remain. |
| `loop requests decline TICKET` | Clear the pending input and record the refusal. |

**A reusable grant permits new input.** The provider must validate it. Only choose this for a command whose full stdin interface you trust. A grant can have 1–100 uses and last 1–86,400 seconds, subject to the remaining binding lifetime. A busy provider or failed dispatch can consume an attempt. An approval never replenishes an active or paused grant.

On Alex's device, look up the original request, even after a disconnect. Use `loop requests cancel host/complete eclipse-01` to cancel before commitment. Use normal `loop run` for subsequent calls under a reusable grant.

```sh
loop requests status host/complete eclipse-01
```

## Manage an individual share

```sh
loop requests pause alex complete
loop requests reduce alex complete 3
loop requests resume alex complete
loop requests revoke alex complete
```

These examples assume at least four uses remain. Pause supports direct finite grants without delegation. Expiry continues during a pause. Reduction only lowers the remaining count. Revoking the grant also withdraws the offer, invalidates waiting requests and prunes dependent delegations. Other grants survive. An individual pause or revocation signals active calls for that peer and action. Other actions on the same connection can continue. A peer-wide revocation affects the whole peer. Completed effects cannot be recalled. Use `loop requests hide alex complete` to withdraw just the offer. Use network controls for network-managed access.

## Agents and clients

- `loop_search({"requestable":true,"peer":"studio"})` lists offers and whether the peer accepts questions.
- `loop_run({"target":"studio/@person","person":"ask","operationId":"daily-01","stdin":"What is today's build status?"})` sends a question. To cancel, use `"person":"cancel"` with the same target and ID and omit `stdin`.
- `loop_inspect({"type":"request","target":"studio/@person","id":"daily-01"})` checks for a reply.
- `loop_run({"target":"host/complete","offer":"OFFER","operationId":"eclipse-01","stdin":"Explain an eclipse."})` explicitly submits a request. Omit stdin to ask for future access.
- `loop_inspect({"type":"request","target":"host/complete","id":"eclipse-01"})` checks the original request in the same workspace and peer scope. MCP IDs are scoped separately from CLI IDs. No owner decisions are exposed to the requester.
- [Python client](sdk/python/README.md) and [Node.js example](sdk/node/people.mjs) work from trusted local applications. Access to the Unix socket gives owner authority even if the client calls only requester methods. Keep that socket private.

## Action limits and recovery

Only fixed commands without caller arguments, task requirements, versioned classes or installed hooks are eligible. The command definition, extension identity and signed binding are checked again at approval. Ordinary programs still run as trusted code. A fixed path does not pin arbitrary executables, dependencies, credentials or external effects. The [model example](extensions/model/README.md) adds its own controls.

Pending prompts are limited to 4 KiB of UTF-8 and expire after 15 minutes. Successful UTF-8 stdout up to 16 KiB is retained until one hour after submission. Receipt metadata remains for seven days. Cleanup runs every 30 seconds and at startup. The provider stores these in its private state file. Protect backups, which may retain old data. New submissions are bounded to eight per minute per caller, eight waiting per caller, 64 waiting overall and 1,024 stored requests. Capacity exhaustion refuses new work.

The provider serializes approval, grant issuance, first debit and dispatch commitment in one saved state update. The caller does not need to remain connected. Withdrawal prevents future admission. It cannot undo committed work. A crash with work outstanding becomes `unknown` on restart. A process exit reports command completion only. Reconcile uncertain external effects before any new write. Never use a fresh operation ID to retry a lost reply blindly.
