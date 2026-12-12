# Delegating a capability

Use matching builds from this checkout for the controller, providers and agent. The published v4.1.0 build predates the bounded grant and delegation commands below. A controller is the machine running the Loop daemon where you submit work. A provider runs the requested command. They can be the same device.

## Add and test an action

Start with an existing executable, a driver or an MCP service that can perform the action. On the provider, run `loop add --discover tv.state` to find an existing target. Give it an executable name such as `echo` to also check the local PATH.

For a first run, save this simulated read as `tv.json` on a Mac or Linux machine named `living-room`.

```json
{
  "name": "status",
  "description": "Read the simulated television state",
  "program": "/bin/echo",
  "fixedArgs": ["muted"],
  "capability": {
    "id": "tv.state",
    "inputs": {"type": "array", "maxItems": 0},
    "outputs": {"type": "string"},
    "effect": "readOnly",
    "safeToRetry": true
  }
}
```

```sh
loop up --name living-room
loop add --check tv.json
loop add tv.json
loop access
loop verify local/status
```

The last command prints `muted`. For a real television, replace the simulator with a working local interface. Loop cannot supply a missing device driver. The check validates the file and executable and shows which existing grants would match. It never runs the action. Adding a target refuses to overwrite an existing one. Broad individual grants can immediately cover a new target. Review `visibleTo` before installing.

For a fixed command without metadata, use `loop add status --desc "Read simulated state" -- /bin/echo muted`. Caller arguments are disabled by default. A manifest can list `allowedSubcommands` to allow an approved first argument. Your program is responsible for validating the remaining inputs.

To attach just the public `capability` object to an existing command, pipe or port, save that object alone and run `loop describe <target> capability.json`. The effect can be `unknown`, `readOnly`, `reversible` or `irreversible`. Input and output descriptions and retry hints are advisory. Never put credentials in metadata. Replacing or removing the target clears the metadata.

An action can specify `"verification": "status"` to name its local readback command. After checking the provider and its description, run `loop verify living-room/mute` to read `living-room/status`. The readback must be a visible, fixed command marked `readOnly`. When the verification field is omitted, the target itself must meet those conditions. Inspect the returned value to confirm the desired state. An exit code alone cannot establish that a physical action took effect.

## Review access and readiness

On the provider, use `loop access` or `loop --json access` for the inbound decision, grant source, limits and effective target names for each device. Hooks can still reject a specific request. Use `loop peers` to review existing grants before replacing a list.

- `loop allow assistant --only status` replaces that device’s individual grants. Add `--keep` to preserve unrelated entries.
- `loop allow assistant --only report --keep --max-uses 2 --ttl-secs 600 --approval-required` adds two supervised calls for ten minutes. The corresponding `loop/device.allow` inputs are `keep`, `maxUses`, `ttlSecs` and `approvalRequired`. Each approved tunnel covers its full session. Delegation defaults to off. The provider can enable it with `--delegatable` or the `delegatable` input to `loop/device.allow`.
- New personal networks share `personal` tools with your trusted devices automatically. Open commands, pipes, tunnels, shells, bound resources and versioned actions start as `manual` (change with `loop target mode <name> personal|manual`). `loop network share status` switches this provider to manual sharing for current managed devices. Future members start with no targets on this provider.
- `loop network unshare` leaves independent grants active. The response identifies devices with separate grants.
- `loop revoke assistant` disconnects and blocks a peer locally.

On the caller run `loop doctor living-room/status`. Pending means the provider answered and is waiting for its owner to approve this device. Unreachable means discovery received no usable reply. Sleep, connectivity and a stopped daemon can all cause that state. Discovery checks visibility without launching programs. Use `loop --json map tv.state` to inspect matching providers and their public descriptions.

## Transfer a limited number of calls

The owner of `living-room` can run `loop allow assistant --only status --keep --max-uses 3 --delegatable`. On the assistant machine, run `loop allow reviewer --from living-room/status --max-uses 1`. The reviewer must already be paired with the provider. Use the reviewer’s verified full endpoint ID if it has no name on the assistant machine.

- The provider authenticates the sender, subtracts one use and issues one use to the reviewer in a single state update. An unlimited grant stays unlimited. Every transfer requires a positive use count.
- Omit `--ttl-secs` to inherit expiry, or specify a shorter lifetime. Approval requirements carry over. A transfer cannot authorize further delegation or shell access.
- A transfer can renew a spent or expired transfer from the same sender. It cannot overwrite live access, a grant from another sender or an owner grant. Replacing the original grant or revoking its holder disconnects recipients. Spent and expired transfers do not refund uses.
- Run `loop access` on the provider to check remaining uses and the parent endpoint. If the transfer reply is lost, check access before retrying.

The MCP operation uses the same provider check and the local owner's existing approval inbox. In `loop_run`, request the transfer with the following arguments.

```json
{"target":"loop/permission.delegate","arguments":{"from":"living-room/status","recipient":"reviewer","maxUses":1}}
```

Review the provider and recipient endpoint IDs before approving. Resume once in the same MCP session. A later change to folder scope can still block the transfer. Network share changes preserve transfers for other capabilities. An explicit owner share of the same capability takes precedence.

## Run once and inspect the outcome

```sh
loop run --operation-id read-001 living-room/status
loop receipt read-001
```

Use a fresh ID for a new intention and keep the same ID for the same request. The controller records the request digest in the private local `operations.d/` ledger (separate from `state.json`) before dispatch. A duplicate or conflicting ID is refused for seven days. The ledger has no fixed receipt count. New calls require enough local storage to record the receipt before dispatch. The guarantee is local to this controller and data directory. Different IDs or independent controllers can still cause duplicate work. The regular streaming CLI without `--operation-id` remains untracked.

Tracked CLI calls capture output and send empty input by default. Add `--stdin` before the target to read up to 1 MiB through EOF before reserving the call. The request digest covers those bytes. Neither receipt stores the input. The provider program and its hooks may still handle or log it.

```sh
printf '%s' 'Explain a solar eclipse.' | loop --json run --operation-id prompt-001 --stdin model.generate
loop receipt prompt-001 --provider
```

MCP generates an operation ID if omitted. Supply your own stable `operationId` before a write so you still know which receipt to inspect after a lost reply. Inspect a receipt in the same workspace with `loop_inspect({"type":"receipt","id":"read-001"})`. After a dropped tool reply, Loop can reconnect to list tools but does not automatically replay a tool call. Pre-execution rejections (invalid arguments, denied hooks, missing targets, or explicit remote MCP JSON-RPC errors) record as `failed` rather than `unknown`. An interrupted dispatch becomes `unknown` on controller restart. Check the actual provider before considering a new write. Receipts for immediate calls keep only the status and request metadata.

## Stop one running action

A direct tracked call to an action covered by a signed Bind has a separate provider receipt. With an active `studio/compute.job` call and operation ID `job-042`, use a second terminal on the same caller.

```sh
loop receipt job-042 --provider
loop cancel job-042
loop receipt job-042 --provider
```

MCP can query the same result using `loop_inspect({"type":"receipt","id":"job-042","provider":true})` from the original MCP scope. A caller cannot cancel another identity's operation by guessing its ID. The provider records process status without storing inputs or output. A stop request does not undo external work or refund a use. An interrupted command can return exit 130 and an unknown outcome. Check external state before retrying. The [remote compute check](examples/proofs/README.md) verifies worker exit separately.

## Queue on an always-on controller

Pair the devices on a computer that stays online. Submit there, directly or through an MCP client connected to that controller. For example, a client that supports stdio can launch `ssh my-controller loop mcp --no-auto-start` over an existing authorized SSH connection. Start Loop on the controller first.

For a bound action, use `loop submit --operation-id read-001a sensor.read` or `loop_run` with `{"target":"sensor.read","queue":true,"operationId":"read-001a"}`. The job waits for visibility at the assigned provider. If the binding expires, is withdrawn or changes, it fails without switching providers. For other commands use a qualified target or list the providers you trust with the arguments.

```sh
loop submit --operation-id read-002 living-room/status
loop submit --operation-id read-003 --providers living-room,backup tv.state
loop jobs
loop job read-003
loop cancel read-002
```

The last command cancels a queued job while it is waiting. For a tracked direct call to a bound action, it can also request a stop at the original provider. To queue through MCP, call `loop_run` with `{"target":"tv.state","providers":["living-room","backup"],"operationId":"read-004","queue":true}`. Only list providers authorized to receive the arguments. For sensitive tasks pin a single `provider/target`.

The controller pins provider identities at submission, checks live workspace scope and discovery before dispatch, and selects the first listed provider with one matching visible command. Ambiguous or unavailable providers are skipped. No automatic failover occurs after dispatch. Queueing supports commands with an argument array, excluding shell, live stdin, streams and nested MCP calls. An offline controller pauses its jobs. Restarting that same controller resumes waiting jobs. No private keys or live work are moved to another device.

The private controller state retains waiting arguments and bounded result previews for up to 24 hours from submission. Each output stream is limited to 8 KiB in the preview. Avoid passing secrets as arguments. There is no fixed count of queued jobs, saved results or providers. Each queued request must fit in 16 KiB including its provider list. The controller dispatches up to four jobs at a time. Expiry is applied on startup and during queue maintenance.

`loop jobs` returns up to 100 records per page. If the response includes `nextAfter`, run `loop jobs --after <nextAfter>` with that value. Agents can pass the same value as `after` to `loop/job.list` in the current workspace. If the record has expired, start again from the first page.

## Change the device network

- Run `loop network status` to see the revision and devices that have not confirmed it. An offline member may retain older permissions until it synchronizes.
- On the owner, `loop network remove <device>` immediately revokes the device across the network, including separate individual grants. Other members enforce the signed update upon receipt. The owner also attempts to notify the removed device for up to 24 hours. If it misses the notice, use `loop network leave` on that device.
- `loop network leave` removes network-managed membership and asks the owner to drop the device from the roster. Unlike `loop network remove`, it preserves separate individual grants on both sides and allows future re-enrollment with a fresh invite. Check `ownerConfirmed` in JSON; if the owner was unreachable, check its membership list and remove the old entry there.
- Before retiring an owner, run `loop network transfer <member>` on it. The old owner signs the handoff, invalidates unredeemed invitations, and cannot leave the network until the successor confirms the transfer revision. Keep it running until the new owner has confirmed the revision, and check ownership on the successor before shutting down the previous owner.
- If the owner is lost, `loop network recover` creates a **new, empty network** on a surviving member and revokes the former owner locally. It cannot recover the missing signing key or change the old roster. Have remaining members leave the old network, enroll with fresh invites, and review grants again. Independently granted permissions require separate review.
