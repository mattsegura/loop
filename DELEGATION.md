# Delegating a capability

Use matching builds of Loop Core v4.1.0 or later for the controller, providers and agent. A controller is the machine running the Loop daemon where you submit work. A provider runs the requested command. They can be the same device.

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

On the provider, use `loop access` or `loop --json access` for the inbound decision, grant source, matching patterns and effective target names for each device. Hooks can still reject a specific request. Use `loop peers` to review existing grants before replacing a list.

- `loop allow assistant --only status` replaces that device’s individual allowlist.
- `loop network share status` replaces the list for network-managed devices, including future members.
- `loop network unshare` leaves independent grants active. The response identifies devices with separate grants.
- `loop revoke assistant` disconnects and blocks a peer locally.

On the caller run `loop doctor living-room/status`. Pending means the provider answered and is waiting for its owner to approve this device. Unreachable means discovery received no usable reply. Sleep, connectivity and a stopped daemon can all cause that state. Discovery checks visibility without launching programs. Use `loop --json map tv.state` to inspect matching providers and their public descriptions.

## Run once and inspect the outcome

```sh
loop run --operation-id read-001 living-room/status
loop receipt read-001
```

Use a fresh ID for a new intention and keep the same ID for the same request. The controller records the request digest in the private local `operations.json` ledger (separate from `state.json`) before dispatch. A duplicate or conflicting ID is refused for seven days. The ledger has no fixed receipt count. New calls require enough local storage to record the receipt before dispatch. The guarantee is local to this controller and data directory. Different IDs or independent controllers can still cause duplicate work. The regular streaming CLI without `--operation-id` remains untracked. Tracked CLI calls capture output and do not forward stdin.

MCP command and nested tool calls without an explicit `operationId` are untracked; supply `operationId` on writes to track and deduplicate them and recover status after a dropped reply. Inspect a receipt in the same workspace with `loop_inspect({"type":"receipt","id":"read-001"})`. After a dropped tool reply, Loop can reconnect to list tools but does not automatically replay a tool call. Pre-execution rejections (invalid arguments, denied hooks, missing targets, or explicit remote MCP JSON-RPC errors) record as `failed` rather than `unknown`. An interrupted dispatch becomes `unknown` on controller restart. Check the actual provider before considering a new write. Receipts for immediate calls keep only the status and request metadata.

## Queue on an always-on controller

Pair the devices on a computer that stays online. Submit there, directly or through an MCP client connected to that controller. For example, a client that supports stdio can launch `ssh my-controller loop mcp --no-auto-start` over an existing authorized SSH connection. Start Loop on the controller first.

```sh
loop submit --operation-id read-002 living-room/status
loop submit --operation-id read-003 --providers living-room,backup tv.state
loop jobs
loop job read-003
loop cancel read-002
```

The last command only succeeds while a job is waiting. To queue through MCP, call `loop_run` with `{"target":"tv.state","providers":["living-room","backup"],"operationId":"read-004","queue":true}`. Only list providers authorized to receive the arguments. For sensitive tasks pin a single `provider/target`.

The controller pins provider identities at submission, checks live workspace scope and discovery before dispatch, and selects the first listed provider with one matching visible command. Ambiguous or unavailable providers are skipped. No automatic failover occurs after dispatch. Queueing supports commands with an argument array, excluding shell, live stdin, streams and nested MCP calls. An offline controller pauses its jobs. Restarting that same controller resumes waiting jobs. No private keys or live work are moved to another device.

The private controller state retains waiting arguments and bounded result previews for up to 24 hours from submission. Each output stream is limited to 8 KiB in the preview. Avoid passing secrets as arguments. There is no fixed count of queued jobs, saved results or providers. Each queued request must fit in 16 KiB including its provider list. The controller dispatches up to four jobs at a time. Expiry is applied on startup and during queue maintenance.

`loop jobs` returns up to 100 records per page. If the response includes `nextAfter`, run `loop jobs --after <nextAfter>` with that value. Agents can pass the same value as `after` to `loop/job.list` in the current workspace. If the record has expired, start again from the first page.

## Change the device network

- Run `loop network status` to see the revision and devices that have not confirmed it. An offline member may retain older permissions until it synchronizes.
- On the owner, `loop network remove <device>` immediately revokes the device across the network, including separate individual grants. Other members enforce the signed update upon receipt. The owner also attempts to notify the removed device for up to 24 hours. If it misses the notice, use `loop network leave` on that device.
- `loop network leave` removes network-managed membership and asks the owner to drop the device from the roster. Unlike `loop network remove`, it preserves separate individual grants on both sides and allows future re-enrollment with a fresh invite. Check `ownerConfirmed` in JSON; if the owner was unreachable, check its membership list and remove the old entry there.
- Before retiring an owner, run `loop network transfer <member>` on it. The old owner signs the handoff, invalidates unredeemed invitations, and cannot leave the network until the successor confirms the transfer revision. Keep it running until the new owner has confirmed the revision, and check ownership on the successor before shutting down the previous owner.
- If the owner is lost, `loop network recover` creates a **new, empty network** on a surviving member and revokes the former owner locally. It cannot recover the missing signing key or change the old roster. Have remaining members leave the old network, enroll with fresh invites, and review grants again. Independently granted permissions require separate review.
