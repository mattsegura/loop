# Loop Core threat model

The authorization boundary for an incoming request is the receiving daemon. Encryption identifies the remote device and protects traffic in transit. It does not tell you which person or process is using a device, or make an exposed program safe.

## Device identity and pairing

Core uses a local Ed25519 device key for iroh QUIC (`loop-pipe/1`). An invite contains the host endpoint ID, connection information and a bearer code. Share the entire ticket privately. The host stores a hash of the code and checks expiry and remaining uses. Defaults are 24 hours, one use, and a pending peer that needs host approval. An auto-allow invite skips that approval.

Joining pins the host to the ticket's endpoint ID. **Trust is directional:** on v4.0.0 the joining machine immediately records the host as allowed for all its exposed non-shell targets, even while the joining peer is pending on the host. A fresh daemon exposes nothing, but existing targets and grants persist across restarts. Check `loop peers --json` and `loop expose list` on both machines. Verify endpoint IDs separately; labels are not proof of identity.

## Host grants and target behavior

For remote `map`, `run` and `tunnel` requests, the host looks up the authenticated peer, checks its status, and applies its target-name grant to the host's exposures. Use `--only` with an explicit target name. Wildcards can include targets added later. In v4.0.0 a bare `allow` changes the peer's status but retains its target settings; for a new peer with no target restriction this permits every exposed non-shell target. It does not narrow a previous full grant.

- **Commands:** Core launches the configured executable directly with fixed arguments followed by permitted caller arguments. `--no-args` blocks caller arguments, not stdin. `--allow-subcmds` checks only the first caller argument; the program interprets the rest. Choose a fixed absolute executable with a narrow behavior. Working directory, timeouts, environment filtering and output limits are not filesystem, network or process isolation.
- **Open execution:** An exposed `shell` target lets a remote peer with a full grant (`--all`) select the program and arguments. It need not start a shell interpreter to have the authority of the daemon's OS user. An exposed interpreter, powerful command, or privileged service can confer comparable authority even without a `shell` target.
- **Tunnels:** The host connects to the configured TCP address or absolute Unix socket path. TCP exposure defaults to loopback destinations; non-loopback exposure requires explicit opt-in. Once connected, the peer can speak the service's protocol. Keep service authentication in place. Bind the caller's listener to a loopback address: anyone who can reach that listener may use the forward. A loopback destination or listener is not a per-user access check.
- **Revocation:** `loop revoke <peer>` marks that device revoked and closes tracked peer connections. It does not undo completed requests, reverse external side effects, recall disclosed data, or guarantee termination of every process already started. Unexpose a target to remove it from future calls.

## Folder filters belong to the caller

`map`, `run` and `tunnel` use the nearest `.loop.json` found by walking up from the caller's working directory. The caller can edit the file, change directories, or skip it with `--no-scope`. A folder filter is not transmitted as host policy. It is a project convenience, not a sandbox for an agent or a way to grant access the host denied.

## Local owner and command hooks

The local Unix control socket is an owner interface. The default data directory is `~/.loop/pipe` (`LOOP_DIR` or `--dir` can override it). Use a private directory and protect `device.key`, `state.json`, the control socket and backups. Code running as the same OS user can operate the daemon or read its files. Use separate OS users or stronger isolation for mutually untrusted local workloads.

Enabled matching hooks run on the machine executing the command, as the daemon's OS user. Core sends JSON to the hook's stdin and reads its stdout. A `before_call` hook can deny, rewrite caller arguments or add environment variables. Core validates caller arguments before and after rewrites. An `after_call` hook receives buffered output and may replace stdout, stderr or exit code. Without a matching after-hook, output streams to the caller.

**Version difference:** In v4.0.0, empty stdout from an otherwise successful after-hook passes command output through unchanged. A nonzero hook exit can return hook stderr to the caller. In the 4.0.1 source, an after-hook must return valid JSON: `{}` explicitly leaves fields unchanged, while an empty or invalid reply fails without returning the buffered command output. Hook stderr is discarded. A successful hook that returns sensitive text or omits a field it meant to redact can still disclose it.

A failing before-hook blocks execution. A failing after-hook reports an error *after* the program has run. Neither undoes side effects. Hooks can see sensitive inputs or outputs, and their error messages may reach the caller. Keep diagnostics free of secrets. Command hooks do not inspect tunnel traffic. Use reviewed, owner-controlled executables and protect their files and dependencies.

## Separate systems

Core has no hosted accounts, credential vault, OAuth gateway or per-secret approval service. An application or owner-installed hook can use credentials; the security of that storage, injection and redaction belongs to that integration. Cloud controls do not automatically apply to Core traffic.
