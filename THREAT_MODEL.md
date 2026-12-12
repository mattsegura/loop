# Loop Core Threat Model

Loop Core is a standalone pure-Rust encrypted P2P capability pipe (`iroh` QUIC). This document summarizes its trust boundaries, external dependencies, and security invariants.

## 1. Identity, Discovery & Transport

- **Device identity:** Each node generates a 32-byte raw Ed25519 secret key from the OS CSPRNG (`getrandom`) and writes it atomically (`0600` from `open(2)`, parent directory `fsync`) at `device.key` inside a `0700` owner-verified data directory (`~/.loop/pipe` by default).
- **Mutually authenticated QUIC:** `iroh 1.7` authenticates both endpoints using their Ed25519 identities (ALPN `loop-pipe/1`) with TLS 1.3 encryption end to end, whether direct UDP or relayed.
- **External relay & discovery disclosure:** By default, `iroh` (`presets::N0`) uses number0's public relays and DNS/Pkarr address discovery so peers can find each other across NATs. When `--no-relay` or a custom `--relay-url <url>` is passed, Loop switches to `presets::Minimal` so **zero** packets are sent to number0's public relays or DNS/Pkarr servers.
- **Inbound connection isolation:** Known peers and unknown handshakes use separate bounded pools (`128` known-peer connections, `24` unknown connections, and `32` concurrent handshakes with a 5s timeout) so unauthenticated connection floods cannot starve known peers. Rejected join attempts do not trigger disk writes.
- **Ticket pinning & directional trust:** `loop invite` hashes the 80-bit random invite code with SHA-256 before saving `state.json` (`0600`). On `loop join`, the client pins the host strictly to the QUIC-authenticated `EndpointId` in the ticket and records the host with **outbound-only** access (`inbound: denied`, `outbound: true`). Joining a host never grants that host inbound access to your local exposed targets unless you explicitly run `loop allow <host>`, and re-joining a previously revoked peer enables outbound only while keeping inbound `revoked`.
- **Instant revocation & process cancellation:** `loop revoke <peer>` marks the peer `revoked` inbound and `outbound: false`, clears `full_access` and `allow_targets`, persists atomically, closes all tracked inbound and outbound QUIC connections immediately (and aborts in-flight dials via revocation epochs), cancels active tunnels, and kills all in-flight command and hook process groups started by that peer. Revoked peers with `outbound: false` are rejected at QUIC accept and cannot re-enroll.

## 2. Default-Deny Execution & Tunnels

- **Zero implicit exposure:** A freshly started daemon exposes zero commands and zero ports.
- **No implicit shell & process-group cleanup:** `loop expose cmd`, `loop expose pipe`, and `loop expose shell` invoke OS exec directly (`tokio::process::Command::new`), never `/bin/sh -c`. On Unix, each child runs in its own process group (`setpgid`) so timeouts, revocation, and client cancellation (`Ctrl+C`) kill the entire descendant process tree (`SIGKILL` to `-pgid`).
- **Bounded commands vs. long-lived pipes:** Commands enforce `MAX_CALLER_ARGS` (64), `MAX_ARG_BYTES` (16 KiB), NUL-byte rejection, `allowed_subcommands` / `--no-args` checks, timeouts (default 60s, max 3600s), minimal environment allowlists, a 4 MiB total stdout+stderr cap, and daemon-wide concurrency limits (`128` known-peer connections, `24` unknown connections, `256` streams, `32` concurrent command/pipe processes) plus 10s request header timeouts. `pipe` targets run fixed whitelisted commands with minimal env + `before_call` hook env, stderr muted, no byte cap or exec timeout, and immediate process-group termination on peer disconnect, revocation, or daemon shutdown.
- **Trusted open mode (`shell` + `--all`):** `loop expose shell` targets are invisible and unreachable to remote peers unless the host owner explicitly runs `loop allow <peer> --all`. Passing an empty `--only` list fails closed.
- **Loopback-only TCP by default:** Both `loop expose tcp` and `loop tunnel --listen` reject non-loopback addresses unless `--allow-non-loopback` is explicitly passed. `loop expose unix` requires absolute paths.
- **Cooperative folder scopes (`.loop.json`):** Local `map`, `run`, and `tunnel` walk up from `cwd` to load `.loop.json` `allow` / `deny` globs (`deny` always wins across all peer aliases; world-writable `.loop.json` files are rejected). `.loop.json` is a **cooperative local workspace filter**, not a sandbox against a local process with shell access; host-side whitelists (`loop expose` / `loop allow --only`) are the enforcement boundary. Do not blindly trust `defaultPeer` in untrusted repositories.

## 3. Control Socket, State & Process Hooks

- **Exclusive daemon lock & private socket:** Each `data_dir` acquires an exclusive OS lockfile (`daemon.lock`, `0600`) to prevent concurrent daemon races. `loop.sock` is bound with `0600` permissions inside an owner-verified `0700` directory (refusing symlinks or directories owned by another UID even in `/tmp/loop-pipe-<uid>` fallback). `daemon.log` is created `0600`.
- **Lock-free I/O & transactional state:** State writes clone, save atomically on a blocking worker thread, and commit to memory only after disk persistence succeeds. State locks are never held across network or disk I/O.
- **Bounded framing:** All control and P2P JSON lines enforce `MAX_FRAME_BYTES` (1 MiB); buffered `after_call` outputs are chunked into 64 KiB frames.
- **Fail-closed hooks & coverage boundary:** Hooks are host-owner-installed executables that run as the daemon's OS user. Hook stdin, stdout (capped at 12 MiB while reading), and stderr run concurrently inside the hook timeout (default 15s, max 120s) in an isolated process group, and cancel immediately if the peer is revoked or disconnects. Any non-zero exit, timeout, invalid or empty JSON (no-op `after_call` hooks must emit `{}`), or attempt to inject forbidden environment variables (`LD_*`, `DYLD_*`, `BASH_FUNC_*`, `PATH`, `HOME`, `TMPDIR`, shell/runtime injection, git exec, or proxy overrides) fails closed without leaking unredacted output.
  - **`before_call` boundary:** Runs once per `cmd`/`shell` invocation, once per `pipe` session open (including safe env injection), and once per `tcp`/`unix` connection open. It cannot inspect individual nested MCP tool calls sent inside an already-open raw `pipe` or HTTP stream.
  - **`after_call` boundary:** Runs only on `cmd` and `shell` outputs, **not** on raw `pipe`, `tcp`, or `unix` streams (including nested MCP tool responses).

## 4. Personal Device Networks

- **Signed rosters & ownership transfers:** The network owner signs each monotonic roster revision with its Ed25519 key under domain tag `loop/network/roster/v1`. Ownership handoffs (`loop network transfer`) are authenticated by signed transfer chains (`loop/network/transfer/v1`) that invalidate unredeemed invitations and prevent the retiring owner from leaving until the successor confirms the transfer revision.
- **Removal notices.** The owner sends the signed roster for the removal revision and retries delivery for up to 24 hours. After a later membership change the owner sends only the generation and removal revision on the authenticated channel. The recipient accepts that notice only from its known owner and only for a newer revision.
- **Voluntary leave vs. forced removal:** `loop network leave` removes network-managed membership locally and asks the owner to drop the device from the roster; it preserves separate individual grants on both sides and allows future re-enrollment with a fresh invite. By contrast, `loop network remove` revokes the device across the network upon sync, including separate individual grants.
- **Residual risks:**
  - **Single-signer equivocation:** Because rosters propagate via gossip signed by a single active owner key, a compromised or retiring owner can fork members still on older revisions.
  - **Eventual removal for offline members:** Offline or partitioned members enforce removal only upon receiving a newer signed roster (or signed `NetworkRemoved` notice).

## 5. Built-in MCP Server & Local Management Approval Inbox

- **Trust boundary:** The built-in `loop mcp` server is designed for sandboxed MCP agents without OS shell or direct `loop.sock` access. Any local process with direct access to `loop.sock` or an exposed `shell` (or arbitrary command runner) is equivalent to the host OS owner.
- **Owner-approved mutations:** Mutating `loop/*` operations are queued in an in-memory approval inbox and require explicit local owner confirmation via the terminal dashboard (`P`) or `loop approvals`. Sessions restricted with `--peer` disable local administration entirely.
- **Inbox invariants:**
  - **Bounded lifetime:** Pending approvals expire after a 5-minute TTL and are cleared on daemon restart.
  - **Session binding & single-use redemption:** Each MCP session uses a 256-bit random session ID; only the originating session can inspect or resume an approval, and resumption consumes the entry under lock before dispatch so replays or concurrent races cannot execute an approved action twice.
  - **Live policy & revocation checks:** `.loop.json` folder scopes are re-checked live at both request and resume time, and peer revocation invalidates pending or approved operations targeting that peer.
  - **Memory isolation & terminal safety:** Pending entries enforce a per-session byte cap inside the 1 MiB total inbox limit so one session cannot starve others. Owner previews escape control characters, invisible text, and bidirectional overrides before rendering in the CLI or dashboard.

## 6. Operation Receipt Ledger & Queued Job Controller

- **Isolated local ledger:** Operation receipts and queued jobs are persisted in `0600` `operations.json` inside `data_dir`, separate from security policy (`state.json`).
- **Explicit tracking only:** Only explicitly tracked calls (`--operation-id` on CLI or `operationId` on MCP) and queued jobs (`loop submit` / `queue: true`) are stored. Untracked streaming CLI and untracked MCP calls are not written to the ledger.
- **Retention & secret hygiene:** Immediate call receipts keep only status and request metadata/digests for up to 7 days. Queued job arguments (up to 16 KiB per request) and 8 KiB per-stream output previews are retained for up to 24 hours from submission; avoid passing secrets in queued arguments.
- **Controller-local idempotency:** Duplicate and conflicting `operationId` enforcement is strictly local to this controller and `data_dir`; independent controllers or distinct IDs do not coordinate deduplication.
- **Advisory verification metadata:** `loop verify` checks that the readback target (or target itself) is a visible fixed command marked `readOnly`, which relies on advisory metadata from a trusted provider rather than runtime side-effect sandboxing.

## 7. Out of Scope

- Compromise of the host OS user account that owns `device.key` or `loop.sock`.
- Side effects performed by a binary that the host owner explicitly whitelisted (or granted via `expose shell` + `allow --all`).
- Hosted multi-tenant accounts, Vault storage, or web dashboard controls (those live in Loop Cloud).
