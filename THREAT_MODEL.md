# Loop Core Threat Model

Loop Core is a standalone pure-Rust encrypted P2P capability pipe (`iroh` QUIC). This document summarizes its trust boundaries, external dependencies, and security invariants.

## 1. Identity, Discovery & Transport

- **Device identity:** Each node generates a 32-byte raw Ed25519 secret key from the OS CSPRNG (`getrandom`) and writes it atomically (`0600` from `open(2)`, parent directory `fsync`) at `device.key` inside a `0700` owner-verified data directory (`~/.loop/pipe` by default).
- **Mutually authenticated QUIC:** `iroh 1.7` authenticates both endpoints using their Ed25519 identities (ALPN `loop-pipe/1`) with TLS 1.3 encryption end to end, whether direct UDP or relayed.
- **External relay & discovery disclosure:** By default, `iroh` (`presets::N0`) uses number0's public relays and DNS/Pkarr address discovery so peers can find each other across NATs. When `--no-relay` or a custom `--relay-url <url>` is passed, Loop switches to `presets::Minimal` so **zero** packets are sent to number0's public relays or DNS/Pkarr servers.
- **Inbound connection isolation:** Known peers and unknown handshakes use separate bounded pools (`128` known-peer connections, `24` unknown connections, and `32` concurrent handshakes with a 5s timeout) so unauthenticated connection floods cannot starve known peers. Rejected join attempts do not trigger disk writes.
- **Ticket pinning & directional trust:** `loop invite` hashes the 80-bit random invite code with SHA-256 before saving `state.json` (`0600`). On `loop join`, the client pins the host strictly to the QUIC-authenticated `EndpointId` in the ticket and records the host with **outbound-only** access (`inbound: denied`, `outbound: true`). Joining a host never grants that host inbound access to your local exposed targets unless you explicitly run `loop allow <host>`, and re-joining a previously revoked peer enables outbound only while keeping inbound `revoked`.
- **Instant revocation & process cancellation:** `loop revoke <peer>` marks the peer `revoked` inbound and `outbound: false`, clears `full_access` and `allow_targets`, persists atomically, closes all tracked inbound and outbound QUIC connections immediately (and aborts in-flight dials via revocation epochs), cancels active tunnels, and kills all in-flight command and pipe process groups started by that peer. Revoked peers with `outbound: false` are rejected at QUIC accept and cannot re-enroll.

## 2. Default-Deny Execution & Tunnels

- **Zero implicit exposure:** A freshly started daemon exposes zero commands and zero ports.
- **No implicit shell & process-group cleanup:** `loop add` (commands, `--pipe`/`--mcp`, and `--shell`) invokes OS exec directly (`tokio::process::Command::new`), never `/bin/sh -c`. On Unix, each child runs in its own process group (`setpgid`) so timeouts, revocation, and client cancellation (`Ctrl+C`) kill the entire descendant process tree (`SIGKILL` to `-pgid`).
- **Bounded commands vs. long-lived pipes:** Commands enforce `MAX_CALLER_ARGS` (64), `MAX_ARG_BYTES` (16 KiB), NUL-byte rejection, `allowed_subcommands` / `--no-args` checks, timeouts (default 60s, max 3600s), minimal environment allowlists, a 4 MiB total stdout+stderr cap, and daemon-wide concurrency limits (`128` known-peer connections, `24` unknown connections, `256` streams, `32` concurrent command/pipe processes) plus 10s request header timeouts. `--pipe`/`--mcp` targets run fixed whitelisted commands with minimal env, stderr muted, no byte cap or exec timeout, and immediate process-group termination on peer disconnect, revocation, or daemon shutdown.
- **Trusted open mode (`--shell` + `--all`):** `loop add --shell` targets are invisible and unreachable to remote peers unless the host owner explicitly runs `loop allow <peer> --all` (or uses `My Loop` full access). Passing an empty `--only` list fails closed.
- **Loopback-only TCP by default:** Both `loop add <name> <:port|host:port>` and `loop use <target> --listen` reject non-loopback addresses unless `--allow-non-loopback` is explicitly passed. Unix socket targets require absolute paths.

## 3. Control Socket & State

- **Exclusive daemon lock & private socket:** Each `data_dir` acquires an exclusive OS lockfile (`daemon.lock`, `0600`) to prevent concurrent daemon races. `loop.sock` is bound with `0600` permissions inside an owner-verified `0700` directory (refusing symlinks or directories owned by another UID even in `/tmp/loop-pipe-<uid>` fallback). `daemon.log` is created `0600`.
- **Lock-free I/O & transactional state:** State writes clone, save atomically on a blocking worker thread, and commit to memory only after disk persistence succeeds. State locks are never held across network or disk I/O.
- **Bounded framing:** All control and P2P JSON lines enforce `MAX_FRAME_BYTES` (1 MiB).

## 4. Personal Device Networks

- **Trusted personal boundary:** `loop network` is exclusively for your own trusted devices. Enrolled members receive full access to every exposed target on each device by default (`loop network share <targets>` or `loop network unshare` narrows the computers already in the network; `loop network share --all` restores full access). A computer added later starts with full access even while existing members are narrowed; applying a sharing mode again includes it. Use 1-to-1 `loop invite` / `loop join` + `loop allow --only` for other people or untrusted peers.
- **Signed rosters & ownership transfers:** The network owner signs each monotonic roster revision with its Ed25519 key under domain tag `loop/network/roster/v1`. Ownership handoffs (`loop network transfer`) are authenticated by signed transfer chains (`loop/network/transfer/v1`) that invalidate unredeemed invitations and prevent the retiring owner from leaving until the successor confirms the transfer revision.
- **Removal notices.** The owner sends the signed roster for the removal revision and retries delivery for up to 24 hours. After a later membership change the owner sends only the generation and removal revision on the authenticated channel. The recipient accepts that notice only from its known owner and only for a newer revision.
- **Voluntary leave vs. forced removal:** `loop network leave` removes network-managed membership locally and asks the owner to drop the device from the roster; it preserves separate individual grants on both sides and allows future re-enrollment with a fresh invite. By contrast, `loop network remove` revokes the device across the network upon sync, including separate individual grants.
- **Residual risks:**
  - **Single-signer equivocation:** Because rosters propagate via gossip signed by a single active owner key, a compromised or retiring owner can fork members still on older revisions.
  - **Eventual removal for offline members:** Offline or partitioned members enforce removal only upon receiving a newer signed roster (or signed `NetworkRemoved` notice).

## 5. Selected access, local MCP and staged Cloud pairing

- A connection alone grants no resources in Selected mode. An absent or empty allowlist without full access denies every target. Explicit patterns may match future additions. A separately added shell requires full peer access.
- Local `loop mcp` assumes the same trusted OS user as the daemon. An unconfigured profile dynamically sees supported resources. Profile names are selected by the launcher and are unsuitable as isolation between untrusted processes sharing the same OS user. Expired, revoked or malformed profiles deny access. MCP excludes raw shells and raw streams. A shared command, service or socket can still be powerful.
- My Loop includes computer actions even with no registered apps. The file tools accept supported documents under Desktop, Documents, Downloads and Pictures and reject hidden paths and symbolic links. Installed apps and Shortcuts run with their own permissions and can affect files or accounts beyond these folders. Trust those workflows before granting an agent unrestricted access.
- Computer actions are separate from peer shares and registered apps. Cloud checks owner authority for discovery and execution. The device requires the signed owner-computer claim, an allowed action and a current My Loop profile for `hosted`. A selected app grant cannot authorize these actions.
- Offline discovery retains previously visible metadata. It never authorizes execution. Access is checked again by the hosting daemon. A host cannot retract data a recipient has already seen.
- On staging, owner-approved device OAuth gives the paired computer a private relay credential. The account token alone cannot sign a roster. Cloud coordinates single-use, short-lived invitations bound to a device key. The existing owner signs the roster. A compromised Cloud service can influence who the owner is asked to enroll, so use an isolated test account and test resources.
- Hosted MCP trusts Cloud with the paired computer's catalog, calls and results. The signed relay envelope identifies the device, caller class, profile and tool. HTTPS protects arguments in transit. The daemon claims the call once before execution and uses the local `hosted` profile. It does not relay other peers' resources. This is distinct from direct iroh transport.
- Removing a Cloud device blocks future relay requests. Signing out removes the local session. Neither replaces `loop network remove` for a signed peer. Restrictions on `hosted` affect all authorized hosted clients of that computer.

## 6. Out of Scope

- Compromise of the host OS user account that owns `device.key` or `loop.sock`.
- Side effects performed by a binary that the host owner explicitly added (or granted via `loop add --shell` + `allow --all`).
- Hosted multi-tenant accounts, Vault storage, or web dashboard controls (those live in Loop Cloud).
