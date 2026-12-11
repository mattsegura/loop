# Loop Core Threat Model

Loop Core is a standalone pure-Rust encrypted P2P capability pipe (`iroh` QUIC). This document summarizes its trust boundaries, external dependencies, and security invariants.

## 1. Identity, Discovery & Transport

- **Device identity:** Each node generates a 32-byte raw Ed25519 secret key from the OS CSPRNG (`getrandom`) and writes it atomically (`0600` from `open(2)`, parent directory `fsync`) at `device.key` inside a `0700` owner-verified data directory (`~/.loop/pipe` by default).
- **Mutually authenticated QUIC:** `iroh 1.7` authenticates both endpoints using their Ed25519 identities (ALPN `loop-pipe/1`) with TLS 1.3 encryption end to end, whether direct UDP or relayed.
- **External relay & discovery disclosure:** By default, `iroh` (`presets::N0`) uses number0's public relays and DNS/Pkarr address discovery so peers can find each other across NATs. When `--no-relay` or a custom `--relay-url <url>` is passed, Loop switches to `presets::Minimal` so **zero** packets are sent to number0's public relays or DNS/Pkarr servers.
- **Ticket pinning & directional trust:** `loop invite` hashes the 80-bit random invite code with SHA-256 before saving `state.json` (`0600`). On `loop join`, the client pins the host strictly to the QUIC-authenticated `EndpointId` in the ticket and records the host with **outbound-only** access (`inbound: denied`, `outbound: true`). Joining a host never grants that host inbound access to your local exposed targets unless you explicitly run `loop allow <host>`, and re-joining a previously revoked peer enables outbound only while keeping inbound `revoked`.
- **Instant revocation & process cancellation:** `loop revoke <peer>` marks the peer `revoked` inbound and `outbound: false`, clears `full_access` and `allow_targets`, persists atomically, closes all tracked inbound and outbound QUIC connections immediately (and aborts in-flight dials via revocation epochs), cancels active tunnels, and kills all in-flight command and hook process groups started by that peer. Revoked peers with `outbound: false` are rejected at QUIC accept and cannot re-enroll.

## 2. Default-Deny Execution & Tunnels

- **Zero implicit exposure:** A freshly started daemon exposes zero commands and zero ports.
- **No implicit shell & process-group cleanup:** `loop expose cmd`, `loop expose pipe`, and `loop expose shell` invoke OS exec directly (`tokio::process::Command::new`), never `/bin/sh -c`. On Unix, each child runs in its own process group (`setpgid`) so timeouts, revocation, and client cancellation (`Ctrl+C`) kill the entire descendant process tree (`SIGKILL` to `-pgid`).
- **Bounded commands vs. long-lived pipes:** Commands enforce `MAX_CALLER_ARGS` (64), `MAX_ARG_BYTES` (16 KiB), NUL-byte rejection, `allowed_subcommands` / `--no-args` checks, timeouts (default 60s, max 3600s), minimal environment allowlists, a 4 MiB total stdout+stderr cap, and daemon-wide connection/stream/process concurrency limits (`128` inbound connections, `256` streams, `32` concurrent command/pipe processes) plus 10s request header timeouts. `pipe` targets run fixed whitelisted commands with minimal env + `before_call` hook env, stderr muted, no byte cap or exec timeout, and immediate process-group termination on peer disconnect, revocation, or daemon shutdown.
- **Trusted open mode (`shell` + `--all`):** `loop expose shell` targets are invisible and unreachable to remote peers unless the host owner explicitly runs `loop allow <peer> --all`. Passing an empty `--only` list fails closed.
- **Loopback-only TCP by default:** Both `loop expose tcp` and `loop tunnel --listen` reject non-loopback addresses unless `--allow-non-loopback` is explicitly passed. `loop expose unix` requires absolute paths.
- **Cooperative folder scopes (`.loop.json`):** Local `map`, `run`, and `tunnel` walk up from `cwd` to load `.loop.json` `allow` / `deny` globs (`deny` always wins across all peer aliases; world-writable `.loop.json` files are rejected). `.loop.json` is a **cooperative local workspace filter**, not a sandbox against a local process with shell access; host-side whitelists (`loop expose` / `loop allow --only`) are the enforcement boundary. Do not blindly trust `defaultPeer` in untrusted repositories.

## 3. Control Socket, State & Process Hooks

- **Exclusive daemon lock & private socket:** Each `data_dir` acquires an exclusive OS lockfile (`daemon.lock`, `0600`) to prevent concurrent daemon races. `loop.sock` is bound with `0600` permissions inside an owner-verified `0700` directory (refusing symlinks or directories owned by another UID even in `/tmp/loop-pipe-<uid>` fallback). `daemon.log` is created `0600`.
- **Lock-free I/O & transactional state:** State writes clone, save atomically on a blocking worker thread, and commit to memory only after disk persistence succeeds. State locks are never held across network or disk I/O.
- **Bounded framing:** All control and P2P JSON lines enforce `MAX_FRAME_BYTES` (1 MiB); buffered `after_call` outputs are chunked into 64 KiB frames.
- **Fail-closed hooks (commands, pipes, and tunnels):** `before_call` runs for command executions, `pipe` streams (including safe env injection), and TCP/Unix tunnels; `after_call` runs for command outputs. Hook stdin, stdout (capped at 12 MiB while reading), and stderr run concurrently inside the hook timeout (default 15s, max 120s) in an isolated process group, and cancel immediately if the peer is revoked or disconnects. Any non-zero exit, timeout, invalid or empty JSON (no-op `after_call` hooks must emit `{}`), or attempt to inject forbidden environment variables (`LD_*`, `DYLD_*`, `BASH_FUNC_*`, `PATH`, `HOME`, `TMPDIR`, shell/runtime injection, git exec, or proxy overrides) fails closed without leaking unredacted output. Hooks themselves are host-owner-installed executables and run as the daemon's OS user.

## 4. Out of Scope

- Compromise of the host OS user account that owns `device.key` or `loop.sock`.
- Side effects performed by a binary that the host owner explicitly whitelisted (or granted via `expose shell` + `allow --all`).
- Hosted multi-tenant accounts, Vault storage, or web dashboard controls (those live in Loop Cloud).
