# Loop Core Threat Model

Loop Core is a standalone pure-Rust encrypted P2P agent pipe (`iroh` QUIC). This document summarizes its trust boundaries and security invariants.

## 1. Identity & Transport

- **Device identity:** Each node generates a 32-byte raw Ed25519 secret key from the OS CSPRNG (`getrandom`) and stores it atomically at `device.key` (`0600`) inside a `0700` data directory (`~/.loop/pipe` by default).
- **Mutually authenticated QUIC:** `iroh 1.7` authenticates both endpoints using their Ed25519 identities (ALPN `loop-pipe/1`) with TLS 1.3 encryption end to end, whether direct UDP or relayed.
- **Ticket pinning:** `loop invite` hashes the random invite code with SHA-256 before writing `state.json` (`0600`). Invite codes expire and enforce `max_uses` (default `1`). On `loop join`, the client pins the host record strictly to the QUIC-authenticated `EndpointId` in the ticket, never trusting unverified IDs in JSON payloads.
- **Instant revocation:** `loop revoke <peer>` marks the peer `revoked`, clears `full_access`, persists state atomically, and closes all active inbound and outbound QUIC connections for that peer immediately. Revoked peers cannot re-enroll with invite codes.

## 2. Default-Deny Execution & Tunnels

- **Zero implicit exposure:** A freshly started daemon exposes zero commands and zero ports.
- **No implicit shell:** Both `loop expose cmd` and `loop expose shell` invoke OS exec directly (`tokio::process::Command::new`), never `/bin/sh -c`.
- **Bounded arguments & outputs:** Commands enforce `MAX_CALLER_ARGS` (64), `MAX_ARG_BYTES` (16 KiB), NUL-byte rejection, `allowed_subcommands` / `--no-args` checks, timeouts (default 60s, max 3600s), minimal environment allowlists, and a 4 MiB total stdout+stderr cap.
- **Trusted open mode (`shell` + `--all`):** `loop expose shell` targets are invisible and unreachable to remote peers unless the host owner explicitly runs `loop allow <peer> --all`.
- **Loopback-only TCP by default:** `loop expose tcp` rejects non-loopback targets unless `--allow-non-loopback` is explicitly passed. `loop expose unix` requires absolute paths.
- **Portable folder scopes (`.loop.json`):** Local `map`, `run`, and `tunnel` calls walk up from `cwd` to load `.loop.json` `allow` / `deny` globs (`deny` always wins).

## 3. Control Socket & Process Hooks

- **Private control socket:** `loop.sock` is bound inside the `0700` data directory with `0600` file permissions. When the path would exceed Unix's 104-byte socket limit, fallback sockets are placed in a `0700` per-UID directory (`$XDG_RUNTIME_DIR/loop-pipe` or `/tmp/loop-pipe-<uid>`).
- **Bounded framing:** All control and P2P JSON lines enforce `MAX_FRAME_BYTES` (1 MiB) to prevent memory exhaustion DoS; buffered `after_call` outputs are chunked into 64 KiB frames.
- **Fail-closed hooks:** `before_call` and `after_call` hooks run with a minimal environment and strict timeout (default 15s, max 120s). Any non-zero exit, timeout, invalid JSON, or attempt to inject dangerous OS loader variables (`LD_*`, `DYLD_*`, `PATH`, `BASH_ENV`, `ENV`, `IFS`, `GCONV_PATH`, `HOSTALIASES`) aborts the call without leaking unredacted output.

## 4. Out of Scope

- Compromise of the host OS user account that owns `device.key` or `loop.sock`.
- Side effects performed by a binary that the host owner explicitly whitelisted (or granted via `expose shell` + `allow --all`).
- Hosted multi-tenant accounts, Vault storage, or web dashboard controls (those live in Loop Cloud).
