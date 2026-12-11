# Contributing to Loop Core

Thanks for contributing to Loop Core.

## Setup

Requires **Rust 1.82+** (macOS or Linux).

```sh
git clone https://github.com/mattsegura/loop.git
cd loop
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
```

## Architecture

Loop Core stays intentionally minimal—a pure-Rust encrypted P2P pipe with zero built-in third-party integrations:

- `src/main.rs` — CLI parser and command dispatch (`up`, `down`, `status`, `invite`, `join`, `peers`, `allow`, `revoke`, `expose`, `unexpose`, `hook`, `use`, `map`, `run`, `tunnel`).
- `src/identity.rs` — `0600` Ed25519 key generation (`device.key`), SHA-256 helpers, atomic file writes, and `loop1_` invite ticket encoding.
- `src/state.rs` — atomic persisted `state.json` (peers, hashed invites, exposed targets, hooks).
- `src/whitelist.rs` — two-layer default-deny whitelist (host target/arg validation + portable `.loop.json` glob scopes).
- `src/protocol.rs` — bounded 1 MiB JSON-line framing for `loop-pipe/1` QUIC streams and `loop.sock` local RPC.
- `src/hooks.rs` — fail-closed `before_call` / `after_call` external process hook runner with env-key validation.
- `src/exec.rs` — zero-shell OS command executor with streaming fast-path, chunked post-hook emission, timeouts, and output caps.
- `src/daemon.rs` — `iroh` QUIC endpoint, peer connection pool, instant revocation, streaming command/tunnel handlers, and `SIGINT`/`SIGTERM` shutdown.
- `src/client.rs` — `loop.sock` RPC client, per-UID fallback socket directory, background daemon spawner, and local TCP tunnel listener.

## Pull requests

1. Keep Layer 0 small—do not bake third-party MCPs, API clients, or SaaS integrations into Loop Core.
2. Run `cargo test` and `cargo clippy --all-targets -- -D warnings` before opening a PR.
3. New contributors must sign the CLA ([CLA.md](CLA.md)), which the CLA workflow checks automatically.
