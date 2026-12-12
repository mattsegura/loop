# Contributing to Loop Core

Thanks for contributing to Loop Core.

## Setup

Use stable Rust on macOS or Linux. The conformance scripts require Python 3.10 or later. See the [4.2 release checks](RELEASE-4.2.md) for the upgrade and stress suites.

```sh
git clone https://github.com/mattsegura/loop.git
cd loop
cargo fmt --all -- --check
cargo test --locked
cargo clippy --all-targets -- -D warnings
cargo build --release
```

## Architecture

Start each feature proposal by asking whether an [extension](EXTENSIONS.md) can implement it safely. Keep service credentials, API clients and provider-specific validation in the adapter. If Core needs a change, explain which shared behavior is missing and show it with a synthetic provider. A pipe or TCP grant exposes the service protocol, so use a narrow command when only one operation should be available.

Explain a first call with five concepts. An **identity** authenticates the caller. A **peer** is a device it can connect to. A **capability** describes what that device can do. A **grant** gives the caller permission. An **invocation** uses it. Pairing alone grants no access.

For new integrations, record whether discovery, grant, invocation and revocation worked against an unchanged Core binary. Include blocked attempts when reporting the fraction that needed no Core changes. The [weather example](examples/extension-check/README.md) demonstrates the check.

### Shared implementation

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

1. Describe how you tested the extension boundary or why your change belongs in Core.
2. Run `cargo test` and `cargo clippy --all-targets -- -D warnings` before opening a PR.
3. New contributors must sign the CLA ([CLA.md](CLA.md)), which the CLA workflow checks automatically.
