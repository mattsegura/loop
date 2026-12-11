# Contributing to Loop Core

Work from a development checkout on macOS or Linux with a current stable Rust toolchain and Clippy. To install a published release instead, use the [README install instructions](README.md#install).

## Verify a change

From the repository root:

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --release --locked
./target/release/loop --version
```

For local daemon tests, set `LOOP_DIR` to a fresh private temporary directory so the test cannot change your usual identity or grants. Use synthetic inputs, keep listeners on loopback, and stop test daemons when finished. See [examples](examples/README.md) for constrained use cases and the [release guide](docs/releasing.md) for release checks.

## Where to make changes

- [main.rs](src/main.rs) parses CLI arguments. [client.rs](src/client.rs) connects to the local control socket, starts the daemon and runs caller-side tunnel listeners.
- [daemon.rs](src/daemon.rs) handles incoming peer requests and host authorization. [state.rs](src/state.rs) persists peers, invites, exposures and hooks. [identity.rs](src/identity.rs) handles device keys and tickets.
- [whitelist.rs](src/whitelist.rs) contains distinct checks for host target grants, command arguments and caller-side folder filters. A check applied by the caller is not protection for the host.
- [protocol.rs](src/protocol.rs) defines the control and peer messages. [exec.rs](src/exec.rs) launches command targets; [hooks.rs](src/hooks.rs) runs trusted owner-installed command hooks.

## Pull requests

Describe the behavior change and how you tested it. For a permission change, identify which machine enforces the rule and test both the granted and denied cases. Do not include real tickets, credentials or private machine details. Keep hosted services and third-party integrations separate from Core.

Review the [code of conduct](CODE_OF_CONDUCT.md) and sign the [contributor license agreement](CLA.md) through the PR check if required. Report security issues [privately](SECURITY.md).
