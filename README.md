# Loop Core

Loop Core lets one machine call a named command or connect to a named TCP or Unix socket on another. The host chooses what to expose and which peers may use it. The `loop` CLI and daemon are one Rust binary; peers connect over encrypted iroh QUIC, directly or through a relay. No Loop account is required.

Core keeps its device key and peer configuration on the local machine. It does not provide a credential vault, account sign-in, or a hosted gateway. [Loop Cloud](https://useloop.sh) is a separate service.

## Install

Release [v4.0.0](https://github.com/mattsegura/loop/releases/tag/v4.0.0) includes macOS and Linux binaries for arm64 and x86-64. To install that exact release, download its installer to a new directory, inspect it, then run it with the release tag set:

```sh
mkdir loop-install-v4.0.0 && cd loop-install-v4.0.0
curl -fLsS https://raw.githubusercontent.com/mattsegura/loop/v4.0.0/install.sh -o install.sh
```

```sh
LOOP_RELEASE=v4.0.0 sh ./install.sh
export PATH="$HOME/.local/bin:$PATH"
loop --version
```

Expect `loop 4.0.0`. The installer checks the binary against `SHA256SUMS.txt` from the same release. This detects a mismatched download, not a compromised publisher. To follow releases instead of pinning one, use the [latest release installer](https://github.com/mattsegura/loop/releases/latest/download/install.sh). That URL moves when a new release is published.

**Homebrew:** `brew install mattsegura/tap/loop` installs the version in the [tap formula](https://github.com/mattsegura/homebrew-tap/blob/main/Formula/loop.rb). The tap can advance; use the tagged installer or source checkout for an exact version.

**From source:** With Git and a current stable Rust toolchain:

```sh
git clone --depth 1 --branch v4.0.0 https://github.com/mattsegura/loop.git loop-v4.0.0
cd loop-v4.0.0
cargo install --locked --path .
```

## Try a fixed command locally

Run this on macOS or Linux in a fresh shell with `loop` on `PATH`. The temporary data directory keeps the demo separate from your normal daemon. The command prints a fixed string, ignores stdin, and takes no caller arguments.

```sh
export LOOP_DIR="$(mktemp -d)"
loop up --name demo --no-relay
loop expose cmd hello --no-args -- /bin/echo hello
loop run local/hello
loop unexpose hello
loop down
unset LOOP_DIR
```

Expect `hello`. This exercises a local call, not a peer grant. The stopped demo's temporary directory still contains its device identity; discard it when no longer needed.

## Try it with a second machine

Start with two fresh Core data directories and no existing exposures. On the host, run `loop up --name workstation`, register the same fixed `hello` command shown above, then run `loop invite`. Send the ticket privately to the intended caller. On the caller, run `loop join "$TICKET" --name laptop`, substituting the ticket you received. The ordinary invite leaves the caller pending on the host.

Compare the caller's full endpoint ID from `loop status --json` with the host's `loop peers --json` over a trusted channel. On the host, run `loop allow "$CALLER_ENDPOINT_ID" --only hello` with that verified ID. The caller can now run `loop run workstation/hello` and receive `hello`. To withdraw access, run `loop revoke "$CALLER_ENDPOINT_ID"` on the host, then `loop unexpose hello` to remove the target.

This checkout also includes a [read-only stock report](examples/README.md) with owner-installed approval and redaction hooks. The examples are new since v4.0.0; they are not in the v4.0.0 source tag or binary package.

## Before allowing a peer

- **On the host:** A fresh daemon exposes nothing. For a new peer, use an ordinary invite, verify the device ID over a trusted channel, then grant only the named target with `loop allow <peer> --only <target>`. The host checks its peer grants on remote discovery, command calls and tunnels. Joining also trusts the host on the joining machine; review what both machines expose.
- **On the caller:** `loop use` writes `.loop.json` filters for `map`, `run` and `tunnel`. These help select targets in a project. The caller can change directories or use `--no-scope`; these filters cannot restrict another peer or expand a host grant.
- **Open execution:** The `shell` target type lets the caller select the executable and its arguments. It requires both a host-exposed `shell` target and a full grant (`--all`) for a remote peer. That combination allows arbitrary programs as the daemon's OS user. Prefer fixed executables with fixed arguments and `--no-args`.
- **Hooks:** The host owner may install programs to inspect or modify command requests and results. Hooks are trusted local code, not a sandbox, credential store, or policy for TCP/Unix tunnel traffic. Never pass secrets to a hook or target you do not trust.

See the [threat model](THREAT_MODEL.md) for pairing, revocation, tunnel listeners and hook behavior. For bugs with security impact, [report privately](SECURITY.md).

## License

[AGPL-3.0-only](LICENSE). See [NOTICE](NOTICE), [third-party notices](THIRD_PARTY_NOTICES.md) and [contributing](CONTRIBUTING.md).
