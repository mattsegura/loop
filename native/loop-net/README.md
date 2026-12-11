# `loop-net`

Minimal, protocol-agnostic Rust [`iroh`](https://github.com/n0-computer/iroh) QUIC transport sidecar for Loop Connect Layer 0.

## What it does

`loop-net` provides direct peer-to-peer QUIC streams (ALPN `loop-net/1`) with UDP NAT hole-punching and stateless encrypted relay fallback (using n0's default relay set or a custom `--relay-url`).

- **Unified Ed25519 identity (`EndpointId === deviceId`):** Loop Connect passes its 32-byte raw Ed25519 seed (`device.key`, `0600`) via `--key-file`. Because `loop-net` and Node's Layer 0 derive their keys from the exact same 32-byte seed, the iroh `EndpointId` (64-char hex raw Ed25519 public key) is cryptographically bound to Loop's `deviceId` with no directory lookup table required.
- **Outbound (`dial`):** Accepts single-line JSON commands (`{"cmd":"dial","endpointId":"<64-hex>","bridgeSocket":"<path>"}`) over a `0600` Unix control socket, reuses pooled QUIC connections, opens a bidirectional stream, and bridges it to `bridgeSocket`.
- **Inbound (`accept`):** Accepts bidirectional QUIC streams on `loop-net/1`, binds a `0600` temporary Unix socket, emits `{"event":"incoming","remoteEndpointId":"...","streamSocket":"..."}` on stdout, and bridges the stream once Node attaches.
- **Startup event:** Emits `{"event":"ready","endpointId":"...","relayUrl":"..."}` on stdout once bound (`relayUrl` is omitted when using default relays).

`loop-net` is optional. When the binary is not installed, Loop Connect automatically falls back to its built-in pure-Node direct LAN TCP + E2E-encrypted relay transport.

## What it intentionally does NOT contain

`loop-net` is a dumb byte pipe with **zero Loop application semantics**:

- No capability grants (`SignedGrant`) or attenuation logic
- No access policies (`local_only` / `ask_approval` / `remote_auto`) or owner approval queues
- No Vault secrets, secret injection, or output redaction
- No peer directory, control-plane state, or add-on logic

All framing (including the 1-line JSON open header), offline Ed25519 grant verification, approvals, Vault handling, and add-ons remain 100% in Node (`lib/connect/`).

## Build locally

Requires a Rust toolchain (edition 2021):

```bash
cd native/loop-net
cargo build --release --locked
```

This writes the binary to `native/loop-net/target/release/loop-net`.

## CLI flags and environment variables

```text
loop-net --data-dir <dir> --control-sock <path> [--key-file <32-byte-seed>] [--relay-url <https://...>]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--data-dir <dir>` | `.` | Directory for sidecar state (`iroh.key` when `--key-file` is omitted, and short-path incoming stream sockets; falls back to `/tmp` if path length > 70 chars). |
| `--control-sock <path>` | `<data-dir>/iroh-ctrl.sock` | `0600` Unix domain socket accepting `dial` JSON commands. |
| `--key-file <path>` | `<data-dir>/iroh.key` | Path to a 32-byte raw Ed25519 seed file (created with `0600` permissions if absent). Loop Connect passes `<connectDir>/device.key`. |
| `--relay-url <url>` | `LOOP_IROH_RELAY_URL` or n0 default | Custom `iroh-relay` HTTPS URL (`RelayMode::Custom`). Passing an empty value clears `LOOP_IROH_RELAY_URL` and restores default relays. |
| `-h`, `--help` | — | Print usage and exit. |

Environment variables:

- `LOOP_IROH_RELAY_URL` — Default custom relay URL used when `--relay-url` is not passed (also read by `lib/connect/loop-net.mjs`).
- `LOOP_NET_BIN` — Explicit path to the `loop-net` binary (used by Loop Connect binary discovery).

## Binary discovery

Loop Connect (`findIrohSidecarBinary()` in `lib/connect/loop-net.mjs`) searches for the `loop-net` binary in this order (where `<tagged>` is `loop-net-<platform>-<arch>[.exe]` and `<plain>` is `loop-net[.exe]`):

1. `LOOP_NET_BIN` (if set and the file exists)
2. `native/loop-net/target/release/<plain>` (relative to the Loop installation root)
3. `native/loop-net/target/debug/<plain>` (relative to the Loop installation root)
4. `bin/<tagged>` (relative to the Loop installation root)
5. `~/.loop/bin/<tagged>` then `~/.loop/bin/<plain>`
6. `~/.local/bin/<tagged>` then `~/.local/bin/<plain>`
7. `PATH` entries (`<tagged>` then `<plain>`)

## License

Licensed under `AGPL-3.0-only` (see [`../../LICENSE`](../../LICENSE)). Powered by [`iroh`](https://github.com/n0-computer/iroh), dual-licensed under `Apache-2.0` and `MIT`.
