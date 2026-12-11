# Contributing to Loop

Thanks for contributing to Loop.

## Setup

Requires **Node.js 22.13+**. Rust/Cargo is optional unless you are modifying `native/loop-net/`.

```sh
git clone https://github.com/mattsegura/loop.git
cd loop
npm ci
npm run verify
```

## Architecture

Loop Core stays intentionally small and headless:

- `scripts/loop.mjs` & `scripts/loop-connect.mjs` — top-level CLI (`loop up`, `expose`, `invite`, `join`, `map`, `call`, `vault`, `approvals`, `link`, `doctor`, etc.).
- `lib/connect/` — `LoopNode` daemon, `LoopNet` encrypted P2P pipe, grants, hooks pipeline, MCP stdio surface, agent linker, and binary installer.
- `lib/addons/` — built-in capability adapters (`mcp`, `a2a`, `cmd`).
- `lib/policy/` — encrypted Vault, secret placeholder injection, redaction, and approval queue.
- `lib/agents/` & `lib/storage/` & `lib/base/` — local agent config detection, SQLite persistence, and shared utilities.
- `native/loop-net/` — optional Rust `iroh` QUIC P2P sidecar for direct cross-NAT connections.

## Pull requests

1. Keep changes focused and minimal.
2. Run `npm run verify` before opening a PR.
3. New contributors must sign the CLA ([CLA.md](CLA.md)), which the CLA workflow checks automatically on your PR.
