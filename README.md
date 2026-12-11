# Loop

**Open-source, peer-to-peer capability pipe for AI agents.**

Connect an agent on Machine A to a tool, MCP server, A2A agent, or CLI command on Machine B safely across any NAT over end-to-end encrypted `iroh` QUIC streams — with local AES-256-GCM Vault secret injection, automatic secret removal from outputs, and per-call owner approvals.

No VPN. No account. No dashboard required. Zero plaintext secrets in agent configs.

## Install

Requires **Node.js 22.13+** on macOS or Linux.

**Homebrew (macOS & Linux):**

```sh
brew install mattsegura/tap/loop
```

**One-line installer (macOS & Linux):**

```sh
curl -fsSL https://raw.githubusercontent.com/mattsegura/loop/main/install.sh | sh
```

**npm (`loopsh`):**

```sh
npm install -g loopsh
# or run without installing globally:
npx loopsh join <loop1_ticket>
```

Each install path verifies SHA-256 checksums, installs the `loop` CLI, and includes the prebuilt `loop-net` (`iroh` QUIC) binary automatically.

## Connect two machines in two commands

### 1. On the host machine (the one with the agent or tool)

```sh
loop share http://127.0.0.1:9000 --name research
# or share a local stdio MCP server or CLI command:
# loop share -- npx -y @modelcontextprotocol/server-filesystem /path/to/dir
# loop share --cmd --name deploy -- ./scripts/deploy.sh
```

`loop share` starts Loop if needed, exposes the capability, and prints a single-use expiring `loop1_...` join command (with owner approval **ON** by default; add `--auto-allow` to auto-approve):

```sh
curl -fsSL https://raw.githubusercontent.com/mattsegura/loop/main/install.sh | sh -s -- join loop1_...
```

### 2. On the second machine

Paste that one command (or run `loop join loop1_...` if Loop is already installed).

That single command:
1. Installs Loop and the SHA-256-verified `loop-net` (`iroh` QUIC) binary.
2. Connects to the host machine over encrypted P2P QUIC.
3. Links detected local agents (Claude Code, Codex, Cursor, OpenCode, VS Code, etc.) to the unified `loop` MCP server over a local `0600` Unix socket (`connect.sock`) without touching other MCP entries.

*(If you omitted `--auto-allow`, approve the guest once on the host with `loop allow <deviceId>`.)*

### 3. Call remote capabilities from your agent or shell

Open a fresh session in Claude Code, Codex, or Cursor and ask it to use the remote agent or tool — or run it directly from the CLI:

```sh
loop map
loop call workstation/a2a.research/send --args '{"message":"Hello from my laptop"}'
```

## How it works

```text
  Your AI Agents (Claude Code, Codex, Cursor, OpenCode, any MCP client)
        │
        │  Unified `loop` MCP (loop_map + loop_call) or CLI over 0600 Unix socket
        ▼
┌────────────────────────────────────────────────────────────────────────┐
│ Loop Core (lib/connect/)                                               │
│  • Built-in adapters: MCP (stdio & HTTP) · A2A agents · CLI commands   │
│  • Guardrails: Ed25519 grants · per-call approvals · Vault injection   │
│  • Floor redaction: secrets never leave the host or enter agent output │
│  • Transport: iroh QUIC P2P (NAT hole-punch) · direct LAN · E2E relay  │
└────────────────────────────────────────────────────────────────────────┘
```

## Core commands

| Command | What it does |
| --- | --- |
| `loop share <url\|:port\|./script>` | Start Loop if needed, expose an MCP/A2A/CLI capability, and print one join command |
| `loop share [--cmd] -- <command...>` | Start Loop, expose a stdio MCP server or CLI command, and print one join command |
| `loop up [--name <label>]` | Start Loop daemon and link local agents |
| `loop expose <url\|:port\|./script>` | Expose an additional MCP server, A2A agent, or local script |
| `loop unexpose <name>` | Stop sharing one item without touching sibling items |
| `loop import [--all]` | Import existing MCP servers from local agents and migrate detected tokens to Vault |
| `loop invite [--auto-allow]` | Mint a single-use expiring `loop1_...` ticket and one-line install+join command |
| `loop join <loop1_ticket>` | Connect this machine to a host and link local agents |
| `loop peers` / `allow <id>` / `revoke <id>` | Manage paired machines and capability scopes (`--only pat1,pat2`) |
| `loop map [query]` | List online machines and compact call signatures (`device/capability(arg: type)`) |
| `loop call <target> --args '{...}'` | Call any local or remote capability |
| `loop vault list \| set <KEY> \| delete <KEY>` | Manage AES-256-GCM encrypted local Vault keys (`{{vault:KEY}}`) |
| `loop approvals [--watch]` / `approve <id>` / `deny <id>` | Review and approve remote calls (`--session` or `--always`) |
| `loop link` / `unlink` | Register or remove the unified `loop` stdio MCP entry in local agents |
| `loop logs [--follow]` | Inspect live capability call activity |
| `loop doctor` | Check Node version, `loop-net` binary, device key permissions, daemon, and skill |
| `loop service <install\|uninstall\|status>` | Manage OS login auto-start (`launchd` on macOS, `systemd --user` on Linux) |
| `loop down` | Stop the local daemon |

## MCP surface

Agents linked by `loop link` see a constant 2-tool stdio MCP surface (zero context bloat regardless of how many tools or machines you connect):

- **`loop_map({ query?, device?, verbose? })`** — lists online machines and compact call signatures.
- **`loop_call({ target, args?, approvalId?, callId?, calls? })`** — executes a capability (or parallel batch via `calls`), resumes an approved call, or waits on a slow remote job.

## Security model

- **End-to-end encrypted transport:** Unified Ed25519 device identities, X25519 + AES-GCM encrypted multiplexed streams, and direct `iroh` QUIC P2P traversal.
- **Short-TTL cryptographic grants:** 10-minute standing grants and 60-second attenuated call grants with instant peer revocation.
- **Zero-exposure local Vault:** Store keys with `loop vault set <KEY>` and reference them as `{{vault:KEY}}`. Keys stay on the host, are injected only at execution time, and are redacted from outputs, errors, and logs across raw, JSON, URL, and Base64 encodings.
- **Per-call owner approvals:** Exposed tools default to safe access modes (`local_only`, `ask_approval`, `remote_auto`) and pause restricted calls until the host owner runs `loop approve <id>`.

See [THREAT_MODEL.md](THREAT_MODEL.md) and [SECURITY.md](SECURITY.md).

## Running from source

```sh
git clone https://github.com/mattsegura/loop.git
cd loop
npm ci
node scripts/loop.mjs share http://127.0.0.1:9000
```

To build the `iroh` QUIC sidecar from Rust source instead of running `loop install-binary`:

```sh
cargo build --release --manifest-path native/loop-net/Cargo.toml
```

## License

AGPL-3.0-only. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
