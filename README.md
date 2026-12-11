# Loop

**Open-source, peer-to-peer capability pipe for AI agents.**

Connect two machines across any NAT over end-to-end encrypted `iroh` QUIC streams, expose MCP servers, A2A agents, or CLI tools, and call them from Claude Code, Codex, Cursor, OpenCode, or any MCP client — with encrypted local Vault injection, automatic output redaction, and per-call owner approvals.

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

## Connect two machines in 60 seconds

### 1. On the host machine (the one with the agent or tools)

```sh
loop up --name workstation
loop expose http://127.0.0.1:9000 --name research          # A2A agent or HTTP MCP
# or expose a local stdio MCP server or CLI tool:
# loop expose -- npx -y @modelcontextprotocol/server-filesystem /path/to/dir
# loop expose --cmd --name deploy -- ./scripts/deploy.sh

loop invite --auto-allow
```

`loop invite` prints a single one-line command containing a self-contained P2P ticket (`loop1_...`):

```sh
curl -fsSL https://raw.githubusercontent.com/mattsegura/loop/main/install.sh | sh -s -- join loop1_...
```

*(Omit `--auto-allow` to require explicit `loop allow <deviceId>` approval on the host.)*

### 2. On the second machine

Run the printed one-line command (or `loop join loop1_...` if Loop is already installed).

That single command:
1. Installs Loop and the verified `loop-net` (`iroh` QUIC) sidecar.
2. Pairs with the host machine over E2E encrypted P2P QUIC.
3. Links detected local agents (Claude Code, Codex, Cursor, OpenCode, VS Code, etc.) to the unified `loop` MCP server over a local `0600` Unix socket (`connect.sock`) — without modifying your other MCP entries.

### 3. Call remote capabilities from your agent or shell

Open a fresh session in Claude Code, Codex, or Cursor and ask it to use the remote agent or tool — or run it directly from the CLI:

```sh
loop map                                           # see online machines and call signatures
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
| `loop up [--name <label>]` | Start Loop daemon, create Ed25519 device identity, and link local agents |
| `loop expose <url\|:port\|./script>` | Share an MCP server, A2A agent, or local script (auto-detects protocol) |
| `loop expose [--cmd] -- <command...>` | Share a stdio MCP server or allowlisted CLI command |
| `loop unexpose <name>` | Stop sharing one item without touching sibling items |
| `loop import [--all]` | Import existing MCP servers from local agents and migrate detected tokens to Vault |
| `loop invite [--auto-allow]` | Generate a single-use P2P ticket (`loop1_...`) and one-line install+join command |
| `loop join <loop1_ticket>` | Pair this machine with a host and link local agents |
| `loop peers` / `allow <id>` / `revoke <id>` | Manage paired machines and capability scopes (`--only pat1,pat2`) |
| `loop map [query]` | Show online machines and compact call signatures (`device/capability(arg: type)`) |
| `loop call <target> --args '{...}'` | Call any local or remote capability |
| `loop vault list \| set <KEY> \| delete <KEY>` | Manage AES-256-GCM encrypted local Vault keys (`{{vault:KEY}}`) |
| `loop approvals [--watch]` / `approve <id>` / `deny <id>` | Review and approve remote capability calls (`--session` or `--always`) |
| `loop use <patterns...>` | Scope capabilities per project folder via `.loop.json` |
| `loop link` / `unlink` | Register or remove the unified `loop` stdio MCP entry in local agents |
| `loop logs [--follow]` | Inspect live capability call activity |
| `loop doctor` | Check Node version, `loop-net` binary, device key permissions, daemon, and skill |
| `loop service <install\|uninstall\|status>` | Manage OS login auto-start (`launchd` on macOS, `systemd --user` on Linux) |
| `loop down` | Stop the local daemon |

*(Every `loop connect <command>` form continues to work as an alias.)*

## MCP surface

Agents linked by `loop link` see a constant, 2-tool stdio MCP surface (zero context bloat regardless of how many tools or machines you connect):

- **`loop_map({ query?, device?, verbose? })`** — lists online machines and compact call signatures.
- **`loop_call({ target, args?, approvalId?, callId?, calls? })`** — executes a capability (or parallel batch via `calls`), resumes an approved call, or waits on a slow remote job.

Use `loop pin <target>` to project any frequent capability as a top-level MCP tool.

## Security model

- **End-to-end encrypted transport:** Unified Ed25519 device identities, X25519 + AES-GCM encrypted multiplexed streams, and direct `iroh` QUIC P2P traversal.
- **Short-TTL cryptographic grants:** 10-minute standing grants and 60-second offline-attenuated grants with instant peer revocation.
- **Zero-exposure local Vault:** Store keys with `loop vault set <KEY>` and reference them as `{{vault:KEY}}`. Keys stay on the host, are injected only at execution time, and are redacted from outputs, errors, and logs.
- **Per-call owner approvals:** Exposed tools default to safe access modes (`local_only`, `ask_approval`, `remote_auto`) and prompt the host owner before running restricted actions.

See [THREAT_MODEL.md](THREAT_MODEL.md) and [SECURITY.md](SECURITY.md).

## Running from source

```sh
git clone https://github.com/mattsegura/loop.git
cd loop
npm ci
node scripts/loop.mjs up
```

To build the optional `iroh` QUIC sidecar from Rust source instead of running `loop install-binary`:

```sh
cargo build --release --manifest-path native/loop-net/Cargo.toml
```

## License

AGPL-3.0-only. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
