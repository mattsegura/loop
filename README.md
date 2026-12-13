<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/loop-infinity-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/loop-infinity-light.svg" />
    <img alt="Loop" src="assets/loop-infinity-dark.svg" width="160" />
  </picture>
</p>

# Loop

Loop is a minimal, extensible agent network that you can make your own.

Expose what is already installed on your computers — CLI commands, stdio MCP servers, A2A adapters, or local TCP/Unix ports — across any NAT over [`iroh`](https://iroh.computer) QUIC. One standalone pure-Rust binary. Zero Node.js.

Loop ships with barebones primitives and intentionally skips pre-built integrations, starter tools, and unrestricted agent trust. Plug in whatever you already run, or install Loop directly as an MCP plugin in Codex, Claude Code, or any MCP client.

Use Loop from the CLI, automate it in `--json` mode with `loop schema`, link your own machines in a personal network, share scoped tools 1-to-1 behind a default-deny wall, or sign in with Loop OAuth.

## How it works

```mermaid
flowchart LR
    subgraph Clients["Your agents & CLI"]
        A["Claude Code / Codex / MCP"]
        C["CLI & Scripts"]
    end

    subgraph Core["Loop (single binary)"]
        P["Scoped Agent Grants · loop mcp"]
        Q["Encrypted P2P QUIC · iroh + Ed25519"]
    end

    subgraph Hosts["Your machines (any NAT)"]
        T1["cmd · git, scripts, CLIs"]
        T2["pipe --mcp · MCP, A2A, CUA"]
        T3["tcp / unix · Ollama, APIs, sockets"]
    end

    A -->|"stdio MCP"| P
    P --> Q
    C -->|"run / pipe / tunnel"| Q
    Q -->|"default-deny check"| T1
    Q -->|"default-deny check"| T2
    Q -->|"default-deny check"| T3
```

## Getting started

Install the `loop` binary and agent skill (macOS and Linux, `arm64` and `x64`):

```sh
curl -fsSL https://useloop.sh/install | sh
```

Or install with Homebrew:

```sh
brew install mattsegura/tap/loop
```

Update in place anytime with `loop update` (or `brew upgrade mattsegura/tap/loop`).

<details>
<summary>Build from source with stable Rust</summary>

```sh
git clone https://github.com/mattsegura/loop.git
cd loop
cargo build --locked --release
mkdir -p "$HOME/.local/bin"
cp target/release/loop "$HOME/.local/bin/"
```

</details>

## Use as an agent plugin

Once `loop` is installed, load this repo directly as a native plugin in Codex or Claude Code (no separate package or build step needed):

```sh
# Codex
codex plugin marketplace add "$PWD"
codex plugin add loop@loop

# Claude Code
claude --plugin-dir "$PWD"
```

Expose what you want to share, sign in with Loop OAuth, and grant an agent only the exact tools you choose:

```sh
loop up --name studio
loop expose cmd git --allow-subcmds status,diff,log -- git
loop expose pipe fs --mcp -- npx -y @modelcontextprotocol/server-filesystem /data

# Pure-Rust OAuth 2.1 sign-in (or --device on headless machines) + scoped agent grants
loop login

# Or grant tools directly without an account
loop agents add assistant --only git,studio/fs --ttl 1h
```

Any other MCP client can connect directly via stdio:

```json
{
  "mcpServers": {
    "loop": {
      "command": "loop",
      "args": ["mcp"]
    }
  }
}
```

## Connect machines

```mermaid
flowchart LR
    subgraph MyLoop["My Loop (your own devices)"]
        L["Laptop (Owner)"] <-->|"direct P2P"| S["Studio"]
        S <-->|"direct P2P"| G["GPU Server"]
        L <-->|"direct P2P"| G
    end

    subgraph Wall["1-to-1 Pairing (outside peer)"]
        Guest["Guest"] -->|"loop join (outbound only)"| Gate["Default-Deny Wall"]
        Gate -->|"only explicit loop allow"| Tool["Approved Tool"]
    end
```

### Personal device network (My Loop)

For your own trusted devices. The owner signs the device list; once enrolled, machines discover each other directly even while the owner is offline.

```sh
# Owner machine
loop up --name laptop
loop network create
loop network invite studio

# Second machine you own
loop up --name studio
loop network join <loopnet1_ticket>
loop map
```

Narrow what a machine shares with `loop network share <t1,t2>` or `loop network unshare`; restore full sharing with `loop network share --all`. Revoke a device across the network with `loop network remove <peer>`.

### 1-to-1 pairing (default-deny wall)

For someone else or an untrusted peer. `loop join` is directional — it enables outbound calls without exposing local tools back.

```sh
# Host
loop invite [--auto-allow --only git --grant-ttl 1h]

# Guest
loop join <loop1_ticket> --name guest

# Host approves explicit targets
loop peers
loop allow guest --only git --ttl 1h
loop revoke guest
```

## Primitives

Loop exposes five primitives and nothing else:

| Primitive | Expose on host | Use from peer |
| --- | --- | --- |
| `cmd` | `loop expose cmd <name> [--allow-subcmds a,b] [--no-args] -- <prog> [args...]` | `loop run [--pty] <peer>/<name> -- <args...>` |
| `pipe` | `loop expose pipe <name> [--mcp] -- <prog> [args...]` | `loop pipe <peer>/<name>` |
| `tcp` | `loop expose tcp <name> <:port\|host:port>` | `loop tunnel <peer>/<name> --listen 127.0.0.1:<port>` |
| `unix` | `loop expose unix <name> </abs/path.sock>` | `loop tunnel <peer>/<name> --listen 127.0.0.1:<port>` |
| `shell` | `loop expose shell [name]` | `loop run <peer>/shell -- <prog> [args...]` |

## MCP tools

When invoked via `loop mcp [--agent <name>]`, Loop exposes seven tools backed by endpoint-pinned, scoped grants (unrestricted agent trust and shell access are never exposed over MCP):

| Tool | Purpose |
| --- | --- |
| `connection_status` | Check Loop OAuth sign-in, daemon status, and agent authorization |
| `list_computers` | List computers in My Loop and Shared with me |
| `list_access` | Inspect this agent's active grants and expiration |
| `check_connection` | Check reachability and approval state for a computer |
| `find_actions` | Search authorized commands and MCP servers |
| `get_action` | Inspect arguments or list tools exposed by an authorized MCP server |
| `run_action` | Run an authorized command or MCP tool (supports `operationId` deduplication) |

## Automation & CLI discovery

```sh
loop schema                         # JSON command catalog
loop --json inventory
loop --json search git
loop --json inspect studio/git
loop --json run --dry-run studio/git -- status
loop --json run --no-input --timeout 30 --operation-id job-42 studio/git -- status
```

## License

GNU Affero General Public License v3.0 (`AGPL-3.0-only`). See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THREAT_MODEL.md](THREAT_MODEL.md).
