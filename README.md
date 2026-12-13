<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/loop-infinity-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/loop-infinity-light.svg" />
    <img alt="Loop" src="assets/loop-infinity-dark.svg" width="160" />
  </picture>
</p>

# Loop

Loop is a minimal, extensible agent network that you can make your own.

<p align="center">
  <img src="assets/readme/hero.png" width="100%" alt="Your agents, on every computer. Loop links your computers, even when they are far apart. A map shows Loop linking three computers: laptop runs the Claude and Codex agents, studio shares only git, ollama and files, and gpu-box is offline until it starts Loop again." />
</p>

Expose what is already installed on your computers — CLI commands, stdio MCP servers, or local TCP/Unix ports — across any NAT over [`iroh`](https://iroh.computer) QUIC. One standalone pure-Rust binary. Zero Node.js.

Loop ships with barebones primitives and intentionally skips pre-built integrations, starter tools, and unrestricted agent trust. Plug in whatever you already run, or install Loop directly as an MCP plugin in Codex, Claude Code, or any MCP client.

Use Loop from the CLI, automate it in `--json` mode with `loop schema`, link your own machines in a personal network, share scoped tools 1-to-1 behind a default-deny wall, or sign in with Loop OAuth.

## How it works

<p align="center">
  <img src="assets/readme/how-it-works.png" width="100%" alt="How it works in three steps. 1: Claude on your laptop asks to run git status on studio. 2: Loop checks your list; git is allowed and everything else is locked. 3: studio runs git and the answer goes back to Claude. Access is locked until you share it, can run out, is encrypted end to end, and can be stopped at any time." />
</p>

## Getting started

<p align="center">
  <img src="assets/readme/get-started.png" width="100%" alt="Three steps to link your computers. 1: install Loop on every computer and start it with loop up --name studio. 2: on laptop run loop network create and loop network invite studio, then on studio run loop network join with the ticket. 3: on studio run loop expose cmd git -- git, and laptop can now run loop run studio/git -- status." />
</p>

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

Installing the plugin connects straight to Loop via one-click OAuth (`https://useloop.sh/mcp`) — no local binary or manual setup required to sign in:

```sh
# Claude Code
claude mcp add --transport http loop https://useloop.sh/mcp

# Codex
codex mcp add loop --url https://useloop.sh/mcp
codex mcp login loop
```

Or load this repo directly as a plugin in Codex or Claude Code (it uses [`.mcp.json`](.mcp.json) to sign you in via OAuth automatically):

```sh
# Codex
codex plugin marketplace add https://github.com/mattsegura/loop
codex plugin add loop@loop

# Claude Code
claude --plugin-dir "$PWD"
```

<details>
<summary>Local-only stdio MCP (no account / offline P2P)</summary>

If you want your agent to talk directly to your local `loop` daemon over stdio without an account, expose what you want, grant the agent exact tools, and point your MCP client at `loop mcp`:

```sh
loop up --name studio
loop expose cmd git --allow-subcmds status,diff,log -- git
loop expose pipe fs --mcp -- npx -y @modelcontextprotocol/server-filesystem /data
loop agents add assistant --only git,studio/fs --ttl 1h
```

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

</details>

## Connect machines

<p align="center">
  <img src="assets/readme/connect.png" width="100%" alt="Two ways to connect. My Loop is for computers you own: only computers you add can join, each one can use what the others share, and they stay linked when your main computer is off. 1-to-1 sharing is for a friend: they get only the tools you pick, such as git for 1 hour, while files and shell stay locked, and you can take access back at any time." />
</p>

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

<p align="center">
  <img src="assets/readme/primitives.png" width="100%" alt="Five kinds of things you can share. cmd runs a command, like git status. pipe talks to a program that stays open, like an MCP server. tcp opens a local app port, like ollama on port 11434. unix uses a socket, like docker.sock. shell is a full terminal, for trusted computers only." />
</p>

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
