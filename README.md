# Loop

**One encrypted peer-to-peer capability pipe. Plug in anything.**

Loop Core is a single standalone pure-Rust binary powered by [`iroh`](https://iroh.computer) QUIC. Zero Node.js. Zero accounts. Zero pre-written integrations baked into the core.

Connect laptops, workstations, GPU servers, and containers across any NAT with:
- **Cryptographic peer identity & directional trust:** local `0600` Ed25519 keypair (`device.key`), single-use `loop1_` invite tickets, directional trust (`loop join` enables outbound calls without exposing your local targets back), and instant peer revocation (closing sockets and cancelling running commands).
- **Personal device networks (`loop network`):** owner-signed device rosters so your own machines discover each other directly and share tools without pairwise pairing.
- **Default-deny whitelists (and optional open mode):** expose specific commands (`loop expose cmd`), long-lived stdio streams (`loop expose pipe`), local TCP/Unix ports (`loop expose tcp|unix`), or open command execution (`loop expose shell` for peers granted `loop allow <peer> --all`).

> Looking for the managed web dashboard, OAuth 2.1 MCP gateway, encrypted Vault, Guard PIN approvals, Profiles, Skills, or hosted Memory? Those live separately in **Loop Cloud** ([useloop.sh](https://useloop.sh)).

## Install

Supports **macOS** and **Linux** (`arm64` and `x64`).

```sh
curl -fsSL https://github.com/mattsegura/loop/releases/latest/download/install.sh | sh
```

The [installer](install.sh) selects the current ARM64 or x64 release, checks its SHA-256 digest and installs into `~/.local/bin`.

You can also [download a binary](https://github.com/mattsegura/loop/releases/latest) or use Homebrew on macOS and Linux:

```sh
brew install mattsegura/tap/loop
```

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

## Personal device network

Use one invitation per device to let your own devices find each other. The owner signs the device list and controls enrollment. Once enrolled, members can discover each other's shared targets and call them directly even while the owner is offline.

```sh
# Laptop (owner)
loop up --name laptop
loop network create
loop network invite tv
loop network invite agent

# TV stand-in (a supported Mac or Linux machine)
loop up --name tv
loop network join <private-tv-ticket>
loop expose cmd mute --no-args -- /bin/echo muted
loop network share mute

# Independent agent machine
loop up --name agent
loop network join <private-agent-ticket>
loop network status
loop map
loop run tv/mute
```

- Each private ticket works once for one hour. Give it only to the intended device.
- New network peers start with an empty target list. `loop network share mute,volume` replaces the list for current and future network-managed peers. Replacing or removing a target clears its shared entry. Shell access always requires explicit individual approval.
- `loop network unshare` clears network grants while keeping separate individual `loop allow` overrides. Inspect peers and grants with `loop peers`.
- Run `loop network remove <peer>` on the owner to revoke that device across the network, including individual grants.

## Quick Start (1-to-1 pairing)

### 1. Start the daemon and expose targets on Machine A

```sh
loop up --name workstation
loop expose cmd git --allow-subcmds status,diff,log -- git
loop expose pipe fs-mcp -- npx -y @modelcontextprotocol/server-filesystem /data
loop expose tcp ollama :11434
loop expose list
loop invite
```

### 2. Join from Machine B

```sh
loop join <loop1_ticket> --name laptop
```

### 3. Approve Machine B on Machine A

```sh
loop peers
# Scoped whitelist access:
loop allow laptop --only git,fs-mcp,ollama

# Or trusted full-access mode (required for `loop expose shell`):
loop expose shell
loop allow laptop --all
```

### 4. Discover, run commands, pipe stdio, or tunnel ports

```sh
loop map
loop doctor workstation/git
loop run workstation/git -- status
loop pipe workstation/fs-mcp                                # raw stdio stream (no cap/timeout)
loop tunnel workstation/ollama --listen 127.0.0.1:11434
```

### 5. Bridge a remote stdio MCP server

Bridge any remote stdio MCP server directly with `loop pipe`:

```json
{
  "mcpServers": {
    "fs": {
      "command": "loop",
      "args": ["pipe", "workstation/fs-mcp"]
    }
  }
}
```

## License

GNU Affero General Public License v3.0 (`AGPL-3.0-only`). See [LICENSE](LICENSE), [NOTICE](NOTICE), and [THREAT_MODEL.md](THREAT_MODEL.md).
