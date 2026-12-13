# Loop

**One encrypted peer-to-peer capability pipe. Plug in anything.**

Loop Core is a single standalone pure-Rust binary powered by [`iroh`](https://iroh.computer) QUIC. Zero Node.js. Zero accounts. Zero pre-written integrations baked into the core.

Connect laptops, workstations, GPU servers, and containers across any NAT with:
- **Cryptographic peer identity & directional trust:** local `0600` Ed25519 keypair (`device.key`), single-use `loop1_` invite tickets, directional trust (`loop join` enables outbound calls without exposing your local targets back), and instant peer revocation (closing sockets and cancelling running commands).
- **Personal device networks (`loop network`):** Add only your own trusted devices into one Loop — they discover each other directly and get full access to every exposed target automatically.
- **Walled 1-to-1 pairing (`loop invite` / `loop join`):** Connect to someone else or an untrusted peer behind a default-deny wall — they can't use anything until you explicitly `expose` and `allow` it.
- **Five exposure primitives:** expose specific commands (`loop expose cmd`), long-lived stdio streams (`loop expose pipe`), local TCP/Unix ports (`loop expose tcp|unix`), or open command execution (`loop expose shell`).

> Looking for the managed web dashboard, OAuth 2.1 MCP gateway, encrypted Vault, Guard PIN approvals, Profiles, Skills, or hosted Memory? Those live separately in **Loop Cloud** ([useloop.sh](https://useloop.sh)).

## Install

Supports **macOS** and **Linux** (`arm64` and `x64`). Installs the single `loop` CLI binary and agent skill:

```sh
curl -fsSL https://useloop.sh/install | sh
```

The [installer](install.sh) selects the current ARM64 or x64 release, checks its SHA-256 digest, installs `loop` into `~/.local/bin`, and installs the `loop` agent skill into `~/.agents/skills/loop/SKILL.md` (linked for detected coding agents; set `LOOP_NO_SKILL=1` to skip).

- **Update anytime:** Run `loop update` to fetch the latest verified release and refresh the agent skill.
- **Sign in (optional):** Run `loop login` to sign in and connect this computer to your Loop (`loop login --disconnect` to stop). Local pairing and personal networks work without an account.

You can also [download a binary](https://github.com/mattsegura/loop/releases/latest) or use Homebrew on macOS and Linux:

```sh
brew install mattsegura/tap/loop
```

### Update Loop

Run `loop update` to install the latest stable release. Use `loop update --check` to check first, or `loop --json update --check` in automation. Older versions without the command can rerun the installer above once a release with the updater is available. Homebrew users should run `brew upgrade mattsegura/tap/loop`.

The updater checks the GitHub release asset’s SHA-256 digest and replaces the executable in place. It skips downgrades, leaves running daemons alone and only refreshes the bundled skill if it still matches the installed version. Set `LOOP_BIN_DIR` for a custom standalone install. Restart a running daemon with `loop down && loop up` when it’s safe to interrupt connections.

### Use Loop from an agent

For the installable agent plugin (one-click Loop OAuth + local P2P MCP for Codex, Claude Code, and other MCP clients), use the separate **Agent Connect** package. Mark MCP pipes with `--mcp` when exposing them via Loop Core.

```sh
loop schema                         # JSON command catalog
loop run --help
loop --json inventory
loop --json search git
loop --json inspect studio/git      # use the exact target from search
loop --json run --dry-run studio/git -- status
loop --json run --no-input --timeout 30 --operation-id job-42 studio/git -- status
```

A dry run previews the parsed arguments offline. It cannot verify permissions or reachability. Put program arguments after `--`. A client timeout stops waiting and leaves the outcome uncertain. An operation ID reserves one attempt in the local Loop data directory, even if the attempt fails. Reusing it blocks another execution without replaying output. Check the original outcome before choosing a new ID.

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

## Personal device network (Your Loop)

Add only your own trusted devices. The owner signs the device list and controls enrollment. Once enrolled, members discover each other directly and get **full access** to all exposed targets (even while the owner is offline).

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

# Independent agent machine
loop up --name agent
loop network join <private-agent-ticket>
loop map
loop run tv/mute
```

- Each private ticket works once for one hour. Give it only to your own devices.
- Network members get full access to every exposed target on each device by default. To narrow a device to specific targets, run `loop network share mute,volume` (or `loop network unshare` to stop sharing from that device); run `loop network share --all` to restore full access.
- Separate individual `loop allow` overrides stay independent of network policy. Inspect peers and grants with `loop peers`.
- Run `loop network remove <peer>` on the owner to revoke that device across the network, including individual grants.

## Quick Start (1-to-1 pairing)

### 1. Start the daemon and expose targets on Machine A

```sh
loop up --name workstation
loop expose cmd git --allow-subcmds status,diff,log -- git
loop expose pipe fs-mcp --mcp -- npx -y @modelcontextprotocol/server-filesystem /data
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
